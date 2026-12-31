//! With a vault, a restarted Credential Service still has the credentials it
//! received, over DCP and over OID4VCI, and presents them.
//!
//! The hub is called through its router, so that dropping it closes its vault.
//! Its `did:web` document, and its issuers, are served over HTTP.
#![cfg(feature = "vault-oxdb")]

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use dcp_core::{DcpKeyPair, now_secs, sign_jws};
use identity_hub_core::identity::ServiceIdentity;
use identity_hub_core::keys::{EphemeralKeys, KeyStore, KeyStoreError};
use identity_hub_core::messages::CredentialContainer;
use identity_hub_core::records::{Change, NoRecords, RecordStore, StoreError, Table, Vault};
use identity_hub_core::store::StoredCredentialBatch;
use identity_hub_http::{AppState, Config, Mode, build_with_vault, start_tasks};
use identity_hub_vault_oxdb::OxdbVault;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;

const SCOPE: &str = "org.eclipse.dspace.dcp.vc.type:MembershipCredential";

struct Wallet {
    state: Arc<AppState>,
    router: Router,
}

fn vault_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, [7; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    dir
}

/// Where the DID document of a wallet is, whether it runs or not.
struct Host {
    address: SocketAddr,
    document: Arc<Mutex<Value>>,
}

impl Host {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let document = Arc::new(Mutex::new(Value::Null));
        let served = document.clone();
        let app = Router::new().fallback(move || {
            let document = served.lock().unwrap().clone();
            async move { Json(document) }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { address, document }
    }

    fn boot(&self, dir: &Path, trusted: &str) -> Wallet {
        let vault = OxdbVault::open(&dir.join("vault"), &dir.join("key")).unwrap();
        self.boot_on(&vault, trusted)
    }

    fn boot_on(&self, vault: &dyn Vault, trusted: &str) -> Wallet {
        let host = self.address.to_string();
        let config = Config::for_test(Mode::CredentialService, self.address, host)
            .with_trusted_issuer_dids(vec![trusted.to_string()]);
        let (state, router) = build_with_vault(config, vault).unwrap();
        *self.document.lock().unwrap() = json!(state.identity.did_document(&[]));
        Wallet { state, router }
    }
}

impl Wallet {
    fn did(&self) -> &str {
        self.state.identity.own_did()
    }

    async fn post(
        &self,
        path: &str,
        authorization: Option<String>,
        content_type: &str,
        body: String,
    ) -> (StatusCode, Value) {
        let mut request = Request::post(path).header("content-type", content_type);
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        let request = request.body(Body::from(body)).unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (status, body)
    }

    /// `issuer` delivers a credential, whose id is `id`.
    async fn receive(&self, issuer: &ServiceIdentity, id: &str) -> StatusCode {
        let now = now_secs();
        let sign = |payload: &Value| {
            let key = issuer.key_pair.signing_key();
            sign_jws(payload, &key, issuer.own_key_id())
        };
        let mut credential = common::vc2(issuer.own_did(), self.did(), "MembershipCredential");
        credential["id"] = json!(id);
        let token = sign(&json!({
            "iss": issuer.own_did(), "sub": issuer.own_did(), "aud": self.did(),
            "iat": now, "nbf": now, "exp": now + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        }));
        let message = json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "CredentialMessage",
            "issuerPid": "issuer-pid", "holderPid": "holder-pid", "status": "ISSUED",
            "credentials": [{
                "credentialType": "MembershipCredential",
                "payload": sign(&credential),
                "format": "jwt",
            }],
        });
        let bearer = Some(format!("Bearer {token}"));
        let (status, _) = self
            .post(
                "/credentials",
                bearer,
                "application/json",
                message.to_string(),
            )
            .await;
        status
    }

    /// The ids of the credentials a verifier gets.
    async fn presented(&self) -> Vec<String> {
        let form = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&audience={}\
             &bearer_access_scope={SCOPE}",
            self.state.config.sts_client_id,
            self.state.config.sts_client_secret,
            self.did().replace('%', "%25"),
        );
        let (status, sts) = self
            .post(
                "/sts/token",
                None,
                "application/x-www-form-urlencoded",
                form,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{sts}");
        let query = json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "PresentationQueryMessage",
            "scope": [SCOPE],
        });
        let bearer = Some(format!("Bearer {}", sts["access_token"].as_str().unwrap()));
        let (status, response) = self
            .post(
                "/presentations/query",
                bearer,
                "application/json",
                query.to_string(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let mut ids = common::returned_markers(&response);
        ids.sort();
        ids
    }
}

/// An issuer with a real `did:web` document.
async fn spawn_issuer() -> ServiceIdentity {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = ServiceIdentity::new(&format!("127.0.0.1:{}", addr.port()), "issuer");
    let document = issuer.did_document(&[]);
    let app = Router::new().route(
        "/issuer/did.json",
        get(move || {
            let document = document.clone();
            async move { Json(document) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

#[tokio::test]
async fn credentials_received_over_dcp_are_presented_after_restarts() {
    let dir = vault_dir();
    let host = Host::spawn().await;
    let issuer = spawn_issuer().await;
    let wallet = host.boot(dir.path(), issuer.own_did());
    assert_eq!(wallet.receive(&issuer, "urn:a").await, StatusCode::OK);
    drop(wallet);

    let wallet = host.boot(dir.path(), issuer.own_did());
    assert_eq!(wallet.presented().await, ["urn:a"]);
    assert_eq!(wallet.receive(&issuer, "urn:b").await, StatusCode::OK);
    drop(wallet);

    let wallet = host.boot(dir.path(), issuer.own_did());
    assert_eq!(wallet.presented().await, ["urn:a", "urn:b"]);
}

#[tokio::test]
async fn a_received_credential_is_deleted_long_after_it_expired() {
    let dir = vault_dir();
    let host = Host::spawn().await;
    let issuer = spawn_issuer().await;
    let wallet = host.boot(dir.path(), issuer.own_did());
    assert_eq!(wallet.receive(&issuer, "urn:a").await, StatusCode::OK);
    // It is valid for 5 minutes, and deleted 7 days after.
    let days = |days: u64| now_secs() + days * 24 * 3600;
    assert_eq!(wallet.state.purge_expired(days(7)), Ok(0));
    assert_eq!(wallet.presented().await, ["urn:a"]);
    assert_eq!(wallet.state.purge_expired(days(8)), Ok(1));
    drop(wallet);
    let wallet = host.boot(dir.path(), issuer.own_did());
    assert!(wallet.state.store.all().is_empty());
}

#[tokio::test]
async fn a_wallet_deletes_long_expired_credentials_when_it_starts() {
    let dir = vault_dir();
    let host = Host::spawn().await;
    let issuer = spawn_issuer().await;
    let wallet = host.boot(dir.path(), issuer.own_did());
    let mut credential = common::vc2(issuer.own_did(), wallet.did(), "MembershipCredential");
    credential["exp"] = json!(now_secs() - 8 * 24 * 3600);
    let key = issuer.key_pair.signing_key();
    let batch = StoredCredentialBatch {
        issuer_pid: "issuer-pid".to_string(),
        holder_pid: None,
        status: "ISSUED".to_string(),
        rejection_reason: None,
        credentials: vec![CredentialContainer {
            credential_type: "MembershipCredential".to_string(),
            payload: json!(sign_jws(&credential, &key, issuer.own_key_id())),
            format: "jwt".to_string(),
        }],
    };
    wallet.state.store.store(batch).unwrap();
    drop(wallet);

    let wallet = host.boot(dir.path(), issuer.own_did());
    assert_eq!(wallet.state.store.all().len(), 1);
    start_tasks(&wallet.state);
    for _ in 0..500 {
        if wallet.state.store.all().is_empty() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("it is still there");
}

#[cfg(feature = "oid4vci")]
#[tokio::test]
async fn a_credential_received_over_oid4vci_is_presented_after_a_restart() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Config::for_test(Mode::IssuerService, addr, addr.to_string());
    let (issuer, router) = identity_hub_http::build(config);
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let offer: Value = reqwest::Client::new()
        .post(format!("http://{addr}/oid4vci/offers"))
        .basic_auth(
            &issuer.config.sts_client_id,
            Some(&issuer.config.sts_client_secret),
        )
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let dir = vault_dir();
    let host = Host::spawn().await;
    let wallet = host.boot(dir.path(), issuer.identity.own_did());
    let (status, redeemed) = redeem(&wallet, &offer).await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let before = wallet.presented().await;
    assert_eq!(before.len(), 1);
    drop(wallet);

    let wallet = host.boot(dir.path(), issuer.identity.own_did());
    assert_eq!(wallet.presented().await, before);
}

#[cfg(feature = "oid4vci")]
async fn redeem(wallet: &Wallet, offer: &Value) -> (StatusCode, Value) {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let config = &wallet.state.config;
    let operator = format!("{}:{}", config.sts_client_id, config.sts_client_secret);
    let body = json!({"credential_offer": offer["credential_offer"]});
    wallet
        .post(
            "/oid4vci/wallet/offers",
            Some(format!("Basic {}", STANDARD.encode(operator))),
            "application/json",
            body.to_string(),
        )
        .await
}

/// A vault that saves nothing once `full` is set.
#[derive(Default)]
struct Disk {
    full: Arc<AtomicBool>,
}

impl KeyStore for Disk {
    fn load_or_create(&self, did: &str) -> Result<DcpKeyPair, KeyStoreError> {
        EphemeralKeys.load_or_create(did)
    }
}

impl Vault for Disk {
    fn records(&self, _: &str) -> Result<Box<dyn RecordStore>, StoreError> {
        let full = self.full.clone();
        Ok(Box::new(Disk { full }))
    }
    fn forget(&self, _: &str) -> Result<bool, StoreError> {
        unreachable!("nothing is erased here")
    }
}

impl RecordStore for Disk {
    fn load(&self, table: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        NoRecords.load(table)
    }
    fn commit(&self, changes: &[Change]) -> Result<(), StoreError> {
        if self.full.load(Ordering::SeqCst) {
            return Err(StoreError("no space left".into()));
        }
        NoRecords.commit(changes)
    }
}

/// The issuer must not believe that a credential is kept when it is not.
#[tokio::test]
async fn a_credential_that_cannot_be_saved_is_refused() {
    let issuer = spawn_issuer().await;
    let disk = Disk::default();
    let host = Host::spawn().await;
    let wallet = host.boot_on(&disk, issuer.own_did());
    assert_eq!(wallet.receive(&issuer, "urn:a").await, StatusCode::OK);
    disk.full.store(true, Ordering::SeqCst);
    let failure = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(wallet.receive(&issuer, "urn:b").await, failure);
    assert_eq!(wallet.presented().await, ["urn:a"]);
}
