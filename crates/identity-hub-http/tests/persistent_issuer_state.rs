//! With a vault, a restarted Issuer Service has the state it had: what was
//! revoked stays revoked, what was issued can still be revoked, and the
//! operator's decisions hold.
//!
//! The hub is called through its routers, without a listener, so that dropping
//! it closes its vault. Its holders are real HTTP services.
#![cfg(feature = "vault-oxnative")]

use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dcp_core::{decode_jws_unverified, now_secs, sign_jws};
use identity_hub_core::identity::ServiceIdentity;
use identity_hub_http::config::HolderApproval;
use identity_hub_http::{AppState, Config, Mode, build_admin, build_with_keys};
use identity_hub_vault_oxnative::OxnativeVault;
use serde_json::{Value, json};
use tower::ServiceExt;

const ADMIN: &str = "/v1alpha/participants/aXNzdWVy";
const MEMBERSHIP: &str = "membership-credential";

struct Hub {
    state: Arc<AppState>,
    public: Router,
    admin: Router,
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

fn config(approval: HolderApproval) -> Config {
    let bind = "127.0.0.1:18098".parse().unwrap();
    let mut config = Config::for_test(Mode::IssuerService, bind, "127.0.0.1:18098");
    config.admin_token = Some("admin".to_string());
    config.holder_approval = approval;
    config
}

/// Opens the vault, once the hub that had it is gone.
fn open_vault(dir: &Path) -> OxnativeVault {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match OxnativeVault::open(&dir.join("vault"), &dir.join("key")) {
            Ok(vault) => return vault,
            Err(e) => assert!(Instant::now() < deadline, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn boot(dir: &Path, approval: HolderApproval) -> Hub {
    let vault = open_vault(dir);
    let (state, public) = build_with_keys(config(approval), &vault).unwrap();
    let admin = build_admin(&state).unwrap();
    Hub {
        state,
        public,
        admin,
    }
}

async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response.headers().get("location").cloned();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = match location {
        Some(location) => json!(location.to_str().unwrap()),
        None => serde_json::from_slice(&body)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&body).into_owned())),
    };
    (status, body)
}

impl Hub {
    async fn admin(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("{ADMIN}{path}"))
            .header("authorization", "Bearer admin")
            .body(Body::from(body.to_string()))
            .unwrap();
        call(&self.admin, request).await
    }

    async fn query(&self, collection: &str) -> Vec<Value> {
        let path = format!("/{collection}/query");
        let (status, found) = self.admin(Method::POST, &path, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        found.as_array().unwrap().clone()
    }

    /// Sends a Credential Request, and returns its process id.
    async fn request(&self, holder: &Holder, id: &str) -> Result<String, StatusCode> {
        let body = json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "CredentialRequestMessage",
            "holderPid": "pid",
            "credentials": [{"id": id}],
        });
        let request = Request::post("/credentials")
            .header("content-type", "application/json")
            .header(
                "authorization",
                format!("Bearer {}", holder.token(self.state.identity.own_did())),
            )
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, location) = call(&self.public, request).await;
        if status != StatusCode::CREATED {
            return Err(status);
        }
        let location = location.as_str().unwrap();
        Ok(location.strip_prefix("/requests/").unwrap().to_string())
    }

    async fn wait_for(&self, process: &str, state: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let path = format!("/issuanceprocesses/{process}");
            let (status, found) = self.admin(Method::GET, &path, json!({})).await;
            assert_eq!(status, StatusCode::OK, "{found}");
            if found["state"] == state {
                return found;
            }
            assert!(Instant::now() < deadline, "never {state}: {found}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Issues a credential to `holder` and returns its record.
    async fn issue(&self, holder: &Holder) -> Value {
        let process = self.request(holder, MEMBERSHIP).await.unwrap();
        self.wait_for(&process, "DELIVERED").await;
        let credentials = self.query("credentials").await;
        let of_process = |c: &&Value| c["issuanceProcessId"] == json!(process);
        credentials.iter().find(of_process).unwrap().clone()
    }

    async fn revoke(&self, credential: &Value) -> StatusCode {
        let id = credential["id"].as_str().unwrap().replace(':', "%3A");
        let path = format!("/credentials/{id}/revoke");
        self.admin(Method::POST, &path, json!({})).await.0
    }

    /// The positions set in the published revocation list.
    async fn revoked(&self) -> Vec<u64> {
        let request = Request::get("/statuslist/bitstring").body(Body::empty());
        let (status, jwt) = call(&self.public, request.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        let (_, _, list) = decode_jws_unverified(jwt.as_str().unwrap()).unwrap();
        let encoded = list["credentialSubject"]["encodedList"].as_str().unwrap();
        let gzipped = URL_SAFE_NO_PAD.decode(&encoded[1..]).unwrap();
        let mut bits = Vec::new();
        flate2::read::GzDecoder::new(&gzipped[..])
            .read_to_end(&mut bits)
            .unwrap();
        (0..bits.len() as u64 * 8)
            .filter(|i| bits[(i / 8) as usize] & (0x80 >> (i % 8)) != 0)
            .collect()
    }
}

fn index(credential: &Value) -> u64 {
    credential["statusListIndex"].as_u64().unwrap()
}

/// A holder with a `did:web` document and a Storage API.
struct Holder {
    identity: ServiceIdentity,
    received: Arc<Mutex<Vec<Value>>>,
}

impl Holder {
    async fn spawn() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = ServiceIdentity::new(&format!("127.0.0.1:{}", addr.port()), "holder");
        let document = identity.did_document(&[("CredentialService", &format!("http://{addr}"))]);
        let received = Arc::new(Mutex::new(Vec::new()));
        let inbox = received.clone();
        let app = Router::new()
            .route(
                "/holder/did.json",
                get(move || async move { Json(document) }),
            )
            .route(
                "/credentials",
                post(move |Json(message): Json<Value>| async move {
                    inbox.lock().unwrap().push(message);
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { identity, received }
    }

    fn token(&self, audience: &str) -> String {
        let now = now_secs();
        let did = self.identity.own_did();
        sign_jws(
            &json!({
                "iss": did, "sub": did, "aud": audience,
                "iat": now, "nbf": now, "exp": now + 300,
                "jti": uuid::Uuid::new_v4().to_string(),
                "token": "the holder's access token",
            }),
            &self.identity.key_pair.signing_key(),
            self.identity.own_key_id(),
        )
    }
}

#[tokio::test]
async fn a_revoked_credential_stays_revoked() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    let revoked = {
        let hub = boot(dir.path(), HolderApproval::Auto);
        let credential = hub.issue(&holder).await;
        assert_eq!(hub.revoke(&credential).await, StatusCode::OK);
        assert_eq!(hub.revoked().await, [index(&credential)]);
        credential
    };
    let hub = boot(dir.path(), HolderApproval::Auto);
    assert_eq!(hub.revoked().await, [index(&revoked)]);
    let credentials = hub.query("credentials").await;
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0]["status"], "revoked");
}

#[tokio::test]
async fn a_credential_issued_before_the_restart_can_be_revoked() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    let credential = boot(dir.path(), HolderApproval::Auto).issue(&holder).await;
    let hub = boot(dir.path(), HolderApproval::Auto);
    assert_eq!(hub.query("credentials").await, [credential.clone()]);
    assert_eq!(hub.revoke(&credential).await, StatusCode::OK);
    assert_eq!(hub.revoked().await, [index(&credential)]);
}

#[tokio::test]
async fn a_rejected_holder_stays_rejected() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    {
        let hub = boot(dir.path(), HolderApproval::Auto);
        hub.issue(&holder).await;
        let id = hub.query("holders").await[0]["holderId"].clone();
        let path = format!("/holders/{}/reject", id.as_str().unwrap());
        assert_eq!(
            hub.admin(Method::POST, &path, json!({})).await.0,
            StatusCode::OK
        );
    }
    let hub = boot(dir.path(), HolderApproval::Auto);
    assert_eq!(
        hub.request(&holder, MEMBERSHIP).await,
        Err(StatusCode::FORBIDDEN)
    );
}

#[tokio::test]
async fn a_request_awaiting_approval_is_delivered_once_approved() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    let process = {
        let hub = boot(dir.path(), HolderApproval::Manual);
        let process = hub.request(&holder, MEMBERSHIP).await.unwrap();
        hub.wait_for(&process, "SUBMITTED").await;
        process
    };
    let hub = boot(dir.path(), HolderApproval::Manual);
    let id = hub.query("holders").await[0]["holderId"].clone();
    let path = format!("/holders/{}/approve", id.as_str().unwrap());
    assert_eq!(
        hub.admin(Method::POST, &path, json!({})).await.0,
        StatusCode::OK
    );
    hub.wait_for(&process, "DELIVERED").await;
    assert_eq!(holder.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn changes_to_the_credential_definitions_are_kept() {
    let dir = vault_dir();
    let definition = |id: &str, validity: u64| {
        json!({
            "id": id, "credentialType": "ExtraCredential", "validity": validity,
            "attestations": ["membership"],
            "mappings": [{"input": "membership", "output": "credentialSubject.membership"}],
        })
    };
    let before = {
        let hub = boot(dir.path(), HolderApproval::Auto);
        let attestation = hub.query("credentialdefinitions").await[0]["attestations"][0].clone();
        let with_attestation = |mut d: Value| {
            d["attestations"] = json!([attestation]);
            d
        };
        for id in ["kept", "deleted"] {
            let new = with_attestation(definition(id, 60));
            let (status, body) = hub.admin(Method::POST, "/credentialdefinitions", new).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
        let changed = with_attestation(definition("kept", 120));
        let (status, _) = hub
            .admin(Method::PUT, "/credentialdefinitions", changed)
            .await;
        assert_eq!(status, StatusCode::OK);
        // One of its own, and the one from its configuration.
        for id in ["deleted", MEMBERSHIP] {
            let path = format!("/credentialdefinitions/{id}");
            let (status, _) = hub.admin(Method::DELETE, &path, json!({})).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        hub.query("credentialdefinitions").await
    };
    assert_eq!(before.len(), 1);
    assert_eq!(before[0]["validity"], 120);
    let hub = boot(dir.path(), HolderApproval::Auto);
    assert_eq!(hub.query("credentialdefinitions").await, before);
}
