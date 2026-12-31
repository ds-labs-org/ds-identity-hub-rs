//! With a vault, a restarted Issuer Service has the state it had: what was
//! revoked stays revoked, what was issued can still be revoked, and the
//! operator's decisions hold.
//!
//! The hub is called through its routers, without a listener, so that dropping
//! it closes its vault. Its holders are real HTTP services.
#![cfg(feature = "vault-oxdb")]

use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dcp_core::{DcpKeyPair, decode_jws_unverified, now_secs, sign_jws};
use identity_hub_core::identity::ServiceIdentity;
use identity_hub_core::keys::{EphemeralKeys, KeyChange, KeyStore, KeyStoreError};
use identity_hub_core::records::{Change, RecordStore, StoreError, Table, Vault};
use identity_hub_http::config::HolderApproval;
use identity_hub_http::{AppState, Config, Mode, build_admin, build_with_vault, start_tasks};
use identity_hub_vault_oxdb::OxdbVault;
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
fn open_vault(dir: &Path) -> OxdbVault {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match OxdbVault::open(&dir.join("vault"), &dir.join("key")) {
            Ok(vault) => return vault,
            Err(e) => assert!(Instant::now() < deadline, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn boot(dir: &Path, approval: HolderApproval) -> Hub {
    boot_on(&open_vault(dir), approval)
}

fn boot_on(vault: &dyn Vault, approval: HolderApproval) -> Hub {
    let (state, public) = build_with_vault(config(approval), vault).unwrap();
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
        self.request_with(holder, id, "pid", "the holder's access token")
            .await
    }

    async fn request_with(
        &self,
        holder: &Holder,
        id: &str,
        holder_pid: &str,
        access_token: &str,
    ) -> Result<String, StatusCode> {
        let body = json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "CredentialRequestMessage",
            "holderPid": holder_pid,
            "credentials": [{"id": id}],
        });
        let request = Request::post("/credentials")
            .header("content-type", "application/json")
            .header(
                "authorization",
                format!(
                    "Bearer {}",
                    holder.token(self.state.identity.own_did(), access_token)
                ),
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
        self.issue_as(holder, MEMBERSHIP).await
    }

    /// Issues what `definition` says to `holder` and returns its record.
    async fn issue_as(&self, holder: &Holder, definition: &str) -> Value {
        let process = self.request(holder, definition).await.unwrap();
        self.wait_for(&process, "DELIVERED").await;
        let credentials = self.query("credentials").await;
        let of_process = |c: &&Value| c["issuanceProcessId"] == json!(process);
        credentials.iter().find(of_process).unwrap().clone()
    }

    /// The ids of the credentials that `key_id` signed, as an operator finds them.
    async fn signed_by(&self, key_id: &str) -> Vec<Value> {
        let criterion = json!({"operandLeft": "keyId", "operator": "=", "operandRight": key_id});
        let query = json!({"filterExpression": [criterion]});
        let (status, found) = self.admin(Method::POST, "/credentials/query", query).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        let found = found.as_array().unwrap().iter();
        found.map(|credential| credential["id"].clone()).collect()
    }

    /// Rejects the only holder.
    async fn reject(&self) {
        let id = self.query("holders").await[0]["holderId"].clone();
        let path = format!("/holders/{}/reject", id.as_str().unwrap());
        let (status, body) = self.admin(Method::POST, &path, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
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

/// How many indexes of the revocation list are taken.
fn taken(hub: &Hub) -> usize {
    hub.state.issued.lock().unwrap().status_list.taken()
}

/// How a [`Holder`] answers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    Accept,
    /// Takes the credential, but never answers.
    Hang,
    /// Its DID document is served once, then waits for another answer.
    HideDocument,
    /// Takes the credential, but answers with this status.
    Status(StatusCode),
}

/// A holder with a `did:web` document and a Storage API.
struct Holder {
    identity: ServiceIdentity,
    received: Arc<Mutex<Vec<Value>>>,
    answer: Arc<Mutex<Answer>>,
    /// How often its DID document was asked for with [`Answer::HideDocument`].
    lookups: Arc<AtomicUsize>,
}

impl Holder {
    async fn spawn() -> Self {
        Self::spawn_with_storage(None).await
    }

    /// `storage` is the endpoint in its DID document, if not its own.
    async fn spawn_with_storage(storage: Option<&str>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = ServiceIdentity::new(&format!("127.0.0.1:{}", addr.port()), "holder");
        let own_storage = format!("http://{addr}");
        let storage = storage.unwrap_or(&own_storage);
        let document = identity.did_document(&[("CredentialService", storage)]);
        let received = Arc::new(Mutex::new(Vec::new()));
        let (inbox, moved_inbox) = (received.clone(), received.clone());
        let answer = Arc::new(Mutex::new(Answer::Accept));
        let (for_document, for_credentials) = (answer.clone(), answer.clone());
        let lookups = Arc::new(AtomicUsize::new(0));
        let served = lookups.clone();
        let app = Router::new()
            .route(
                "/holder/did.json",
                get(move || async move {
                    let hidden = || *for_document.lock().unwrap() == Answer::HideDocument;
                    if hidden() && served.fetch_add(1, Ordering::SeqCst) > 0 {
                        while hidden() {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                    Json(document)
                }),
            )
            .route(
                "/credentials",
                post(move |Json(message): Json<Value>| async move {
                    inbox.lock().unwrap().push(message);
                    let answer = *for_credentials.lock().unwrap();
                    let response: Response = match answer {
                        // Used by the redirects only.
                        Answer::Status(status) => {
                            (status, [("location", "/moved")]).into_response()
                        }
                        Answer::Hang => std::future::pending().await,
                        _ => StatusCode::OK.into_response(),
                    };
                    response
                }),
            )
            .route(
                "/moved",
                any(move || async move { moved_inbox.lock().unwrap().push(json!("redirected")) }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            identity,
            received,
            answer,
            lookups,
        }
    }

    fn answers(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    fn deliveries(&self) -> usize {
        self.received.lock().unwrap().len()
    }

    /// Waits until a delivery is under way, and stuck on the DID document.
    async fn delivery_begun(&self) {
        while self.lookups.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn token(&self, audience: &str, access_token: &str) -> String {
        let now = now_secs();
        let did = self.identity.own_did();
        sign_jws(
            &json!({
                "iss": did, "sub": did, "aud": audience,
                "iat": now, "nbf": now, "exp": now + 300,
                "jti": uuid::Uuid::new_v4().to_string(),
                "token": access_token,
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
    assert_eq!(
        hub.query("credentials").await,
        std::slice::from_ref(&credential)
    );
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
        hub.reject().await;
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
    let received = holder.received.lock().unwrap().clone();
    assert_eq!(received.len(), 1);
}

#[tokio::test]
async fn changes_to_the_credential_definitions_are_kept() {
    let dir = vault_dir();
    let definition = |id: &str, validity: u64| {
        json!({
            "id": id, "credentialType": "ExtraCredential", "validity": validity,
            "attestations": ["membership"],
            "mappings": [{"input": "status", "output": "credentialSubject.status"}],
        })
    };
    let before = {
        let hub = boot(dir.path(), HolderApproval::Auto);
        for id in ["kept", "deleted"] {
            let new = definition(id, 60);
            let (status, body) = hub.admin(Method::POST, "/credentialdefinitions", new).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
        let changed = definition("kept", 120);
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

/// Runs `until_crash` on a hub that then stops as a crash does: its tasks end
/// where they are.
fn crash<F: Future<Output = String>>(dir: &Path, until_crash: impl FnOnce(Hub) -> F) -> String {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async { until_crash(boot(dir, HolderApproval::Auto)).await })
}

#[test]
fn a_credential_being_delivered_at_a_crash_can_be_revoked() {
    let dir = vault_dir();
    let holders = tokio::runtime::Runtime::new().unwrap();
    let holder = holders.block_on(Holder::spawn());
    holder.answers(Answer::Hang);
    let process = crash(dir.path(), async |hub| {
        let process = hub.request(&holder, MEMBERSHIP).await.unwrap();
        while holder.deliveries() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        process
    });
    holders.block_on(async {
        let hub = boot(dir.path(), HolderApproval::Auto);
        start_tasks(&hub.state);
        let ended = hub.wait_for(&process, "ERRORED").await;
        let why = ended["errorDetail"].as_str().unwrap();
        assert!(why.contains("may have the credential"), "{why}");
        let credentials = hub.query("credentials").await;
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0]["deliveryConfirmed"], false);
        assert_eq!(hub.revoke(&credentials[0]).await, StatusCode::OK);
        assert_eq!(hub.revoked().await, [index(&credentials[0])]);
        assert_eq!(holder.deliveries(), 1, "not sent twice");
    });
}

#[test]
fn a_delivery_not_begun_at_a_crash_is_made_after_it() {
    let dir = vault_dir();
    let holders = tokio::runtime::Runtime::new().unwrap();
    let holder = holders.block_on(Holder::spawn());
    holder.answers(Answer::HideDocument);
    let process = crash(dir.path(), async |hub| {
        hub.request(&holder, MEMBERSHIP).await.unwrap()
    });
    holder.answers(Answer::Accept);
    holders.block_on(async {
        let hub = boot(dir.path(), HolderApproval::Auto);
        start_tasks(&hub.state);
        hub.wait_for(&process, "DELIVERED").await;
        assert_eq!(holder.deliveries(), 1);
        let credentials = hub.query("credentials").await;
        assert_eq!(credentials[0]["deliveryConfirmed"], true);
    });
}

#[tokio::test]
async fn a_credential_the_holder_may_have_keeps_its_record() {
    let holder = Holder::spawn().await;
    // The first one takes as long as the hub waits for an answer. Whatever the
    // others say, the holder has stored the credential.
    for answer in [
        Answer::Hang,
        Answer::Status(StatusCode::GATEWAY_TIMEOUT),
        Answer::Status(StatusCode::BAD_GATEWAY),
        Answer::Status(StatusCode::SERVICE_UNAVAILABLE),
        Answer::Status(StatusCode::INTERNAL_SERVER_ERROR),
        Answer::Status(StatusCode::FORBIDDEN),
        Answer::Status(StatusCode::REQUEST_TIMEOUT),
        Answer::Status(StatusCode::FOUND),
        Answer::Status(StatusCode::TEMPORARY_REDIRECT),
    ] {
        let hub = boot_on(&EphemeralKeys, HolderApproval::Auto);
        holder.answers(answer);
        holder.received.lock().unwrap().clear();
        let process = hub.request(&holder, MEMBERSHIP).await.unwrap();
        let ended = hub.wait_for(&process, "ERRORED").await;
        let why = ended["errorDetail"].as_str().unwrap();
        assert!(why.contains("may have the credential"), "{answer:?}: {why}");
        assert_eq!(holder.deliveries(), 1, "{answer:?}: sent once");
        let credentials = hub.query("credentials").await;
        assert_eq!(credentials.len(), 1, "{answer:?}");
        assert_eq!(credentials[0]["deliveryConfirmed"], false);
        assert_eq!(taken(&hub), 1);
        assert_eq!(hub.revoke(&credentials[0]).await, StatusCode::OK);
        assert_eq!(hub.revoked().await, [index(&credentials[0])]);
    }
}

#[tokio::test]
async fn a_credential_that_was_not_sent_leaves_no_record() {
    // Nothing listens on port 1.
    let holder = Holder::spawn_with_storage(Some("http://127.0.0.1:1")).await;
    let hub = boot_on(&EphemeralKeys, HolderApproval::Auto);
    let process = hub.request(&holder, MEMBERSHIP).await.unwrap();
    hub.wait_for(&process, "ERRORED").await;
    assert_eq!(hub.query("credentials").await, [json!(null); 0]);
    assert_eq!(taken(&hub), 0);
}

#[tokio::test]
async fn a_holder_rejected_during_its_delivery_gets_nothing() {
    let holder = Holder::spawn().await;
    let hub = boot_on(&EphemeralKeys, HolderApproval::Auto);
    holder.answers(Answer::HideDocument);
    let process = hub.request(&holder, MEMBERSHIP).await.unwrap();
    holder.delivery_begun().await;
    hub.reject().await;
    holder.answers(Answer::Accept);
    hub.wait_for(&process, "ERRORED").await;
    assert_eq!(holder.deliveries(), 0);
    assert_eq!(hub.query("credentials").await, [json!(null); 0]);
    assert_eq!(taken(&hub), 0);
}

#[test]
fn a_holder_rejected_during_its_delivery_gets_nothing_after_a_restart() {
    let dir = vault_dir();
    let holders = tokio::runtime::Runtime::new().unwrap();
    let holder = holders.block_on(Holder::spawn());
    holder.answers(Answer::HideDocument);
    let process = crash(dir.path(), async |hub| {
        let process = hub.request(&holder, MEMBERSHIP).await.unwrap();
        holder.delivery_begun().await;
        hub.reject().await;
        process
    });
    holder.answers(Answer::Accept);
    holders.block_on(async {
        let hub = boot(dir.path(), HolderApproval::Auto);
        start_tasks(&hub.state);
        hub.wait_for(&process, "ERRORED").await;
        assert_eq!(holder.deliveries(), 0);
        assert_eq!(hub.query("credentials").await, [json!(null); 0]);
    });
}

#[tokio::test]
async fn an_oversized_request_is_refused_and_not_saved() {
    let disk = Disk::default();
    let hub = boot_on(&disk, HolderApproval::Auto);
    let holder = Holder::spawn().await;
    let (pid, token) = ("p".repeat(256), "t".repeat(16 * 1024));
    for (pid, token) in [
        (format!("{pid}p"), token.clone()),
        (pid.clone(), format!("{token}t")),
    ] {
        let refused = hub.request_with(&holder, MEMBERSHIP, &pid, &token).await;
        assert_eq!(refused, Err(StatusCode::BAD_REQUEST));
    }
    assert_eq!(disk.records.lock().unwrap().len(), 0);
    assert_eq!(hub.query("holders").await.len(), 0);

    let accepted = hub.request_with(&holder, MEMBERSHIP, &pid, &token).await;
    hub.wait_for(&accepted.unwrap(), "DELIVERED").await;
    let received = holder.received.lock().unwrap().clone();
    assert_eq!(received[0]["holderPid"], json!(pid));
}

#[tokio::test]
async fn an_expired_credential_is_forgotten_after_the_retention_period() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    {
        let hub = boot(dir.path(), HolderApproval::Auto);
        let credential = hub.issue(&holder).await;
        hub.revoke(&credential).await;
        let retention = hub.state.config.credential_retention_secs;
        let expiry = credential["expiresAt"].as_u64().unwrap();
        assert_eq!(hub.state.purge_expired(expiry + retention), Ok(0));
        assert_eq!(hub.query("issuanceprocesses").await.len(), 1);
        assert_eq!(hub.revoked().await.len(), 1);

        assert_eq!(hub.state.purge_expired(expiry + retention + 1), Ok(1));
        assert_eq!(hub.revoked().await, [0; 0]);
        assert_eq!(taken(&hub), 0);
    }
    let hub = boot(dir.path(), HolderApproval::Auto);
    assert_eq!(hub.query("credentials").await.len(), 0);
    assert_eq!(hub.query("issuanceprocesses").await.len(), 0);
    assert_eq!(
        hub.query("holders").await.len(),
        1,
        "a decision, not a trace"
    );
}

/// A record, with its id.
type Saved = (Table, String, Vec<u8>);

/// A vault in memory, whose disk is full once `full` is set.
#[derive(Clone, Default)]
struct Disk {
    full: Arc<AtomicBool>,
    records: Arc<Mutex<Vec<Saved>>>,
}

impl KeyStore for Disk {
    fn load_or_create(&self, did: &str) -> Result<DcpKeyPair, KeyStoreError> {
        EphemeralKeys.load_or_create(did)
    }
}

impl Vault for Disk {
    fn records(&self, _: &str) -> Result<Box<dyn RecordStore>, StoreError> {
        Ok(Box::new(self.clone()))
    }
    fn forget(&self, _: &str) -> Result<bool, StoreError> {
        unreachable!("nothing is erased here")
    }
}

impl RecordStore for Disk {
    fn load(&self, table: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let records = self.records.lock().unwrap().clone().into_iter();
        Ok(records
            .filter(|(of, ..)| *of == table)
            .map(|(_, id, record)| (id, record))
            .collect())
    }
    fn commit(&self, changes: &[Change]) -> Result<(), StoreError> {
        if self.full.load(Ordering::SeqCst) {
            return Err(StoreError("no space left".into()));
        }
        let mut records = self.records.lock().unwrap();
        for change in changes.iter().cloned() {
            let (table, id, record) = match change {
                Change::Put { table, id, record } => (table, id, Some(record)),
                Change::Delete { table, id } => (table, id, None),
            };
            let at = records.iter().position(|r| (r.0, &r.1) == (table, &id));
            match (at, record) {
                (Some(at), Some(record)) => records[at].2 = record,
                (Some(at), None) => drop(records.remove(at)),
                (None, Some(record)) => records.push((table, id, record)),
                (None, None) => {}
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn what_cannot_be_saved_is_refused_and_not_done() {
    let disk = Disk::default();
    let hub = boot_on(&disk, HolderApproval::Auto);
    let holder = Holder::spawn().await;
    let credential = hub.issue(&holder).await;
    let definitions = hub.query("credentialdefinitions").await;
    disk.full.store(true, Ordering::SeqCst);

    let failure = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(hub.revoke(&credential).await, failure);
    assert_eq!(hub.revoked().await, [0; 0]);
    assert_eq!(hub.request(&holder, MEMBERSHIP).await, Err(failure));
    let id = credential["holderId"].as_str().unwrap();
    let reject = format!("/holders/{id}/reject");
    let definition = format!("/credentialdefinitions/{MEMBERSHIP}");
    for (method, path, body) in [
        (Method::POST, reject.as_str(), json!({})),
        (Method::DELETE, &definition, json!({})),
        (
            Method::PUT,
            "/holders",
            json!({"holderId": id, "name": "x"}),
        ),
        (
            Method::POST,
            "/holders",
            json!({"did": "did:web:x.example"}),
        ),
    ] {
        let (status, body) = hub.admin(method, path, body).await;
        assert_eq!(status, failure, "{path}: {body}");
    }
    assert_eq!(hub.query("credentials").await, [credential]);
    assert_eq!(hub.query("credentialdefinitions").await, definitions);
    let holders = hub.query("holders").await;
    assert_eq!(holders.len(), 1);
    assert_eq!(holders[0]["status"], "approved");
    assert_eq!(holders[0]["name"], Value::Null);
    assert_eq!(holder.deliveries(), 1);
}

#[tokio::test]
async fn a_purge_that_cannot_be_saved_changes_nothing() {
    let disk = Disk::default();
    let hub = boot_on(&disk, HolderApproval::Auto);
    let holder = Holder::spawn().await;
    let credential = hub.issue(&holder).await;
    assert_eq!(hub.revoke(&credential).await, StatusCode::OK);
    let before = hub.query("credentials").await;
    disk.full.store(true, Ordering::SeqCst);
    assert!(hub.state.purge_expired(u64::MAX).is_err());
    assert_eq!(hub.query("credentials").await, before);
    assert_eq!(hub.query("issuanceprocesses").await.len(), 1);
    assert_eq!(hub.revoked().await, [index(&credential)]);
    assert_eq!(taken(&hub), 1);
}

#[tokio::test]
async fn a_hub_starts_when_it_cannot_save_that_a_delivery_was_interrupted() {
    let disk = Disk::default();
    let holder = Holder::spawn().await;
    holder.answers(Answer::Hang);
    let interrupted = boot_on(&disk, HolderApproval::Auto);
    let process = interrupted.request(&holder, MEMBERSHIP).await.unwrap();
    while holder.deliveries() == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    disk.full.store(true, Ordering::SeqCst);

    let hub = boot_on(&disk, HolderApproval::Auto);
    start_tasks(&hub.state);
    hub.wait_for(&process, "ERRORED").await;
    assert_eq!(hub.query("credentials").await.len(), 1);
    assert_eq!(hub.revoked().await, [0; 0], "the list is served");
    assert_eq!(holder.deliveries(), 1, "not sent twice");
}

/// Why a hub doesn't start on `disk`.
fn refusal_to_start(disk: &Disk) -> String {
    match build_with_vault(config(HolderApproval::Auto), disk) {
        Ok(_) => panic!("the hub started"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_record_that_cannot_be_read_stops_the_start() {
    // An issuer receives no credentials.
    for table in Table::ALL.into_iter().filter(|t| *t != Table::Received) {
        let disk = Disk::default();
        let unreadable = (table, "broken".to_string(), b"{".to_vec());
        disk.records.lock().unwrap().push(unreadable);
        let why = refusal_to_start(&disk);
        assert!(why.contains("'broken'"), "{table:?}: {why}");
    }
}

#[tokio::test]
async fn two_credentials_with_the_same_index_stop_the_start() {
    let disk = Disk::default();
    let holder = Holder::spawn().await;
    let mut credential = boot_on(&disk, HolderApproval::Auto).issue(&holder).await;
    credential["id"] = json!("urn:uuid:twin");
    let twin = serde_json::to_vec(&credential).unwrap();
    let twin = (Table::Credentials, "urn:uuid:twin".to_string(), twin);
    disk.records.lock().unwrap().push(twin);
    let why = refusal_to_start(&disk);
    assert!(why.contains("is not free"), "{why}");
}

/// The ids of the keys in the hub's DID document, and that of the one that signs its list of revocations.
async fn published(hub: &Hub) -> (Vec<String>, String) {
    let get = |uri: &str| Request::get(uri).body(Body::empty()).unwrap();
    let (_, doc) = call(&hub.public, get("/issuer-service/did.json")).await;
    let methods = doc["verificationMethod"].as_array().unwrap().iter();
    let ids = methods.map(|m| m["id"].as_str().unwrap().to_string());
    let (_, list) = call(&hub.public, get("/statuslist/bitstring")).await;
    let (_, header, _) = decode_jws_unverified(list.as_str().unwrap()).unwrap();
    (ids.collect(), header["kid"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn a_planned_key_change_keeps_what_was_issued_valid() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    let hub = boot(dir.path(), HolderApproval::Auto);
    let first = hub.state.identity.own_key_id().to_string();
    let credential = hub.issue(&holder).await;
    drop(hub);
    let changed = open_vault(dir.path())
        .change_key(first.split('#').next().unwrap(), KeyChange::Planned)
        .unwrap()
        .unwrap();

    // Twice: the second start must not forget it either.
    for _ in 0..2 {
        let hub = boot(dir.path(), HolderApproval::Auto);
        let (keys, signer) = published(&hub).await;
        assert_eq!(keys, [changed.clone(), first.clone()]);
        assert_eq!(signer, changed);
        let replaced = &hub.state.identity.replaced[0];
        let expires = hub.state.issued.lock().unwrap();
        let expires = expires
            .get(credential["id"].as_str().unwrap())
            .unwrap()
            .expires_at;
        assert_eq!(replaced.signed_until, expires);
    }

    // A credential of the new key doesn't keep the old one, however long it is valid.
    let hub = boot(dir.path(), HolderApproval::Auto);
    let definition = json!({
        "id": "long", "credentialType": "LongCredential", "validity": 1_000_000,
        "attestations": ["membership"],
        "mappings": [{"input": "status", "output": "credentialSubject.status"}],
    });
    let (status, body) = hub
        .admin(Method::POST, "/credentialdefinitions", definition)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let long = hub.issue_as(&holder, "long").await;
    assert!(long["expiresAt"].as_u64() > credential["expiresAt"].as_u64());
    drop(hub);
    let hub = boot(dir.path(), HolderApproval::Auto);
    let signed_until = hub.state.identity.replaced[0].signed_until;
    assert_eq!(Some(signed_until), credential["expiresAt"].as_u64());
    assert_eq!(hub.signed_by(&first).await, [credential["id"].clone()]);
    assert_eq!(hub.signed_by(&changed).await, [long["id"].clone()]);
}

/// The records of an earlier version don't say which key signed: it had one only.
#[tokio::test]
async fn a_credential_of_an_earlier_version_is_the_first_keys() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    let hub = boot(dir.path(), HolderApproval::Auto);
    let did = hub.state.identity.own_did().to_string();
    let first = hub.state.identity.own_key_id().to_string();
    let credential = hub.issue(&holder).await;
    drop(hub);
    {
        let vault = open_vault(dir.path());
        let records = vault.records(&did).unwrap();
        let (id, record) = records.load(Table::Credentials).unwrap().remove(0);
        let mut record: Value = serde_json::from_slice(&record).unwrap();
        assert_eq!(
            record.as_object_mut().unwrap().remove("keyId"),
            Some(json!(first))
        );
        let earlier = Change::Put {
            table: Table::Credentials,
            id,
            record: record.to_string().into_bytes(),
        };
        records.commit(&[earlier]).unwrap();
        vault.change_key(&did, KeyChange::Planned).unwrap();
    }

    let hub = boot(dir.path(), HolderApproval::Auto);
    let signed_until = hub.state.identity.replaced[0].signed_until;
    assert_eq!(Some(signed_until), credential["expiresAt"].as_u64());
    // So that an operator finds what to issue again after a theft.
    assert_eq!(hub.signed_by(&first).await, [credential["id"].clone()]);
}

#[tokio::test]
async fn a_stolen_key_is_no_longer_published() {
    let dir = vault_dir();
    let holder = Holder::spawn().await;
    let hub = boot(dir.path(), HolderApproval::Auto);
    let did = hub.state.identity.own_did().to_string();
    let credential = hub.issue(&holder).await;
    drop(hub);
    let changed = open_vault(dir.path())
        .change_key(&did, KeyChange::Compromised)
        .unwrap()
        .unwrap();

    let hub = boot(dir.path(), HolderApproval::Auto);
    assert_eq!(published(&hub).await, (vec![changed.clone()], changed));
    // The rest is as it was: the holder is still approved, and gets another one.
    assert_eq!(hub.revoke(&credential).await, StatusCode::OK);
    hub.issue(&holder).await;
}
