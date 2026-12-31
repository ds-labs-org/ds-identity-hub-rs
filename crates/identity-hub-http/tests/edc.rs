//! Issues credentials between this hub and the official images of Eclipse EDC, in both directions:
//!
//! - this Issuer Service to EDC's IdentityHub, with a holder that an operator approves;
//! - EDC's IssuerService to this Credential Service.
//!
//! Each runs once per DCP profile. The DCP TCK checks each side against the protocol, and this
//! that the two understand each other.
//!
//! EDC keeps everything in memory here, and takes the tokens of its APIs from [`AuthorizationServer`].
//! As in `dcp_tck.rs`, the hub runs on the host, everything is `host.docker.internal` for everyone, and
//! the ports are fixed since they are in the DIDs. **It listens on all interfaces while it runs.**
//!
//! It needs Docker:
//!
//! ```sh
//! cargo test -p identity-hub-http --test edc -- --ignored --nocapture
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{Json, Router, routing::get};
use dcp_core::{DcpKeyPair, now_secs, sign_jws};
use identity_hub_http::AppState;
use identity_hub_http::config::{Config, HolderApproval, Mode};
use identity_hub_http::issuer_config::IssuerConfig;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use testcontainers::core::{ContainerPort, Host, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, MutexGuard};

/// The release of EDC. Its images have the tag of the version.
const EDC: &str = "1.0.0";
const TYPE: &str = "MembershipCredential";
const ADMIN_TOKEN: &str = "test-admin-token";

const HUB: u16 = 19190;
const AUTHORIZATION_SERVER: u16 = 19191;
const EDC_DID: u16 = 19192;
const EDC_IDENTITY: u16 = 19193;
/// EDC's Storage API, or its Credential Request API.
const EDC_DCP: u16 = 19194;
const EDC_ADMIN: u16 = 19195;
const EDC_STATUS_LIST: u16 = 19196;

/// One test at a time: the ports are fixed.
async fn ports() -> MutexGuard<'static, ()> {
    static PORTS: Mutex<()> = Mutex::const_new(());
    PORTS.lock().await
}

fn url(port: u16) -> String {
    format!("http://host.docker.internal:{port}")
}

fn did(port: u16, path: &str) -> String {
    format!("did:web:host.docker.internal%3A{port}:{path}")
}

/// Aborted when dropped, which frees its port.
struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn serve(port: u16, router: Router) -> Task {
    let address = SocketAddr::from(([0, 0, 0, 0], port));
    // The previous test may still be closing.
    let mut listener = TcpListener::bind(address).await;
    for _ in 0..50 {
        if listener.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        listener = TcpListener::bind(address).await;
    }
    let listener = listener.unwrap_or_else(|e| panic!("port {port}: {e}"));
    Task(tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serves");
    }))
}

/// Calls a server published on this host.
async fn call(
    method: Method,
    url: String,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = reqwest::Client::new().request(method, &url);
    let request = request.bearer_auth(token);
    let request = match body {
        Some(body) => request.json(&body),
        None => request,
    };
    let response = request
        .send()
        .await
        .unwrap_or_else(|e| panic!("{url}: {e}"));
    let status = response.status();
    let text = response.text().await.expect("a body");
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, body)
}

/// [`call`], which has to succeed.
async fn ok(method: Method, url: String, token: &str, body: Option<Value>) -> Value {
    let (status, answer) = call(method, url.clone(), token, body).await;
    assert!(status.is_success(), "{url}: {status} {answer}");
    answer
}

/// Asks again until `done`, for at most 30 seconds.
async fn eventually(
    what: &str,
    mut ask: impl AsyncFnMut() -> Value,
    done: fn(&Value) -> bool,
) -> Value {
    let mut last = Value::Null;
    for _ in 0..120 {
        last = ask().await;
        if done(&last) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{what}: {last}");
}

/// This hub, in one of its modes.
struct Hub {
    state: Arc<AppState>,
    admin: Option<Router>,
    _task: Task,
}

impl Hub {
    async fn start(mode: Mode, change: impl FnOnce(&mut Config)) -> Self {
        let address = SocketAddr::from(([0, 0, 0, 0], HUB));
        let mut config = Config::for_test(mode, address, format!("host.docker.internal:{HUB}"));
        change(&mut config);
        let (state, router) = identity_hub_http::build(config);
        let admin = identity_hub_http::build_admin(&state);
        let _task = serve(HUB, router).await;
        Self {
            state,
            admin,
            _task,
        }
    }
}

/// What signs the tokens that EDC's own APIs want.
struct AuthorizationServer {
    token: String,
    _task: Task,
}

impl AuthorizationServer {
    async fn start() -> Self {
        let key = DcpKeyPair::generate(url(AUTHORIZATION_SERVER));
        let mut jwk = serde_json::to_value(key.did_document(&[])).unwrap()["verificationMethod"][0]
            ["publicKeyJwk"]
            .clone();
        jwk["kid"] = json!(key.own_key_id);
        let keys = json!({ "keys": [jwk] });
        let router = Router::new().route("/jwks", get(async move || Json(keys)));
        let claims = json!({
            "iss": url(AUTHORIZATION_SERVER),
            "sub": "admin",
            "jti": "admin",
            "iat": now_secs(),
            "exp": now_secs() + 600,
            "scope": "identity-api:admin issuer-admin-api:admin",
        });
        Self {
            token: sign_jws(&claims, &key.signing_key(), &key.own_key_id),
            _task: serve(AUTHORIZATION_SERVER, router).await,
        }
    }
}

/// One of EDC's runtimes, with a participant whose id is `name`.
struct Edc {
    did: String,
    token: String,
    _container: ContainerAsync<GenericImage>,
    _authorization_server: AuthorizationServer,
}

impl Edc {
    async fn start(image: &str, name: &str, ports: &[(u16, u16)], service: (&str, String)) -> Self {
        let authorization_server = AuthorizationServer::start().await;
        let token = authorization_server.token.clone();
        let mut container = GenericImage::new(format!("ghcr.io/eclipse-edc/{image}"), EDC.into())
            .with_wait_for(WaitFor::healthcheck())
            .with_host("host.docker.internal", Host::HostGateway)
            .with_env_var("EDC_IAM_OAUTH2_ISSUER", url(AUTHORIZATION_SERVER))
            .with_env_var(
                "EDC_IAM_OAUTH2_JWKS_URL",
                url(AUTHORIZATION_SERVER) + "/jwks",
            )
            .with_env_var("EDC_IAM_DID_WEB_USE_HTTPS", "false")
            .with_env_var("EDC_ENCRYPTION_STRICT", "false")
            .with_env_var(
                "EDC_STATUSLIST_CALLBACK_ADDRESS",
                url(EDC_STATUS_LIST) + "/statuslist",
            );
        for (host, inside) in ports {
            container = container.with_mapped_port(*host, ContainerPort::Tcp(*inside));
        }
        let container = container.start().await.expect("EDC starts");
        let did = did(EDC_DID, name);
        let edc = Self {
            did: did.clone(),
            token,
            _container: container,
            _authorization_server: authorization_server,
        };
        let participant = json!({
            "participantContextId": name,
            "did": did,
            "active": true,
            "scopes": [],
            "serviceEndpoints": [{
                "id": format!("{did}#service"),
                "type": service.0,
                "serviceEndpoint": service.1,
            }],
            "keys": [{
                "keyId": format!("{did}#key"),
                "privateKeyAlias": "key",
                "resourceId": "key",
                "active": true,
                "usage": ["sign_credentials", "sign_presentation", "sign_token"],
                "keyGeneratorParams": { "algorithm": "EC", "curve": "secp256r1" },
            }],
        });
        let participants = format!("http://127.0.0.1:{EDC_IDENTITY}/api/identity/v1/participants");
        ok(Method::POST, participants, &edc.token, Some(participant)).await;
        edc
    }
}

/// The issuer is this hub, and the holder EDC's IdentityHub.
async fn edc_receives_a_credential_of_this_issuer(format: &str) {
    let _ports = ports().await;
    let definitions = json!({
        "attestations": [{
            "id": "membership",
            "attestationType": "static",
            "configuration": { "claims": { "status": "Active" } },
        }],
        "credentialDefinitions": [{
            "id": "membership",
            "credentialType": TYPE,
            "format": format,
            "attestations": ["membership"],
            "mappings": [{
                "input": "status",
                "output": "credentialSubject.membership.status",
                "required": true,
            }],
        }],
    });
    let hub = Hub::start(Mode::IssuerService, |config| {
        config.admin_token = Some(ADMIN_TOKEN.into());
        config.holder_approval = HolderApproval::Manual;
        config.issuer = IssuerConfig::parse(&definitions.to_string()).unwrap();
        config.allowed_outbound_hosts = vec!["host.docker.internal".into()];
    })
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // `{pc}` is `issuer`, in base64.
    let admin = listener.local_addr().unwrap();
    let admin = format!("http://{admin}/v1alpha/participants/aXNzdWVy");
    let router = hub.admin.clone().expect("an admin API");
    let _admin = Task(tokio::spawn(async move {
        axum::serve(listener, router).await.expect("the admin API");
    }));

    let ports = [(EDC_DID, 10100), (EDC_IDENTITY, 15151), (EDC_DCP, 13131)];
    let storage = url(EDC_DCP) + "/api/credentials/v1/participants/holder";
    let edc = Edc::start(
        "identityhub",
        "holder",
        &ports,
        ("CredentialService", storage),
    )
    .await;

    let credentials =
        format!("http://127.0.0.1:{EDC_IDENTITY}/api/identity/v1/participants/holder/credentials");
    let request = json!({
        "issuerDid": hub.state.identity.own_did(),
        "credentials": [{ "format": format, "id": "membership", "type": TYPE }],
    });
    let requests = format!("{credentials}/request");
    ok(Method::POST, requests, &edc.token, Some(request)).await;

    // It waits for the operator.
    let processes = async || {
        let query = format!("{admin}/issuanceprocesses/query");
        ok(Method::POST, query, ADMIN_TOKEN, Some(json!({}))).await
    };
    let waiting = eventually("the request of EDC", processes, |p| p[0].is_object()).await;
    assert_eq!(waiting[0]["state"], "SUBMITTED", "{waiting}");
    assert_eq!(waiting[0]["holderDid"], edc.did, "{waiting}");
    let received = ok(Method::GET, credentials.clone(), &edc.token, None).await;
    assert_eq!(received, json!([]));

    let holders = format!("{admin}/holders");
    let query = format!("{holders}/query");
    let found = ok(Method::POST, query, ADMIN_TOKEN, Some(json!({}))).await;
    let id = found[0]["holderId"].as_str().expect("a holder");
    let mut approve = reqwest::Url::parse(&holders).unwrap();
    approve.path_segments_mut().unwrap().extend([id, "approve"]);
    ok(Method::POST, approve.into(), ADMIN_TOKEN, None).await;

    let delivered = eventually("the delivery", processes, |p| p[0]["state"] != "APPROVED").await;
    assert_eq!(delivered[0]["state"], "DELIVERED", "{delivered}");
    let received = async || ok(Method::GET, credentials.clone(), &edc.token, None).await;
    let received = eventually("EDC's credentials", received, |c| c[0].is_object()).await;
    assert_eq!(received.as_array().unwrap().len(), 1, "{received}");
    assert_eq!(received[0]["issuerId"], hub.state.identity.own_did());
    let credential = &received[0]["verifiableCredential"];
    assert_eq!(credential["format"], format);
    let credential = &credential["credential"];
    assert_eq!(credential["type"], json!(["VerifiableCredential", TYPE]));
    let subject = &credential["credentialSubject"][0];
    assert_eq!(subject["id"], edc.did);
    assert_eq!(subject["membership"]["status"], "Active");
}

/// The issuer is EDC's IssuerService, and the holder this hub.
async fn this_holder_receives_a_credential_of_edc(profile: &str) {
    let _ports = ports().await;
    let hub = Hub::start(Mode::CredentialService, |config| {
        config.trusted_issuer_dids = vec![did(EDC_DID, "issuer")];
        config.known_holder_pids = vec!["our-request".into()];
    })
    .await;
    let holder = hub.state.identity.own_did();

    let ports = [
        (EDC_DID, 10100),
        (EDC_IDENTITY, 15151),
        (EDC_DCP, 13132),
        (EDC_ADMIN, 15152),
        (EDC_STATUS_LIST, 9999),
    ];
    let issuance = "/api/issuance/v1/participants/issuer";
    let service = ("IssuerService", url(EDC_DCP) + issuance);
    let edc = Edc::start("issuerservice", "issuer", &ports, service).await;
    let admin = format!("http://127.0.0.1:{EDC_ADMIN}/api/issuer/v1/participants/issuer");
    for (path, body) in [
        (
            "attestations",
            json!({ "id": "holder", "attestationType": "holder", "configuration": {} }),
        ),
        (
            "holders",
            json!({
                "holderId": "ours",
                "did": holder,
                "name": "Ours",
                "properties": { "status": "Active" },
            }),
        ),
        (
            "credentialdefinitions",
            json!({
                "id": "membership",
                "credentialType": TYPE,
                "profile": profile,
                "validity": 86400,
                "jsonSchema": "{}",
                "jsonSchemaUrl": "https://example.com/schema",
                "attestations": ["holder"],
                "rules": [],
                "mappings": [{
                    "input": "status",
                    "output": "credentialSubject.membership.status",
                    "required": true,
                }],
            }),
        ),
    ] {
        ok(
            Method::POST,
            format!("{admin}/{path}"),
            &edc.token,
            Some(body),
        )
        .await;
    }

    // The component asks, with a token of its hub.
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", "tck-client"),
        ("client_secret", "tck-secret"),
        ("audience", &edc.did),
        (
            "bearer_access_scope",
            "org.eclipse.dspace.dcp.vc.type:MembershipCredential:read",
        ),
    ];
    let token = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{HUB}/sts/token"))
        .form(&form);
    let token = token.send().await.unwrap().error_for_status().unwrap();
    let token: Value = token.json().await.unwrap();
    let request = json!({
        "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
        "type": "CredentialRequestMessage",
        "holderPid": "our-request",
        "credentials": [{ "id": "membership" }],
    });
    let requests = format!("http://127.0.0.1:{EDC_DCP}{issuance}/credentials");
    let token = token["access_token"].as_str().expect("a token");
    ok(Method::POST, requests, token, Some(request)).await;

    let received = async || {
        let received = hub.state.store.credentials_of_types(&[TYPE.to_string()]);
        serde_json::to_value(received).unwrap()
    };
    let received = eventually("our credentials", received, |c| c[0].is_object()).await;
    assert_eq!(received.as_array().unwrap().len(), 1, "{received}");
    let jws = received[0]["payload"].as_str().expect("a JWS");
    let (_, _, claims) = dcp_core::decode_jws_unverified(jws).unwrap();
    // In VC 1.1 the credential is in `vc`.
    let credential = claims.get("vc").unwrap_or(&claims);
    let subject = &credential["credentialSubject"];
    let subject = subject.get(0).unwrap_or(subject);
    assert_eq!(subject["membership"]["status"], "Active", "{claims}");
    assert_eq!(
        claims["iss"].as_str().or(claims["issuer"].as_str()),
        Some(&*edc.did)
    );

    let processes = async || {
        let query = format!("{admin}/issuanceprocesses/query");
        ok(Method::POST, query, &edc.token, Some(json!({}))).await
    };
    let delivered = |p: &Value| p[0]["state"] == "DELIVERED";
    eventually("EDC's process", processes, delivered).await;
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn edc_receives_a_vc_2_0() {
    edc_receives_a_credential_of_this_issuer("VC2_0_JOSE").await;
}

#[cfg(feature = "vc11")]
#[tokio::test]
#[ignore = "needs Docker"]
async fn edc_receives_a_vc_1_1() {
    edc_receives_a_credential_of_this_issuer("VC1_0_JWT").await;
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn this_holder_receives_a_vc_2_0() {
    this_holder_receives_a_credential_of_edc("vc20-bssl/jwt").await;
}

#[cfg(feature = "vc11")]
#[tokio::test]
#[ignore = "needs Docker"]
async fn this_holder_receives_a_vc_1_1() {
    this_holder_receives_a_credential_of_edc("vc11-sl2021/jwt").await;
}
