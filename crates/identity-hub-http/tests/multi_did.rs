//! One process that hosts an issuer and two holders: each has its DID, its key, its token service
//! and its credentials, at its own paths.
#![cfg(feature = "multi-did")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use identity_hub_core::keys::EphemeralKeys;
use identity_hub_core::records::Vault;
use identity_hub_http::{AppState, Config, Mode, build_together};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const ISSUER: usize = 0;
const MATRIX: usize = 1;
const PARTICIPANT: usize = 2;

struct Hub {
    addr: SocketAddr,
    states: Vec<Arc<AppState>>,
    http: reqwest::Client,
}

fn services(addr: SocketAddr) -> Vec<Config> {
    let issuer = format!("did:web:{}:id:issuer", addr.to_string().replace(':', "%3A"));
    let service = |mode, name: &str, did_path: &str| {
        let mut config = Config::for_test(mode, addr, addr.to_string())
            .with_trusted_issuer_dids(vec![issuer.clone()]);
        config.did_path = did_path.to_string();
        config.endpoint_path = format!("/dcp/{name}");
        config.sts_client_id = name.to_string();
        config.sts_client_secret = format!("secret of {name}");
        config
    };
    vec![
        service(Mode::IssuerService, "issuer", "id/issuer"),
        service(Mode::CredentialService, "matrix", "id/matrix"),
        service(Mode::CredentialService, "participant", ""),
    ]
}

async fn boot(vault: &dyn Vault) -> Hub {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (states, router) = build_together(services(addr), vault).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let http = reqwest::Client::new();
    Hub { addr, states, http }
}

impl Hub {
    fn did(&self, service: usize) -> &str {
        self.states[service].identity.own_did()
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let url = format!("http://{}{path}", self.addr);
        let response = self.http.get(url).send().await.unwrap();
        (response.status(), response.json().await.unwrap_or_default())
    }

    /// Asks the token service at `path` for a token, as the client `name`.
    async fn token(&self, path: &str, name: &str, audience: &str, scope: &str) -> Option<String> {
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", name),
            ("client_secret", &format!("secret of {name}")),
            ("audience", audience),
            ("bearer_access_scope", scope),
        ];
        let url = format!("http://{}/dcp/{path}/sts/token", self.addr);
        let response = self.http.post(url).form(&form).send().await.unwrap();
        let body: Value = response.json().await.unwrap();
        body["access_token"].as_str().map(String::from)
    }

    async fn post(&self, path: &str, token: &str, body: &Value) -> reqwest::Response {
        let url = format!("http://{}{path}", self.addr);
        let request = self.http.post(url).bearer_auth(token).json(body);
        request.send().await.unwrap()
    }

    fn held(&self, service: usize) -> usize {
        self.states[service].store.all().len()
    }
}

const SCOPE: &str = "org.eclipse.dspace.dcp.vc.type:MembershipCredential:read";

#[tokio::test]
async fn each_did_has_its_document_which_says_where_its_endpoints_are() {
    let hub = boot(&EphemeralKeys).await;
    let mut keys = Vec::new();
    for (path, service, kind, endpoint) in [
        ("/id/issuer/did.json", ISSUER, "IssuerService", "issuer"),
        ("/id/matrix/did.json", MATRIX, "CredentialService", "matrix"),
        (
            "/.well-known/did.json",
            PARTICIPANT,
            "CredentialService",
            "participant",
        ),
    ] {
        // Where the DID says.
        let url = dcp_core::did_web_to_url(hub.did(service), true).unwrap();
        assert_eq!(url, format!("http://{}{path}", hub.addr));
        let (status, document) = hub.get(path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(document["id"], hub.did(service));
        assert_eq!(document["service"][0]["type"], kind);
        let base = format!("http://{}/dcp/{endpoint}", hub.addr);
        assert_eq!(document["service"][0]["serviceEndpoint"], base);
        keys.push(document["verificationMethod"][0]["publicKeyJwk"].clone());
    }
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);

    // Nothing at the paths of a hub with one identity.
    for path in [
        "/credential-service/did.json",
        "/issuer-service/did.json",
        "/metadata",
    ] {
        assert_eq!(hub.get(path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    let (_, metadata) = hub.get("/dcp/issuer/metadata").await;
    assert_eq!(metadata["issuer"], hub.did(ISSUER));
    let (status, _) = hub.get("/dcp/issuer/statuslist/bitstring").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_token_service_gives_the_tokens_of_its_identity_to_its_client_only() {
    let hub = boot(&EphemeralKeys).await;
    let token = hub.token("matrix", "matrix", "did:web:x", SCOPE).await;
    let (_, _, claims) = dcp_core::decode_jws_unverified(&token.unwrap()).unwrap();
    assert_eq!(claims["iss"], hub.did(MATRIX));
    for (path, client) in [
        ("matrix", "participant"),
        ("participant", "matrix"),
        ("issuer", "matrix"),
    ] {
        let token = hub.token(path, client, "did:web:x", SCOPE).await;
        assert_eq!(token, None, "{client} at {path}");
    }
}

#[tokio::test]
async fn a_credential_goes_from_the_issuer_to_the_one_who_asked() {
    let hub = boot(&EphemeralKeys).await;
    let request = json!({
        "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
        "type": "CredentialRequestMessage",
        "holderPid": "pid",
        "credentials": [{"id": "membership-credential"}],
    });
    let issuer = hub.did(ISSUER);
    let token = hub.token("matrix", "matrix", issuer, SCOPE).await.unwrap();
    let response = hub.post("/dcp/issuer/credentials", &token, &request).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    // It can be followed as it is.
    let location = response.headers()["location"].to_str().unwrap();
    assert!(location.starts_with("/dcp/issuer/requests/"), "{location}");

    let deadline = Instant::now() + Duration::from_secs(15);
    while hub.held(MATRIX) == 0 {
        assert!(Instant::now() < deadline, "never delivered");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!((hub.held(MATRIX), hub.held(PARTICIPANT)), (1, 0));

    // The participant asks matrix for it, with the access that matrix gave it.
    let query = json!({
        "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
        "type": "PresentationQueryMessage",
        "scope": [SCOPE],
    });
    let given = hub
        .token("matrix", "matrix", hub.did(PARTICIPANT), SCOPE)
        .await;
    let (_, _, given) = dcp_core::decode_jws_unverified(&given.unwrap()).unwrap();
    let key = &hub.states[PARTICIPANT].identity;
    let now = dcp_core::now_secs();
    let ask = |audience: &str, jti: &str| {
        let claims = json!({
            "iss": key.own_did(), "sub": key.own_did(), "aud": audience, "jti": jti,
            "iat": now, "nbf": now, "exp": now + 60, "token": given["token"],
        });
        dcp_core::sign_jws(&claims, &key.key_pair.signing_key(), key.own_key_id())
    };
    let path = "/dcp/matrix/presentations/query";
    let response = hub.post(path, &ask(hub.did(MATRIX), "1"), &query).await;
    assert_eq!(response.status(), StatusCode::OK);
    let answer: Value = response.json().await.unwrap();
    let presentation = answer["presentation"][0].as_str().unwrap();
    let (_, _, claims) = dcp_core::decode_jws_unverified(presentation).unwrap();
    assert_eq!(claims["iss"], hub.did(MATRIX));

    // A token for one identity is nothing at another, though they share a process.
    let response = hub
        .post(path, &ask(hub.did(PARTICIPANT), "2"), &query)
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// The issuer's identifier has a path, so its metadata is under `/.well-known/`, before that path.
#[cfg(feature = "oid4vci")]
#[tokio::test]
async fn the_oid4vci_metadata_is_where_a_wallet_looks_for_it() {
    let hub = boot(&EphemeralKeys).await;
    let (status, metadata) = hub
        .get("/.well-known/openid-credential-issuer/dcp/issuer")
        .await;
    assert_eq!(status, StatusCode::OK);
    let base = format!("http://{}/dcp/issuer", hub.addr);
    assert_eq!(metadata["credential_issuer"], base);
    assert_eq!(
        metadata["credential_endpoint"],
        format!("{base}/oid4vci/credential")
    );
    let (status, server) = hub
        .get("/.well-known/oauth-authorization-server/dcp/issuer")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(server["issuer"], base);

    // The wallet of matrix redeems an offer of the issuer.
    let offer = |path: &str, name: &str, body: Value| {
        let url = format!("http://{}/dcp/{path}", hub.addr);
        let request = hub.http.post(url).json(&body);
        request
            .basic_auth(name, Some(format!("secret of {name}")))
            .send()
    };
    let made = offer("issuer/oid4vci/offers", "issuer", json!({}))
        .await
        .unwrap();
    let made: Value = made.json().await.unwrap();
    let body = json!({"credential_offer": made["credential_offer"]});
    let redeemed = offer("matrix/oid4vci/wallet/offers", "matrix", body)
        .await
        .unwrap();
    assert_eq!(redeemed.status(), StatusCode::OK);
    assert_eq!((hub.held(MATRIX), hub.held(PARTICIPANT)), (1, 0));
}

#[cfg(feature = "vault-oxdb")]
#[tokio::test]
async fn one_vault_keeps_the_key_of_each() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, [7; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let addr: SocketAddr = "127.0.0.1:18097".parse().unwrap();
    let keys = |dir: &std::path::Path| {
        let deadline = Instant::now() + Duration::from_secs(10);
        let vault = loop {
            match identity_hub_vault_oxdb::OxdbVault::open(&dir.join("vault"), &key) {
                Ok(vault) => break vault,
                Err(e) => assert!(Instant::now() < deadline, "{e}"),
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let (states, _) = build_together(services(addr), &vault).unwrap();
        let of = states.iter().map(|s| s.identity.key_pair.public_key_xy);
        of.collect::<Vec<_>>()
    };
    let before = keys(dir.path());
    assert_eq!(keys(dir.path()), before);
    assert!(before[0] != before[1] && before[1] != before[2]);
}
