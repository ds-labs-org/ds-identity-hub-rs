//! With the `vault-oxnative` feature, a hub restarted on the same vault is
//! the same identity: same DID document, and what it signed still verifies.
#![cfg(feature = "vault-oxnative")]

use std::path::Path;

use axum::body::{Body, to_bytes};
use axum::http::Request;
use dcp_core::{jwk_to_verifying_key, sign_jws, verify_jws_signature};
use identity_hub_http::{Config, Mode, build, build_with_keys};
use identity_hub_vault_oxnative::OxnativeVault;
use serde_json::{Value, json};
use tower::ServiceExt;

const PATHS: [&str; 2] = ["/issuer-service/did.json", "/sts-party/did.json"];

fn config() -> Config {
    Config::for_test(
        Mode::IssuerService,
        "127.0.0.1:18099".parse().unwrap(),
        "hub.example",
    )
}

/// Boots a hub on the vault, returns its two DID documents and a token
/// signed with its own key, then shuts it down.
async fn run(dir: &Path) -> ([Value; 2], String) {
    let vault = OxnativeVault::open(&dir.join("vault"), &dir.join("key")).unwrap();
    let (state, router) = build_with_keys(config(), &vault).unwrap();
    let token = sign_jws(
        &json!({"iss": state.identity.own_did()}),
        &state.identity.key_pair.signing_key(),
        state.identity.own_key_id(),
    );
    (documents(router).await, token)
}

async fn documents(router: axum::Router) -> [Value; 2] {
    let mut documents = [Value::Null, Value::Null];
    for (document, path) in documents.iter_mut().zip(PATHS) {
        let response = router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(response.status().is_success(), "{path}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        *document = serde_json::from_slice(&body).unwrap();
    }
    documents
}

#[tokio::test]
async fn a_restarted_hub_keeps_its_identities() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, [7; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (before, token) = run(dir.path()).await;
    let (after, _) = run(dir.path()).await;
    assert_eq!(before, after);

    // A token signed before the restart verifies with the key published after.
    let jwk = serde_json::from_value(after[0]["verificationMethod"][0]["publicKeyJwk"].clone());
    let key = jwk_to_verifying_key(&jwk.unwrap()).unwrap();
    verify_jws_signature(&token, &key).unwrap();
}

/// Control: without a vault the same restart does change the keys.
#[tokio::test]
async fn without_a_vault_each_start_has_new_keys() {
    let (_, first) = build(config());
    let (_, second) = build(config());
    assert_ne!(documents(first).await, documents(second).await);
}
