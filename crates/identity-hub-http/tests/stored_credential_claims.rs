//! 2026-10-16 project audit, finding E2 (HIGH): the Storage API checked
//! that the *deliverer* is a trusted issuer and that each credential's own
//! signature verifies, but not what the credential says. A trusted issuer
//! could store a VC signed by an untrusted DID, already expired, or bound
//! to somebody else, and the Presentation API then handed out every stored
//! credential of the requested type, expired ones and duplicates included.
//!
//! Now each delivered credential must come from a trusted issuer, be bound
//! to this Credential Service's own DID and be inside its validity window;
//! and a presentation leaves out expired credentials and repeats.
//!
//! Real HTTP on loopback: the parties host genuine `did:web` documents and
//! sign genuine ES256 tokens and credentials.

mod common;

use std::sync::Arc;

use axum::routing::get;
use axum::{Json, Router};
use dcp_core::{decode_jws_unverified, now_secs, sign_jws};
use identity_hub_core::identity::ServiceIdentity;
use identity_hub_core::messages::CredentialContainer;
use identity_hub_core::store::StoredCredentialBatch;
use identity_hub_http::AppState;
use identity_hub_http::config::{Config, Mode};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const MEMBERSHIP_SCOPE: &str = "org.eclipse.dspace.dcp.vc.type:MembershipCredential";

/// A party with a real `did:web` document on 127.0.0.1.
async fn spawn_party(segment: &str) -> ServiceIdentity {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let identity = ServiceIdentity::new(&format!("127.0.0.1:{}", addr.port()), segment);
    let doc = identity.did_document(&[]);
    let app = Router::new().route(
        &format!("/{segment}/did.json"),
        get(move || {
            let doc = doc.clone();
            async move { Json(doc) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    identity
}

async fn spawn_credential_service(trusted: &ServiceIdentity) -> (Arc<AppState>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Config::for_test(
        Mode::CredentialService,
        addr,
        format!("127.0.0.1:{}", addr.port()),
    )
    .with_trusted_issuer_dids(vec![trusted.own_did().to_string()]);
    let (state, router) = identity_hub_http::build(config);
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (state, format!("http://{addr}"))
}

/// A MembershipCredential JWT of VC 2.0, or of VC 1.1 if `legacy`, signed by
/// `issuer`, bound to `subject`, with its end relative to now.
fn vc(legacy: bool, issuer: &ServiceIdentity, subject: &str, exp_from_now: i64) -> String {
    let now = now_secs() as i64;
    let mut payload = common::vc2(issuer.own_did(), subject, "MembershipCredential");
    payload["id"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    if legacy {
        payload["@context"] = json!(["https://www.w3.org/2018/credentials/v1"]);
        payload = json!({"iss": issuer.own_did(), "sub": subject, "nbf": now - 60, "vc": payload});
    }
    payload["exp"] = json!(now + exp_from_now);
    sign_jws(
        &payload,
        &issuer.key_pair.signing_key(),
        issuer.own_key_id(),
    )
}

/// `deliverer` sends a `CredentialMessage` carrying `payload` to the
/// Storage API.
async fn deliver(base: &str, service_did: &str, deliverer: &ServiceIdentity, payload: &str) -> u16 {
    deliver_labelled(
        base,
        service_did,
        deliverer,
        payload,
        "MembershipCredential",
    )
    .await
}

/// [`deliver`] with the container's `credentialType` set to `label`.
async fn deliver_labelled(
    base: &str,
    service_did: &str,
    deliverer: &ServiceIdentity,
    payload: &str,
    label: &str,
) -> u16 {
    let now = now_secs();
    let token = sign_jws(
        &json!({
            "iss": deliverer.own_did(), "sub": deliverer.own_did(), "aud": service_did,
            "iat": now, "nbf": now, "exp": now + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
        &deliverer.key_pair.signing_key(),
        deliverer.own_key_id(),
    );
    reqwest::Client::new()
        .post(format!("{base}/credentials"))
        .bearer_auth(token)
        .json(&json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "CredentialMessage",
            "issuerPid": "issuer-pid", "holderPid": "holder-pid", "status": "ISSUED",
            "credentials": [{"credentialType": label, "payload": payload, "format": "jwt"}],
        }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn the_storage_api_refuses_credentials_it_should_not_hold(legacy: bool) {
    let issuer = spawn_party("issuer").await;
    let rogue = spawn_party("rogue").await;
    let (state, base) = spawn_credential_service(&issuer).await;
    let me = state.identity.own_did().to_string();

    for (case, payload) in [
        (
            "signed by an untrusted issuer",
            vc(legacy, &rogue, &me, 3600),
        ),
        ("already expired", vc(legacy, &issuer, &me, -3600)),
        (
            "bound to another holder",
            vc(legacy, &issuer, "did:web:somebody-else.example", 3600),
        ),
    ] {
        assert_eq!(
            deliver(&base, &me, &issuer, &payload).await,
            400,
            "a credential {case} was stored"
        );
    }
    assert!(
        state
            .store
            .credentials_of_types(&["MembershipCredential".into()])
            .is_empty(),
        "nothing was stored"
    );

    assert_eq!(
        deliver(&base, &me, &issuer, &vc(legacy, &issuer, &me, 3600)).await,
        200,
        "a valid credential is still stored"
    );
}

/// 2026-11-01 audit: a container's `credentialType` is the type the
/// credential is filed, trust-checked and presented under, so it must be one
/// of the credential's own `vc.type`. Otherwise a MembershipCredential
/// labelled DataProcessorCredential is stored, the registry is asked about
/// the label, and a verifier asking for a DataProcessorCredential is handed
/// a MembershipCredential.
async fn a_credential_is_stored_only_under_a_type_it_has(legacy: bool) {
    let issuer = spawn_party("issuer").await;
    let (state, base) = spawn_credential_service(&issuer).await;
    let me = state.identity.own_did().to_string();

    let membership = vc(legacy, &issuer, &me, 3600);
    assert_eq!(
        deliver_labelled(&base, &me, &issuer, &membership, "DataProcessorCredential").await,
        400,
        "a MembershipCredential was stored as a DataProcessorCredential"
    );
    assert!(
        state
            .store
            .credentials_of_types(&["DataProcessorCredential".into()])
            .is_empty(),
        "nothing is filed under a type the credential does not have"
    );
    assert_eq!(
        deliver_labelled(&base, &me, &issuer, &membership, "MembershipCredential").await,
        200,
        "the same credential under its own type is stored"
    );
}

/// Credentials already in the store (stored before this check existed, or
/// expired since) are not presented once expired, and a credential stored
/// twice is presented once.
async fn a_presentation_leaves_out_expired_and_repeated_credentials(legacy: bool) {
    let issuer = spawn_party("issuer").await;
    let (state, base) = spawn_credential_service(&issuer).await;
    let me = state.identity.own_did().to_string();
    let valid = vc(legacy, &issuer, &me, 3600);
    let expired = vc(legacy, &issuer, &me, -3600);
    let container = |payload: &str| CredentialContainer {
        credential_type: "MembershipCredential".into(),
        payload: json!(payload),
        format: "jwt".into(),
    };
    state
        .store
        .store(StoredCredentialBatch {
            issuer_pid: "issuer-pid".into(),
            holder_pid: Some("holder-pid".into()),
            status: "ISSUED".into(),
            rejection_reason: None,
            credentials: vec![container(&valid), container(&expired), container(&valid)],
        })
        .unwrap();

    let client = reqwest::Client::new();
    let sts: Value = client
        .post(format!("{base}/sts/token"))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", state.config.sts_client_id.as_str()),
            ("client_secret", state.config.sts_client_secret.as_str()),
            ("audience", me.as_str()),
            ("bearer_access_scope", MEMBERSHIP_SCOPE),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let response = client
        .post(format!("{base}/presentations/query"))
        .bearer_auth(sts["access_token"].as_str().expect("STS token"))
        .json(&json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "PresentationQueryMessage",
            "scope": [MEMBERSHIP_SCOPE],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    let presentations = body["presentation"].as_array().unwrap();
    assert_eq!(presentations.len(), 1);
    let read = |jws: &str| decode_jws_unverified(jws).unwrap().2;
    let presentation = read(presentations[0].as_str().unwrap());
    let (vp, presented) = if legacy {
        (&presentation["vp"], json!([valid]))
    } else {
        let enveloped = json!([{
            "@context": "https://www.w3.org/ns/credentials/v2",
            "id": format!("data:application/vc+jwt,{valid}"),
            "type": "EnvelopedVerifiableCredential",
        }]);
        (&presentation, enveloped)
    };
    assert_eq!(
        vp["verifiableCredential"], presented,
        "only the valid credential, once"
    );
}

macro_rules! for_each_data_model {
    ($($test:ident)*) => {
        mod vc20 {
            $(#[tokio::test]
            async fn $test() {
                super::$test(false).await
            })*
        }
        #[cfg(feature = "vc11")]
        mod vc11 {
            $(#[tokio::test]
            async fn $test() {
                super::$test(true).await
            })*
        }
    };
}
for_each_data_model! {
    the_storage_api_refuses_credentials_it_should_not_hold
    a_credential_is_stored_only_under_a_type_it_has
    a_presentation_leaves_out_expired_and_repeated_credentials
}
