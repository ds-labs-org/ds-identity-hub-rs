//! The Secure Token Service gives a participant's own components, such as
//! its control plane, tokens in the participant's name: the same DID that
//! holds the credentials. A verifier refuses anything else, since EDC
//! compares the token's issuer with the holder of the presentation
//! (`DcpIdentityService.verifyPresentationIssuer`).
//!
//! The requests and tokens are those of EDC 1.0.0: `RemoteSecureTokenService`
//! in its control plane, `EmbeddedSecureTokenService` in its Identity Hub.

use identity_hub_http::{Config, Mode, build};
use serde_json::{Value, json};
use tower::ServiceExt;

const VERIFIER: &str = "did:web:verifier.example";
const SCOPE: &str = "org.eclipse.dspace.dcp.vc.type:MembershipCredential:read";

/// The claims and `kid` of the token the STS answers with, and of the
/// participant it should be from.
async fn token(extra: &[(&str, &str)]) -> (Value, Value, String, String) {
    let bind = "127.0.0.1:18098".parse().unwrap();
    let config = Config::for_test(Mode::CredentialService, bind, "hub.example");
    let (state, router) = build(config);
    let mut form = vec![
        ("grant_type", "client_credentials"),
        ("client_id", state.config.sts_client_id.as_str()),
        ("client_secret", state.config.sts_client_secret.as_str()),
        ("audience", VERIFIER),
    ];
    form.extend_from_slice(extra);
    let body = form
        .iter()
        .map(|(name, value)| format!("{name}={}", value.replace(':', "%3A")))
        .collect::<Vec<_>>()
        .join("&");
    let request = axum::http::Request::post("/sts/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(body))
        .unwrap();
    let answer = router.oneshot(request).await.unwrap();
    assert_eq!(answer.status().as_u16(), 200);
    let answer = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
    let answer: Value = serde_json::from_slice(&answer.unwrap()).unwrap();
    let token = answer["access_token"].as_str().unwrap();
    let key = *state.identity.key_pair.signing_key().verifying_key();
    dcp_core::verify_jws_signature(token, &key).expect("signed with the participant's key");
    let (_, header, claims) = dcp_core::decode_jws_unverified(token).unwrap();
    (
        header,
        claims,
        state.identity.own_did().to_string(),
        state.identity.own_key_id().to_string(),
    )
}

#[tokio::test]
async fn a_token_is_from_the_participant_itself() {
    let (header, claims, did, kid) = token(&[]).await;
    assert_eq!(header["kid"], kid);
    assert_eq!((&claims["iss"], &claims["sub"]), (&json!(did), &json!(did)));
    assert_eq!(claims["aud"], VERIFIER);
    assert_eq!(claims.get("token"), None);
}

/// Meant for the participant's own Credential Service, and only when the
/// verifier it was sent to presents it.
#[tokio::test]
async fn a_scope_adds_an_access_token_for_the_verifier() {
    let (_, claims, did, kid) = token(&[("bearer_access_scope", SCOPE)]).await;
    let nested = claims["token"].as_str().expect("an access token");
    let (_, header, nested) = dcp_core::decode_jws_unverified(nested).unwrap();
    assert_eq!(header["kid"], kid);
    assert_eq!((&nested["iss"], &nested["aud"]), (&json!(did), &json!(did)));
    assert_eq!(nested["sub"], VERIFIER);
    assert_eq!(nested["scope"], SCOPE);
}

/// To query another participant's Credential Service, the token carries the
/// access token that participant sent.
#[tokio::test]
async fn an_access_token_from_another_participant_is_passed_on() {
    let (_, claims, did, _) = token(&[("token", "their.access.token")]).await;
    assert_eq!(claims["iss"], did);
    assert_eq!(claims["token"], "their.access.token");
}
