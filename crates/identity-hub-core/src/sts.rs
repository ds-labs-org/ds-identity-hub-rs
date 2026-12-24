//! A minimal in-memory Secure Token Service (STS): one client_id and
//! client_secret pair, an OAuth2 `client_credentials` `/sts/token` request
//! and response, and a real ES256-signed Self-Issued ID Token minted from it.
//!
//! ## Whose identity does the minted token carry?
//!
//! The participant's own: the same DID and key as its Credential Service. The
//! client is another component of that participant, typically its control
//! plane, which has no key of its own. A verifier compares the token's issuer
//! with the holder of the credentials it is then shown, so any other identity
//! would be refused. EDC does the same: its control plane only has a client id
//! and a secret (`RemoteSecureTokenService`), and its Identity Hub signs with
//! the participant's key (`EmbeddedSecureTokenService`).
//!
//! **Whoever holds the client secret can act as the participant** towards any
//! other one.
use dcp_core::{now_secs, sign_jws};
use serde::Serialize;

use crate::identity::ServiceIdentity;

pub struct StsConfig {
    pub client_id: String,
    pub client_secret: String,
}

/// Byte-wise comparison whose running time does not depend on *where* the
/// first difference is, so a secret cannot be recovered one byte at a time
/// from response timing. (The length still shows; a secret's length is not
/// the secret.) Used for every operator credential and bearer token check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl StsConfig {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StsError {
    #[error("unsupported_grant_type: only client_credentials is supported")]
    UnsupportedGrantType,
    #[error("invalid_client: unknown client_id/client_secret")]
    InvalidClient,
    #[error("invalid_request: {0}")]
    InvalidRequest(String),
}

/// A `/sts/token` request, already parsed out of its
/// `application/x-www-form-urlencoded` body per
/// `specifications/identity-trust-sts-api.yaml`.
pub struct StsTokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub client_secret: String,
    /// Who the token is for: the DID of the participant it will be sent to.
    pub audience: String,
    /// What that participant may read from this one's Credential Service.
    /// Adds a `token` claim, an access token for it; without a scope there is
    /// none.
    pub bearer_access_scope: Option<String>,
    /// An access token another participant sent, to pass on as the `token`
    /// claim when querying *its* Credential Service.
    pub token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct StsTokenResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub token_type: String,
}

const TOKEN_TTL_SECS: u64 = 300;

/// Validates `req` against `config` and, if valid, mints a Self-Issued ID
/// Token of `participant`.
///
/// The access token in its `token` claim, if a scope asks for one, is from
/// this participant to itself (`iss` = `aud`), and its `sub` is the one party
/// that may present it: `req.audience`. These are the claims EDC's Identity
/// Hub writes and checks.
pub fn issue_token(
    config: &StsConfig,
    participant: &ServiceIdentity,
    req: StsTokenRequest,
) -> Result<StsTokenResponse, StsError> {
    if req.grant_type != "client_credentials" {
        return Err(StsError::UnsupportedGrantType);
    }
    let id_ok = constant_time_eq(req.client_id.as_bytes(), config.client_id.as_bytes());
    let secret_ok = constant_time_eq(
        req.client_secret.as_bytes(),
        config.client_secret.as_bytes(),
    );
    if !(id_ok && secret_ok) {
        return Err(StsError::InvalidClient);
    }
    if req.audience.trim().is_empty() {
        return Err(StsError::InvalidRequest(
            "audience must not be empty".to_string(),
        ));
    }

    let now = now_secs();
    let sign = |claims: &serde_json::Value| {
        sign_jws(
            claims,
            &participant.key_pair.signing_key(),
            participant.own_key_id(),
        )
    };
    let mut payload = serde_json::json!({
        "iss": participant.own_did(),
        "sub": participant.own_did(),
        "aud": req.audience,
        "iat": now,
        "nbf": now,
        "exp": now + TOKEN_TTL_SECS,
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    let access_token = match req.bearer_access_scope {
        Some(scope) => Some(sign(&serde_json::json!({
            "iss": participant.own_did(),
            "sub": req.audience,
            "aud": participant.own_did(),
            "scope": scope,
            "iat": now,
            "exp": now + TOKEN_TTL_SECS,
            "jti": uuid::Uuid::new_v4().to_string(),
        }))),
        None => req.token,
    };
    if let Some(access_token) = access_token {
        payload["token"] = access_token.into();
    }
    let id_token = sign(&payload);
    Ok(StsTokenResponse {
        access_token: id_token,
        expires_in: TOKEN_TTL_SECS,
        token_type: "Bearer".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(tweak: impl FnOnce(&mut StsTokenRequest)) -> Result<StsTokenResponse, StsError> {
        let mut request = StsTokenRequest {
            grant_type: "client_credentials".to_string(),
            client_id: "client-1".to_string(),
            client_secret: "secret-1".to_string(),
            audience: "did:web:verifier.example".to_string(),
            bearer_access_scope: None,
            token: None,
        };
        tweak(&mut request);
        issue_token(
            &StsConfig::new("client-1", "secret-1"),
            &ServiceIdentity::new("localhost:9999", "credential-service"),
            request,
        )
    }

    // What the tokens hold is tested over HTTP: identity-hub-http,
    // `tests/participant_sts.rs`.
    #[test]
    fn only_the_client_with_its_secret_gets_a_token() {
        assert_eq!(issue(|_| {}).unwrap().token_type, "Bearer");
        let refused = issue(|r| r.client_secret = "wrong".to_string());
        assert!(matches!(refused, Err(StsError::InvalidClient)));
        let refused = issue(|r| r.client_id = "other".to_string());
        assert!(matches!(refused, Err(StsError::InvalidClient)));
    }

    #[test]
    fn unusable_requests_are_refused() {
        let refused = issue(|r| r.grant_type = "password".to_string());
        assert!(matches!(refused, Err(StsError::UnsupportedGrantType)));
        let refused = issue(|r| r.audience = " ".to_string());
        assert!(matches!(refused, Err(StsError::InvalidRequest(_))));
    }
}
