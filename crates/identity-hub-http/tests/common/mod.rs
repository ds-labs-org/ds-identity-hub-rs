//! VC 2.0 credentials and presentations for tests about something else.
#![allow(dead_code)] // each test file uses its own part

pub mod program;

use dcp_core::{DcpKeyPair, decode_jws_unverified, now_secs, sign_jws};
use serde_json::{Value, json};

/// The payload of a VC 2.0 credential of `types` that `issuer` gave `subject`.
pub fn vc2(issuer: &str, subject: &str, credential_type: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", credential_type],
        "issuer": issuer,
        "credentialSubject": {"id": subject},
        "iat": now_secs(),
        "exp": now_secs() + 300,
    })
}

/// A credential recognizable by `marker` in [`returned_markers`].
pub fn marked_credential(marker: &str) -> String {
    let key = DcpKeyPair::generate("did:web:issuer.example".to_string());
    let mut vc = vc2(&key.own_did, "did:web:holder.example", "Any");
    vc["id"] = json!(marker);
    sign_jws(&vc, &key.signing_key(), &key.own_key_id)
}

/// The [`marked_credential`]s in a `PresentationResponseMessage`.
pub fn returned_markers(response: &Value) -> Vec<String> {
    let payload = |jws: &str| decode_jws_unverified(jws).expect("a JWS").2;
    let presentations = response["presentation"].as_array().expect("an array");
    presentations
        .iter()
        .flat_map(|presentation| {
            let vp = payload(presentation.as_str().expect("a JWS string"));
            vp["verifiableCredential"].as_array().unwrap().clone()
        })
        .map(|vc| {
            let enveloped = vc["id"].as_str().expect("an enveloped credential");
            let (_, jws) = enveloped.split_once("vc+jwt,").expect("a data URL");
            payload(jws)["id"].as_str().unwrap().to_string()
        })
        .collect()
}
