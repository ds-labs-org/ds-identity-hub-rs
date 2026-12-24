//! Signing JWTs whose header `dcp_core::sign_jws` can't write.

use dcp_core::{DcpKeyPair, b64_encode};
use p256::ecdsa::{Signature, signature::Signer};
use serde_json::{Value, json};

/// Signs `payload` as a compact ES256 JWS under an arbitrary protected
/// `header` (`alg` is forced to `ES256`). `dcp_core::sign_jws` only ever
/// writes `{kid, alg}`, and credentials and key proofs need a `typ`.
pub fn sign_jws_with_header(mut header: Value, payload: &Value, key_pair: &DcpKeyPair) -> String {
    header["alg"] = json!("ES256");
    let signing_input = format!(
        "{}.{}",
        b64_encode(header.to_string()),
        b64_encode(payload.to_string())
    );
    let signature: Signature = key_pair.signing_key().sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64_encode(signature.to_bytes()))
}
