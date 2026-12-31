//! Where a hosted identity's signing key comes from.
//!
//! A [`KeyStore`] answers one question: the key pair of a DID. It is asked
//! once per identity at startup, and is keyed by DID so that a hub hosting
//! several participants needs no other interface.

use dcp_core::DcpKeyPair;
use p256::ecdsa::{SigningKey, VerifyingKey};

/// A key store that cannot give a usable key. Always fatal at startup:
/// falling back to a fresh key would silently change a published identity.
#[derive(Debug, thiserror::Error)]
#[error("key store: {0}")]
pub struct KeyStoreError(pub String);

/// Gives the signing key of each DID this process hosts.
pub trait KeyStore: Send + Sync {
    /// The key pair of `did`, created on first use. A persistent
    /// implementation returns only once a created key is durably stored, and
    /// fails rather than replace a key it cannot read.
    fn load_or_create(&self, did: &str) -> Result<DcpKeyPair, KeyStoreError>;

    /// The keys that planned changes replaced, the oldest first. For the start of the service of
    /// `did`, at `now`: a key that no start has asked for since its change stopped signing at this one.
    fn retired(&self, _did: &str, _now: u64) -> Result<Vec<RetiredKey>, KeyStoreError> {
        Ok(Vec::new())
    }
}

/// Why the key of a DID changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyChange {
    /// What the replaced key signed stays valid: its public part is kept.
    Planned,
    /// Somebody else may have the key. Nothing of the replaced keys is kept, so that whatever they
    /// signed stops verifying, a forgery and a true credential alike.
    Compromised,
}

/// What is left of a replaced key: it can't sign any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredKey {
    pub key_id: String,
    pub public_key_xy: ([u8; 32], [u8; 32]),
    /// The first start of the service with another key. It signed until then.
    pub stopped_at: u64,
}

/// The id of the key of `did` after `number - 1` changes.
pub fn key_id(did: &str, number: u64) -> String {
    match number {
        1 => format!("{did}#dsp-key"),
        _ => format!("{did}#dsp-key-{number}"),
    }
}

/// A fresh key at each call, never stored: tests and throwaway instances.
#[derive(Debug, Clone, Copy, Default)]
pub struct EphemeralKeys;

impl KeyStore for EphemeralKeys {
    fn load_or_create(&self, did: &str) -> Result<DcpKeyPair, KeyStoreError> {
        Ok(DcpKeyPair::generate(did.to_string()))
    }
}

/// Rebuilds the key pair of `did`, its `number`th, from its stored P-256 scalar.
pub fn key_pair_from_secret(
    did: &str,
    number: u64,
    secret: &[u8; 32],
) -> Result<DcpKeyPair, KeyStoreError> {
    let signing_key = SigningKey::from_bytes(secret.into())
        .map_err(|_| KeyStoreError(format!("the stored key of {did} is not a P-256 key")))?;
    let point = VerifyingKey::from(&signing_key).to_encoded_point(false);
    let x = point.x().expect("uncompressed point has x");
    let y = point.y().expect("uncompressed point has y");
    Ok(DcpKeyPair {
        own_did: did.to_string(),
        // Same fragment as `DcpKeyPair::generate`.
        own_key_id: key_id(did, number),
        signing_key_bytes: *secret,
        public_key_xy: ((*x).into(), (*y).into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:web:hub.example:issuer-service";

    #[test]
    fn a_key_pair_rebuilt_from_its_secret_is_the_same_identity() {
        let original = DcpKeyPair::generate(DID.to_string());
        let rebuilt = key_pair_from_secret(DID, 1, &original.signing_key_bytes).unwrap();
        assert_eq!(rebuilt.own_did, original.own_did);
        assert_eq!(rebuilt.own_key_id, original.own_key_id);
        assert_eq!(rebuilt.public_key_xy, original.public_key_xy);
        assert_eq!(rebuilt.signing_key_bytes, original.signing_key_bytes);
    }

    #[test]
    fn an_invalid_scalar_is_an_error_not_a_panic() {
        // Zero, and a value above the order of the curve.
        assert!(key_pair_from_secret(DID, 1, &[0; 32]).is_err());
        assert!(key_pair_from_secret(DID, 1, &[0xff; 32]).is_err());
    }
}
