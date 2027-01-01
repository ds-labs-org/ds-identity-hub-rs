//! A `did:web`-hosted service identity: a P-256 key pair (via
//! `dcp_core::DcpKeyPair`) plus the machinery to build a DID document that
//! actually satisfies the Decentralized Claims Protocol's own validation
//! rules, not just `dcp_core::DcpKeyPair::did_document`'s bare shape.
//!
//! ## Why this doesn't just call `DcpKeyPair::did_document`
//!
//! `dcp_core::DcpKeyPair::did_document` (extracted from `ds-catalog-broker-rs`,
//! whose own DCP usage never needed this) emits a `verificationMethod` entry
//! with no `authentication`/`assertionMethod`/`capabilityInvocation`
//! verification-relationship arrays. The real DCP spec requires them:
//! `base.protocol.md` ("Validating Self-Issued ID Tokens", step 3) requires
//! the signing key to carry `capabilityInvocation`, and
//! `verifiable.presentation.protocol.md` ("Presentation Validation", step 3)
//! requires a Verifiable Presentation's signing key to carry
//! `authentication`. The real, official `dcp-tck` enforces this directly
//! (see `TestFixtures.assertVerificationRelationship` in
//! `eclipse-dataspacetck/dcp-tck`) - a DID document missing these arrays
//! fails presentation-flow tests even when every signature is otherwise
//! valid. `did_document` below builds the full shape by hand instead.

use std::sync::{Arc, Mutex, PoisonError};

use dcp_core::{DcpKeyPair, now_secs};
use p256::EncodedPoint;
use p256::ecdsa::VerifyingKey;
use serde_json::{Value, json};

use crate::keys::{EphemeralKeys, KeyStore, KeyStoreError, RetiredKey};

/// `@context` entries a DID document needs: the plain DID Core context plus
/// the DCP JSON-LD context (the same combination the spec's own examples
/// use for a document carrying a `CredentialService`/`IssuerService` entry).
const DID_CONTEXT: &[&str] = &[
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/dspace-dcp/v1.0/dcp.jsonld",
];

/// A single `did:web`-hosted identity this process controls: it can sign as
/// this DID, and it serves this DID's own document (see
/// `identity-hub-http`'s `did_document` route) so any resolver - including
/// this same process, for a synthetic counterparty identity - can fetch it.
#[derive(Debug, Clone)]
pub struct ServiceIdentity {
    pub key_pair: DcpKeyPair,
    /// The path this identity's DID document is served under, e.g.
    /// `"credential-service"` for `did:web:<host>:credential-service`,
    /// resolved (per the did:web method) at `GET /credential-service/did.json`,
    /// or `"id/issuer"` for `did:web:<host>:id:issuer`. Empty for
    /// `did:web:<host>`, at `GET /.well-known/did.json`.
    pub did_path: String,
    /// The keys that signed before this one.
    pub replaced: Vec<ReplacedKey>,
    /// See [`Self::announce`].
    next: Arc<Mutex<Option<PublicKey>>>,
}

/// The id of a key, and its two coordinates.
type PublicKey = (String, ([u8; 32], [u8; 32]));

/// A replaced key, which stays in the DID document as long as something that it signed may be read.
#[derive(Debug, Clone)]
pub struct ReplacedKey {
    pub key: RetiredKey,
    /// When the last credential that it signed expires; 0 if it signed none.
    pub signed_until: u64,
}

/// How long the last tokens and presentations of a replaced key may be on their way: they last 5
/// minutes, plus the difference between two clocks.
const TOKENS_SECS: u64 = 3600;
/// How long the last lists of revocations that it signed are valid.
const LISTS_SECS: u64 = 24 * 3600;

impl ReplacedKey {
    fn is_published(&self, now: u64) -> bool {
        now < self.signed_until.max(self.key.stopped_at + LISTS_SECS)
    }

    fn may_have_tokens(&self, now: u64) -> bool {
        now < self.key.stopped_at + TOKENS_SECS
    }
}

/// `did:web:<host, ':' percent-encoded>:<path, ':' for '/'>`.
pub fn did_web(host: &str, path: &str) -> String {
    let mut did = format!("did:web:{}", host.replace(':', "%3A"));
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        did.push(':');
        did.push_str(segment);
    }
    did
}

impl ServiceIdentity {
    /// An identity with a freshly generated key that is never stored, for
    /// tests and throwaway instances. What it signs stops verifying once
    /// this process is gone; see [`with_keys`](Self::with_keys).
    pub fn new(did_host: &str, did_path: impl Into<String>) -> Self {
        Self::with_keys(did_host, did_path, &EphemeralKeys).expect("ephemeral keys never fail")
    }

    /// The identity [`did_web`] names, signing with the key `keys` holds for that DID.
    pub fn with_keys(
        did_host: &str,
        did_path: impl Into<String>,
        keys: &dyn KeyStore,
    ) -> Result<Self, KeyStoreError> {
        let did_path = did_path.into();
        Ok(Self {
            key_pair: keys.load_or_create(&did_web(did_host, &did_path))?,
            did_path,
            replaced: Vec::new(),
            next: Arc::default(),
        })
    }

    /// The path of the DID document, per the did:web method.
    pub fn did_document_path(&self) -> String {
        match self.did_path.as_str() {
            "" => "/.well-known/did.json".to_string(),
            path => format!("/{path}/did.json"),
        }
    }

    pub fn own_did(&self) -> &str {
        &self.key_pair.own_did
    }

    pub fn own_key_id(&self) -> &str {
        &self.key_pair.own_key_id
    }

    /// Publishes the key that signs from the next start, in place of one announced before. Whoever keeps the
    /// DID document for a while knows it by then: EDC does for 5 minutes, and refuses an unknown key.
    pub fn announce(&self, next: &DcpKeyPair) {
        let key = (next.own_key_id.clone(), next.public_key_xy);
        *self.next.lock().unwrap_or_else(PoisonError::into_inner) = Some(key);
    }

    /// The key `key_id`, if a token that it signed for this identity may still be used at `now`.
    pub fn verifying_key(&self, key_id: &str, now: u64) -> Option<VerifyingKey> {
        if key_id == self.own_key_id() {
            return Some(*self.key_pair.signing_key().verifying_key());
        }
        let mut replaced = self.replaced.iter().filter(|k| k.may_have_tokens(now));
        let (x, y) = &replaced.find(|k| k.key.key_id == key_id)?.key.public_key_xy;
        let point = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
        VerifyingKey::from_encoded_point(&point).ok()
    }

    /// Builds this identity's DID document, including the
    /// `authentication`/`assertionMethod`/`capabilityInvocation`
    /// verification-relationship arrays the real DCP spec (and the real TCK)
    /// requires - see this module's doc comment. `services` lets a
    /// Credential Service advertise a `CredentialService` entry (and an
    /// Issuer Service an `IssuerService` entry); a synthetic
    /// STS-counterparty identity that nobody ever looks up services on
    /// passes an empty slice.
    pub fn did_document(&self, services: &[(&str, &str)]) -> Value {
        self.did_document_at(services, now_secs())
    }

    fn did_document_at(&self, services: &[(&str, &str)], now: u64) -> Value {
        let next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let own = (self.own_key_id(), &self.key_pair.public_key_xy);
        let next = next.as_ref().map(|(id, key)| (id.as_str(), key));
        let current: Vec<_> = std::iter::once(own).chain(next).collect();
        let published = self.replaced.iter().filter(|k| k.is_published(now));
        let published = published.map(|k| (k.key.key_id.as_str(), &k.key.public_key_xy));
        let keys: Vec<_> = current.iter().copied().chain(published).collect();
        let proves: Vec<_> = keys.iter().map(|(id, _)| *id).collect();
        let recent = self.replaced.iter().filter(|k| k.may_have_tokens(now));
        let recent = recent.map(|k| k.key.key_id.as_str());
        let acts: Vec<_> = current.iter().map(|k| k.0).chain(recent).collect();
        json!({
            "@context": DID_CONTEXT,
            "id": self.own_did(),
            "verificationMethod": keys.iter().map(|(id, (x, y))| json!({
                "id": id,
                "type": "JsonWebKey2020",
                "controller": self.own_did(),
                "publicKeyJwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": dcp_core::b64_encode(x),
                    "y": dcp_core::b64_encode(y),
                }
            })).collect::<Vec<_>>(),
            "authentication": acts,
            "assertionMethod": proves,
            "capabilityInvocation": acts,
            "service": services.iter().map(|(ty, endpoint)| json!({
                "id": format!("{}#{ty}", self.own_did()),
                "type": ty,
                "serviceEndpoint": endpoint,
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_did_and_its_document_are_at_the_same_path() {
        for (path, did, document) in [
            ("", "did:web:h%3A1", "http://h:1/.well-known/did.json"),
            ("a", "did:web:h%3A1:a", "http://h:1/a/did.json"),
            ("id/a", "did:web:h%3A1:id:a", "http://h:1/id/a/did.json"),
        ] {
            let identity = ServiceIdentity::new("h:1", path);
            assert_eq!(identity.own_did(), did);
            assert_eq!(dcp_core::did_web_to_url(did, true).unwrap(), document);
            assert!(document.ends_with(&identity.did_document_path()));
        }
    }

    #[test]
    fn did_document_carries_verification_relationships() {
        let identity = ServiceIdentity::new("localhost:9999", "credential-service");
        let doc = identity.did_document(&[("CredentialService", "http://localhost:9999")]);
        let key_id = identity.own_key_id();
        assert_eq!(doc["authentication"], json!([key_id]));
        assert_eq!(doc["assertionMethod"], json!([key_id]));
        assert_eq!(doc["capabilityInvocation"], json!([key_id]));
        assert_eq!(doc["service"][0]["type"], json!("CredentialService"));
        assert_eq!(
            doc["service"][0]["serviceEndpoint"],
            json!("http://localhost:9999")
        );
    }

    /// Its replaced key is in the document as long as something that it signed may be read.
    #[test]
    fn a_replaced_key_is_published_until_what_it_signed_has_expired() {
        let old = ServiceIdentity::new("hub.example", "id/issuer");
        let mut identity = ServiceIdentity::new("hub.example", "id/issuer");
        identity.key_pair.own_key_id = format!("{}#dsp-key-2", identity.own_did());
        let signed_until = 10 * DAY;
        identity.replaced = vec![ReplacedKey {
            key: RetiredKey {
                key_id: old.own_key_id().to_string(),
                public_key_xy: old.key_pair.public_key_xy,
                stopped_at: 0,
            },
            signed_until,
        }];
        let (first, second) = (old.own_key_id(), identity.own_key_id());
        let ids = |doc: &Value| -> Vec<String> {
            let methods = doc["verificationMethod"].as_array().unwrap().iter();
            methods
                .map(|m| m["id"].as_str().unwrap().to_string())
                .collect()
        };

        // A token may still be on its way.
        let doc = identity.did_document_at(&[], 60);
        assert_eq!(ids(&doc), [second, first]);
        let old_doc = old.did_document(&[]);
        assert_eq!(
            doc["verificationMethod"][1],
            old_doc["verificationMethod"][0]
        );
        assert_eq!(doc["capabilityInvocation"], json!([second, first]));
        assert!(identity.verifying_key(first, 60).is_some());

        // Then it only proves the credentials.
        let doc = identity.did_document_at(&[], DAY);
        assert_eq!(doc["assertionMethod"], json!([second, first]));
        assert_eq!(doc["authentication"], json!([second]));
        assert_eq!(doc["capabilityInvocation"], json!([second]));
        assert!(identity.verifying_key(first, DAY).is_none());
        assert!(identity.verifying_key(second, DAY).is_some());

        let doc = identity.did_document_at(&[], signed_until);
        assert_eq!(ids(&doc), [second]);
        assert_eq!(doc["assertionMethod"], json!([second]));

        // The lists of revocations that it signed are valid for a day.
        identity.replaced[0].signed_until = 0;
        assert_eq!(ids(&identity.did_document_at(&[], DAY - 1)).len(), 2);
        assert_eq!(ids(&identity.did_document_at(&[], DAY)).len(), 1);
    }

    const DAY: u64 = 24 * 3600;
}
