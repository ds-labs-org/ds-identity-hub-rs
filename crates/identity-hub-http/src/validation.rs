//! Message-content/business-logic validation for the Storage API
//! (`POST /credentials`) and Credential Offer API (`POST /offers`) -
//! distinct from, and applied *after*, `crate::auth`'s Self-Issued ID Token
//! checks (`verify_bearer_token`/`check_trusted_issuer`): every case this
//! module handles presents a genuinely valid, genuinely trusted token, so
//! what's being rejected is the *message itself*, not who sent it. See
//! `../../ARCHITECTURE.md`'s "What's simplified or stubbed" ("No
//! message-content/business-logic validation...") for the four gaps this
//! closes, and `crate::handlers::storage_write`/`credential_offer` for how
//! they're wired in. Investigated by decompiling the real
//! `eclipsedataspacetck/dcp-tck-runtime:latest`'s own
//! `org.eclipse.dataspacetck.dcp.verification.issuance.cs.CredentialIssuanceTest`/
//! `CredentialOfferTest` and their shared `org.eclipse.dataspacetck.dcp.system.cs`
//! model classes, not guessed from test names alone.

use std::collections::{HashMap, HashSet};

use dcp_core::DidDocument;
use serde_json::Value;

use identity_hub_core::credential::{CredentialFormat, JwtCredential};
use identity_hub_core::messages::{CredentialContainer, CredentialObject, IssuerMetadata};

use crate::outbound::OutboundPolicy;

/// `CredentialMessage.status` values this bootstrap recognizes - the same
/// two the real TCK's own (decompiled)
/// `org.eclipse.dataspacetck.dcp.system.cs.CredentialMessage.validate()`
/// checks against: `"ISSUED"` (delivery succeeded) and `"REJECTED"` (the
/// issuer declined, with `rejectionReason` carrying why).
const VALID_CREDENTIAL_MESSAGE_STATUSES: &[&str] = &["ISSUED", "REJECTED"];

#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error(
        "credential message status '{0}' is not one of the recognized values (ISSUED, REJECTED)"
    )]
    InvalidStatus(String),
    #[error("holderPid '{0}' does not match a request this service was configured to expect")]
    UnknownHolderPid(String),
    #[error("a credential's own embedded proof could not be verified: {0}")]
    UnverifiableProof(String),
    #[error("credential format '{0}' cannot be verified by this service")]
    UnsupportedCredentialFormat(String),
    #[error("a CredentialOfferMessage must offer at least one credential")]
    EmptyCredentials,
    #[error("offered credential id '{0}' does not match the issuer's own known catalog")]
    UnknownCredentialId(String),
    #[error("could not resolve the offering issuer's own credential catalog: {0}")]
    CatalogUnavailable(String),
    #[error("credential issuer '{0}' is not a trusted issuer")]
    UntrustedCredentialIssuer(String),
    #[error("credential is bound to '{0}', not to this service")]
    ForeignSubject(String),
    #[error("credential is outside its validity period")]
    OutsideValidity,
    #[error("credentialType '{0}' is not one of the credential's own types")]
    TypeNotInCredential(String),
}

/// `format` labels that say the credential is a JWT but not of which data
/// model: what this hub sent until 2026-12-25, and OID4VCI's identifiers.
const GENERIC_JWT_LABELS: &[&str] = &["jwt", "jwt_vc_json", "vc+jwt"];

/// How far the start of a credential's validity may be ahead of this clock.
pub(crate) const CLOCK_SKEW_SECS: u64 = 60;

/// What a JWT-format credential delivered to the Storage API says about
/// itself ([`JwtCredential`] says where, per data model), checked after
/// [`verify_credential_proofs`] has verified its signature (2026-10-16
/// project audit, E2): its issuer must be on
/// `trusted_issuer_dids` (`None` when a trusted issuers registry checks
/// each credential's issuer instead), it must be bound to this Credential
/// Service's own DID, and `now` must be inside its validity period. Before
/// this, a trusted deliverer could store a credential signed by anybody,
/// already expired, or belonging to another holder, and the Presentation
/// API would hand it out as this holder's. The container's `credentialType`
/// must also be one of the credential's own types (2026-11-01 audit):
/// it is the type the registry is asked about and presentations select by.
pub fn check_credential_claims(
    credentials: &[CredentialContainer],
    own_did: &str,
    trusted_issuer_dids: Option<&[String]>,
    now: u64,
) -> Result<(), ValidationError> {
    for container in credentials {
        let jws = container.payload.as_str().ok_or_else(|| {
            ValidationError::UnverifiableProof(
                "a jwt-format credential's payload must be a JWS string".to_string(),
            )
        })?;
        let (_, _, payload) =
            dcp_core::decode_jws_unverified(jws).map_err(ValidationError::UnverifiableProof)?;
        let credential =
            JwtCredential::read(&payload).map_err(ValidationError::UnverifiableProof)?;
        if !credential
            .types()
            .contains(&container.credential_type.as_str())
        {
            return Err(ValidationError::TypeNotInCredential(
                container.credential_type.clone(),
            ));
        }
        let issuer = credential
            .issuer()
            .map_err(ValidationError::UnverifiableProof)?;
        if let Some(trusted) = trusted_issuer_dids
            && !trusted.iter().any(|t| t == issuer)
        {
            return Err(ValidationError::UntrustedCredentialIssuer(
                issuer.to_string(),
            ));
        }
        if let Some(subject) = credential.foreign_subject(own_did) {
            return Err(ValidationError::ForeignSubject(subject.to_string()));
        }
        if !credential.is_valid_at(now, CLOCK_SKEW_SECS) {
            return Err(ValidationError::OutsideValidity);
        }
    }
    Ok(())
}

/// `CredentialMessage.status` must be one of [`VALID_CREDENTIAL_MESSAGE_STATUSES`] -
/// closes the real TCK's own
/// `cs_06_05_01_credentialMessage_invalidStatus`/`cs_06_06_01_credentialOfferMessage_invalidStatus`-style
/// gap: before this check existed, `storage_write` stored a batch with any
/// `status` string at all, "INVALID_STATUS" included.
pub fn validate_status(status: &str) -> Result<(), ValidationError> {
    if VALID_CREDENTIAL_MESSAGE_STATUSES.contains(&status) {
        Ok(())
    } else {
        Err(ValidationError::InvalidStatus(status.to_string()))
    }
}

/// `holderPid` must match a value this service was configured to expect -
/// see `Config::known_holder_pids`'s doc comment for why an empty list
/// (this bootstrap's permissive default) means no restriction is
/// configured, checking *which request* a message claims to answer rather
/// than *who* sent it - that's `crate::auth::check_trusted_issuer`'s job,
/// and, unlike this check, it now denies by default (2026-09-20 fix; see
/// its own doc comment). `known_holder_pids` itself is deliberately out of
/// scope for that fix and keeps its permissive empty-means-unrestricted
/// default.
pub fn check_known_holder_pid(
    holder_pid: &str,
    known_holder_pids: &[String],
) -> Result<(), ValidationError> {
    if known_holder_pids.is_empty() || known_holder_pids.iter().any(|known| known == holder_pid) {
        Ok(())
    } else {
        Err(ValidationError::UnknownHolderPid(holder_pid.to_string()))
    }
}

/// The DID documents of issuers, by DID.
pub type Issuers = HashMap<String, DidDocument>;

/// Whether `credential` is of one of `issuers`, whose DID document no longer has the key that signed it:
/// after a theft, the issuer withdraws it. Nobody can verify this credential any more, and a verifier like
/// EDC refuses all that is presented with it.
pub fn is_disowned(credential: &CredentialContainer, issuers: &Issuers) -> bool {
    let Some(jws) = credential.payload.as_str() else {
        return false;
    };
    let Ok((_, header, payload)) = dcp_core::decode_jws_unverified(jws) else {
        return false;
    };
    let read = JwtCredential::read(&payload);
    let issuer = read.as_ref().ok().and_then(|c| c.issuer().ok());
    issuer
        .and_then(|issuer| issuers.get(issuer))
        .is_some_and(|document| verify_proof(jws, &header, document).is_err())
}

/// Checks the signature of `jws` with the key of `issuer` that its `header` names.
fn verify_proof(jws: &str, header: &Value, issuer: &DidDocument) -> Result<(), String> {
    let kid = header.get("kid").and_then(Value::as_str);
    let kid = kid.ok_or("credential JWS has no kid header")?;
    let key = dcp_core::find_verifying_key(issuer, kid)?;
    dcp_core::verify_jws_signature(jws, &key)
}

/// Genuinely verifies every JWT-format credential container's own embedded
/// JWS proof: resolves the credential's own `iss` claim's `did:web`
/// document, finds the verification method named by the JWS `kid` header,
/// and checks the signature against it - reusing exactly the primitives
/// `crate::auth::verify_bearer_token` already uses for the *outer*
/// Self-Issued ID Token envelope (`dcp_core::{resolve_did,
/// find_verifying_key, verify_jws_signature}`), not a reimplementation.
/// Before this check existed, a `CredentialMessage`'s embedded credentials
/// were stored unconditionally, so a forwarded or forged credential (signed
/// by someone other than the party it claims to be from) was accepted just
/// as readily as a genuine one.
///
/// **Closed set, not a skip** (2026-09-20 independent security audit, HIGH:
/// see `../../ARCHITECTURE.md`, "What's simplified or stubbed", and
/// `storage_write_default_posture.rs`): a container whose `format` (after
/// trimming) names a JWT is the one shape this service can actually verify,
/// and takes the path below. Every other
/// value - `"ldp_vc"`, an empty string, anything - is rejected outright
/// with [`ValidationError::UnsupportedCredentialFormat`] *before* its
/// `payload` is ever inspected, rather than being stored unverified as
/// before. Before this fix, `handlers::build_presentation` would later copy
/// such a stored `payload` verbatim into a Verifiable Presentation signed
/// with this service's own key - turning the Storage API into a signing
/// oracle for arbitrary attacker-supplied JSON.
///
/// Labels are matched exactly (a substring match on `"jwt"` until
/// 2026-12-25 let a build without VC 1.1 take a VC 2.0 credential labelled
/// `vc11-sl2021/jwt`): the names and profile aliases, which are also those of
/// the real TCK's own `CredentialFormat` enum (read out of
/// `/app/tck-runtime.jar`), and [`GENERIC_JWT_LABELS`].
///
/// Returns the issuers with the DID documents it read, for [`is_disowned`].
pub async fn verify_credential_proofs(
    http: &reqwest::Client,
    credentials: &[CredentialContainer],
    insecure_http: bool,
    outbound: &OutboundPolicy,
) -> Result<Issuers, ValidationError> {
    let mut issuers = Issuers::new();
    for container in credentials {
        // A label naming one format holds the credential to it, as in EDC.
        let labelled = CredentialFormat::parse(&container.format);
        if labelled.is_none() && !GENERIC_JWT_LABELS.contains(&container.format.trim()) {
            return Err(ValidationError::UnsupportedCredentialFormat(
                container.format.clone(),
            ));
        }
        let jws = container.payload.as_str().ok_or_else(|| {
            ValidationError::UnverifiableProof(
                "a jwt-format credential's payload must be a JWS string".to_string(),
            )
        })?;
        let (_, header, payload) =
            dcp_core::decode_jws_unverified(jws).map_err(ValidationError::UnverifiableProof)?;
        let credential =
            JwtCredential::read(&payload).map_err(ValidationError::UnverifiableProof)?;
        if labelled.is_some_and(|format| format != credential.format) {
            return Err(ValidationError::UnverifiableProof(format!(
                "a credential labelled '{}' is a {} one",
                container.format,
                credential.format.name()
            )));
        }
        let vc_issuer = credential
            .issuer()
            .map_err(ValidationError::UnverifiableProof)?;
        // The credential's own issuer is data carried inside a message body
        // this service did not author - checked before `resolve_did`,
        // mirroring `auth::verify_bearer_token`'s ordering for the same
        // reason (2026-09-20 audit, outbound request confinement).
        outbound
            .check_did(vc_issuer, insecure_http)
            .map_err(|e| ValidationError::UnverifiableProof(e.to_string()))?;
        let issuer_doc = dcp_core::resolve_did(http, vc_issuer, insecure_http)
            .await
            .map_err(ValidationError::UnverifiableProof)?;
        verify_proof(jws, &header, &issuer_doc).map_err(ValidationError::UnverifiableProof)?;
        issuers.insert(vc_issuer.to_string(), issuer_doc);
    }
    Ok(issuers)
}

/// Validates a `CredentialOfferMessage`'s own `credentials` array: it must
/// be non-empty, and every *sparse* entry (id only, no `credentialType` -
/// `credential.issuance.protocol.md`'s "reference by id" shape) must
/// resolve against the offering issuer's own real Issuer Metadata API
/// catalog (`GET <issuer's IssuerService endpoint>/metadata`). A *full*
/// entry (one that already carries its own `credentialType`) is
/// self-describing and needs no catalog lookup - confirmed, not guessed,
/// by decompiling the real TCK's own `CredentialOfferTest`: its
/// always-passing default offer uses a random, unregistered id but always
/// carries a `credentialType`, while only the id-only "sparse" variants are
/// checked against a catalog - one with the offering issuer's real, known
/// ids (`cs_06_06_01_credentialOfferMessage_sparse`, expects `2xx`), one
/// with random, unregistered ones
/// (`cs_06_06_01_credentialOfferMessage_sparse_randomIds_expect400`,
/// expects `4xx`).
pub async fn validate_offer_credentials(
    http: &reqwest::Client,
    issuer_did: &str,
    credentials: &[CredentialObject],
    insecure_http: bool,
    outbound: &OutboundPolicy,
) -> Result<(), ValidationError> {
    if credentials.is_empty() {
        return Err(ValidationError::EmptyCredentials);
    }
    let sparse_ids: Vec<&str> = credentials
        .iter()
        .filter(|c| c.credential_type.is_none())
        .map(|c| c.id.as_str())
        .collect();
    if sparse_ids.is_empty() {
        return Ok(());
    }
    // `issuer_did` names who this catalog lookup will contact - checked
    // before `resolve_did` (2026-09-20 audit, outbound request confinement).
    outbound
        .check_did(issuer_did, insecure_http)
        .map_err(|e| ValidationError::CatalogUnavailable(e.to_string()))?;
    let issuer_doc = dcp_core::resolve_did(http, issuer_did, insecure_http)
        .await
        .map_err(ValidationError::CatalogUnavailable)?;
    let endpoint = dcp_core::service_endpoint_url(&issuer_doc, "IssuerService")
        .map_err(ValidationError::CatalogUnavailable)?;
    // The catalog endpoint itself comes from the resolved DID document, not
    // this service's own configuration - checked before the GET below.
    outbound
        .check_url(&format!("{endpoint}/metadata"))
        .map_err(|e| ValidationError::CatalogUnavailable(e.to_string()))?;
    let response = http
        .get(format!("{endpoint}/metadata"))
        .send()
        .await
        .map_err(|e| ValidationError::CatalogUnavailable(e.to_string()))?;
    if !response.status().is_success() {
        return Err(ValidationError::CatalogUnavailable(format!(
            "issuer metadata endpoint returned HTTP {}",
            response.status()
        )));
    }
    let metadata: IssuerMetadata = response
        .json()
        .await
        .map_err(|e| ValidationError::CatalogUnavailable(e.to_string()))?;
    let known_ids: HashSet<&str> = metadata
        .credentials_supported
        .iter()
        .flatten()
        .map(|c| c.id.as_str())
        .collect();
    for id in sparse_ids {
        if !known_ids.contains(id) {
            return Err(ValidationError::UnknownCredentialId(id.to_string()));
        }
    }
    Ok(())
}
