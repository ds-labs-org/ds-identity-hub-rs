//! Issuer Service governance state: the credential-definition catalog, the
//! holder registry, issued-credential records and the StatusList2021
//! revocation list - everything the Issuer Admin API (`crate::admin`) reads
//! and writes, and that the DCP Credential Request API (`crate::handlers`)
//! consults before accepting a request.
//!
//! The wire shapes here are the governance console's shared contract
//! (`governance/api-contract.md`, section 1), which mirrors Eclipse EDC
//! IdentityHub's Issuer Admin API `v1alpha`. Field names are camelCase and
//! every timestamp is unix seconds.
//!
//! ## Bounded, like everything else attacker-reachable in this process
//!
//! Holders are created by *unauthenticated-ish* traffic (any party that can
//! host a `did:web` document can send a Credential Request), so the
//! registry has a hard cap ([`MAX_HOLDERS`]) and refuses rather than evicts
//! once full: a holder record is a governance decision (approved/rejected),
//! and silently forgetting a rejection would let the rejected party back
//! in. The definition catalog is admin-only but capped all the same
//! ([`MAX_CREDENTIAL_DEFINITIONS`]). Issued-credential records cannot
//! outnumber the status list's bits ([`STATUS_LIST_BITS`]), since every
//! record owns one index for its lifetime. They are deleted some time after
//! the credential expires (`AppState::purge_expired`).
//!
//! ## Saved before it counts
//!
//! Whatever changes one of these structures takes the [`Records`] to save the
//! change in, and does nothing if that fails. See [`crate::persistence`].
//!
//! ## Lock order
//!
//! These structures each sit behind their own `std::sync::Mutex` on
//! `AppState`. Whenever more than one is held at once the order is
//! `definitions -> holders -> requests -> issued`; no lock is ever held
//! across an `.await`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write;

use base64::Engine;
#[cfg(feature = "vc11")]
use base64::engine::general_purpose::STANDARD;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identity_hub_core::credential::CredentialFormat;
use identity_hub_core::records::{StoreError, Table};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::issuer_config::{Attestations, IssuerConfig, MappingDefinition};
use crate::persistence::{Changes, Records};

/// Maximum number of credential definitions in the catalog.
pub const MAX_CREDENTIAL_DEFINITIONS: usize = 256;
/// Maximum number of holder records. A Credential Request from an unknown
/// DID once full is refused `503` (contract: "Holders capped (4096)").
pub const MAX_HOLDERS: usize = 4096;
/// At most this many distinct credential ids in one DCP Credential Request
/// (after deduplication); more is `400`. Each id costs one signature and
/// one status-list index per delivery attempt.
pub const MAX_REQUEST_CREDENTIALS: usize = 16;
/// Longest `holderPid` of a Credential Request, which is saved with its
/// process. The holder picks it: a UUID, or a URI.
pub const MAX_HOLDER_PID_BYTES: usize = 256;
/// Longest access token (the `token` claim) of a Credential Request, saved
/// until the delivery is over. Far more than a JWT with a few claims needs.
pub const MAX_ACCESS_TOKEN_BYTES: usize = 16 * 1024;
/// At most this many SUBMITTED (awaiting approval) processes per holder; a
/// further request from that holder is `503` until the operator decides.
pub const MAX_PENDING_PROCESSES_PER_HOLDER: usize = 8;
/// At most this many SUBMITTED processes in total. SUBMITTED processes are
/// never evicted (they wait on an operator), so they get their own cap,
/// well under `state::MAX_TRACKED_REQUESTS`.
pub const MAX_PENDING_PROCESSES: usize = 1024;
/// QuerySpec `limit` ceiling: a single page never returns more than this.
pub const MAX_QUERY_LIMIT: usize = 500;
/// QuerySpec `limit` when the body leaves it out (EDC's own default).
pub const DEFAULT_QUERY_LIMIT: usize = 50;
/// More criteria than this in one `filterExpression` is refused `400` - the
/// filter is a linear scan per criterion, so its cost is kept bounded too.
pub const MAX_FILTER_CRITERIA: usize = 16;
/// StatusList2021's minimum (and this hub's only) list size: 16 KiB of bits,
/// large enough that a list does not by itself reveal much about who holds
/// which credential.
pub const STATUS_LIST_BITS: usize = 131_072;
/// Default credential validity, seconds.
pub const DEFAULT_VALIDITY_SECS: u64 = 3600;
/// The JSON-LD context that defines `StatusList2021Entry` /
/// `StatusList2021Credential`.
#[cfg(feature = "vc11")]
pub const STATUS_LIST_CONTEXT: &str = "https://w3id.org/vc/status-list/2021/v1";

/// Path of the public revocation list for credentials of `format` (relative
/// to the base URL).
pub const fn status_list_path(format: CredentialFormat) -> &'static str {
    match format {
        #[cfg(feature = "vc11")]
        CredentialFormat::Vc11Jwt => "/statuslist/revocation",
        CredentialFormat::Vc20Jose => "/statuslist/bitstring",
    }
}

/// A rule-level error, mapped by the admin API onto its HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerError {
    /// 400: malformed or invalid input.
    Invalid(String),
    /// 404: no such id.
    NotFound(String),
    /// 409: duplicate or rule violation.
    Conflict(String),
    /// 503: a bounded structure is full.
    Full(String),
    /// 500: the change could not be saved, and was not made.
    Storage(StoreError),
}

impl From<StoreError> for IssuerError {
    fn from(e: StoreError) -> Self {
        Self::Storage(e)
    }
}

impl std::fmt::Display for IssuerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) | Self::NotFound(why) | Self::Conflict(why) | Self::Full(why) => {
                f.write_str(why)
            }
            Self::Storage(e) => write!(f, "the change could not be saved: {e}"),
        }
    }
}

// ---- credential definitions ----

/// One entry of the credential catalog. The schema and the rules are stored
/// and echoed back for console parity with EDC but not evaluated (see
/// `../../ARCHITECTURE.md`); what the rest does is in
/// [`crate::issuer_config`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialDefinition {
    pub id: String,
    pub credential_type: String,
    pub format: CredentialFormat,
    /// The DCP profile alias of `format`, which is how EDC names it.
    pub profile: String,
    /// Contexts defining the claims, after the data model's own.
    pub additional_context: Vec<String>,
    pub validity: u64,
    pub json_schema_url: Option<String>,
    pub json_schema: Option<Value>,
    pub mappings: Vec<MappingDefinition>,
    pub rules: Vec<Value>,
    pub attestations: Vec<String>,
    pub created_at: u64,
}

/// What a client may send on `POST`/`PUT .../credentialdefinitions`.
/// `createdAt` (and anything unknown) is ignored: the hub owns it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialDefinitionInput {
    pub id: String,
    pub credential_type: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub additional_context: Option<Vec<String>>,
    #[serde(default)]
    pub validity: Option<i64>,
    #[serde(default)]
    pub json_schema_url: Option<String>,
    #[serde(default)]
    pub json_schema: Option<Value>,
    #[serde(default)]
    pub mappings: Option<Vec<MappingDefinition>>,
    #[serde(default)]
    pub rules: Option<Vec<Value>>,
    #[serde(default)]
    pub attestations: Option<Vec<String>>,
}

/// `^[A-Za-z][A-Za-z0-9_.-]*$`, hand-rolled: the credential type ends up in
/// a VC `type` array and in DCP scope strings, so it is kept to a plain
/// token.
fn valid_credential_type(value: &str) -> bool {
    let mut chars = value.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

impl CredentialDefinitionInput {
    /// The format `format` or `profile` names, if either is set.
    pub fn requested_format(&self) -> Result<Option<CredentialFormat>, IssuerError> {
        let mut requested = None;
        for label in [&self.format, &self.profile].into_iter().flatten() {
            let format = CredentialFormat::parse(label).ok_or_else(|| {
                let supported: Vec<_> = CredentialFormat::ALL
                    .iter()
                    .map(|f| format!("{} ({})", f.name(), f.profile()))
                    .collect();
                IssuerError::Invalid(format!(
                    "format '{label}' is not supported; this build supports {}",
                    supported.join(", ")
                ))
            })?;
            if requested.is_some_and(|other| other != format) {
                return Err(IssuerError::Invalid(
                    "format and profile name different formats".into(),
                ));
            }
            requested = Some(format);
        }
        Ok(requested)
    }

    /// Validates per the contract and builds the stored definition.
    pub fn into_definition(
        self,
        known: &Attestations,
        created_at: u64,
    ) -> Result<CredentialDefinition, IssuerError> {
        if self.id.trim().is_empty() {
            return Err(IssuerError::Invalid("id must not be empty".into()));
        }
        if !valid_credential_type(&self.credential_type) {
            return Err(IssuerError::Invalid(
                "credentialType must match ^[A-Za-z][A-Za-z0-9_.-]*$".into(),
            ));
        }
        let format = self.requested_format()?.unwrap_or_default();
        let additional_context = self.additional_context.unwrap_or_default();
        if let Some(wrong) = additional_context
            .iter()
            .find(|url| reqwest::Url::parse(url).is_err())
        {
            return Err(IssuerError::Invalid(format!(
                "additionalContext: '{wrong}' is not a URL"
            )));
        }
        let validity = match self.validity {
            None => DEFAULT_VALIDITY_SECS,
            Some(v) if v > 0 => v as u64,
            Some(_) => return Err(IssuerError::Invalid("validity must be > 0".into())),
        };
        let mappings = self.mappings.unwrap_or_default();
        let attestations = self.attestations.unwrap_or_default();
        known.check(&attestations, &mappings)?;
        Ok(CredentialDefinition {
            id: self.id,
            credential_type: self.credential_type,
            format,
            profile: format.profile().to_string(),
            additional_context,
            validity,
            json_schema_url: self.json_schema_url,
            json_schema: self.json_schema,
            mappings,
            rules: self.rules.unwrap_or_default(),
            attestations,
            created_at,
        })
    }
}

/// The catalog, in insertion order (what `/metadata` lists, configured
/// entries first).
///
/// Only what the admin API changed is saved, over the configuration: a changed
/// or new definition, or `None` for a deleted one. So a definition that the
/// admin API never touched follows its configuration file, and one it did
/// touch no longer does.
pub struct DefinitionCatalog {
    definitions: Vec<CredentialDefinition>,
    /// The ids of the configuration's own.
    configured: HashSet<String>,
}

impl DefinitionCatalog {
    pub fn load(config: &IssuerConfig, now: u64, records: &Records) -> Result<Self, StoreError> {
        let definitions = config.definitions(now);
        let mut catalog = Self {
            configured: definitions.iter().map(|d| d.id.clone()).collect(),
            definitions,
        };
        let changes = records.load::<Option<CredentialDefinition>>(Table::Definitions)?;
        for (id, changed) in changes {
            if catalog.configured.contains(&id) {
                tracing::warn!(
                    id,
                    "the admin API changed or deleted this credential definition: its \
                     configuration is ignored"
                );
            }
            let Some(definition) = changed else {
                catalog.definitions.retain(|d| d.id != id);
                continue;
            };
            let known = &config.attestations;
            if let Err(e) = known.check(&definition.attestations, &definition.mappings) {
                tracing::warn!(id, error = %e, "this credential definition can't be issued");
            }
            match catalog.definitions.iter_mut().find(|d| d.id == id) {
                Some(existing) => *existing = definition,
                None => catalog.definitions.push(definition),
            }
        }
        Ok(catalog)
    }

    pub fn all(&self) -> &[CredentialDefinition] {
        &self.definitions
    }

    pub fn get(&self, id: &str) -> Option<&CredentialDefinition> {
        self.definitions.iter().find(|d| d.id == id)
    }

    pub fn create(
        &mut self,
        definition: CredentialDefinition,
        records: &Records,
    ) -> Result<(), IssuerError> {
        if self.get(&definition.id).is_some() {
            return Err(IssuerError::Conflict(format!(
                "credential definition '{}' already exists",
                definition.id
            )));
        }
        if self.definitions.len() >= MAX_CREDENTIAL_DEFINITIONS {
            return Err(IssuerError::Full(format!(
                "at most {MAX_CREDENTIAL_DEFINITIONS} credential definitions"
            )));
        }
        records.save(Changes::default().put(Table::Definitions, &definition.id, &definition))?;
        self.definitions.push(definition);
        Ok(())
    }

    /// Replaces the definition with the same id, keeping its `createdAt`.
    pub fn update(
        &mut self,
        mut definition: CredentialDefinition,
        records: &Records,
    ) -> Result<CredentialDefinition, IssuerError> {
        let existing = self
            .definitions
            .iter_mut()
            .find(|d| d.id == definition.id)
            .ok_or_else(|| {
                IssuerError::NotFound(format!("no credential definition '{}'", definition.id))
            })?;
        definition.created_at = existing.created_at;
        records.save(Changes::default().put(Table::Definitions, &definition.id, &definition))?;
        *existing = definition.clone();
        Ok(definition)
    }

    pub fn remove(&mut self, id: &str, records: &Records) -> Result<(), StoreError> {
        let changes = Changes::default();
        records.save(if self.configured.contains(id) {
            changes.put(Table::Definitions, id, &None::<CredentialDefinition>)
        } else {
            changes.delete(Table::Definitions, id)
        })?;
        self.definitions.retain(|d| d.id != id);
        Ok(())
    }
}

// ---- holders ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HolderStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Holder {
    pub holder_id: String,
    pub did: String,
    pub name: Option<String>,
    pub properties: Map<String, Value>,
    pub status: HolderStatus,
    pub created_at: u64,
}

/// `POST .../holders` body.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HolderRegistration {
    #[serde(default)]
    pub holder_id: Option<String>,
    pub did: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub properties: Option<Map<String, Value>>,
}

/// `PUT .../holders` body: only `name`/`properties` are updatable.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HolderUpdate {
    pub holder_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub properties: Option<Map<String, Value>>,
}

/// Holder records, keyed by id and indexed by DID ([`holder_key`] form),
/// kept in insertion order. Never evicts - see this module's doc comment.
#[derive(Default)]
pub struct HolderRegistry {
    holders: HashMap<String, Holder>,
    by_did: HashMap<String, String>,
    order: Vec<String>,
}

/// The spelling a holder's DID is indexed by, so that two spellings that
/// resolve to the same DID document are one holder (2026-11-01 audit, M2):
/// for `did:web`, the host is lowercased (DNS names are case-insensitive)
/// and every `%xx` escape's hex digits are uppercased (`dcp_core` reads
/// `%3a` as `%3A`). These are the rules of the trusted issuers registry's
/// `canonical_did`. Nothing is decoded, and the path keeps its case. The
/// record keeps the spelling it was first seen with. Other methods are
/// indexed as they are.
pub fn holder_key(did: &str) -> String {
    let Some(rest) = did.strip_prefix("did:web:") else {
        return did.to_string();
    };
    let segments: Vec<String> = rest
        .split(':')
        .enumerate()
        .map(|(i, segment)| {
            let (host, tail) = segment.split_at(segment.find('%').unwrap_or(segment.len()));
            if i == 0
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
            {
                uppercase_escapes(&(host.to_ascii_lowercase() + tail))
            } else {
                uppercase_escapes(segment)
            }
        })
        .collect();
    format!("did:web:{}", segments.join(":"))
}

/// Uppercases the two hex digits of every `%xx` escape in `s`.
fn uppercase_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let escape = &rest[at..];
        match escape.get(1..3) {
            Some(hex) if hex.bytes().all(|c| c.is_ascii_hexdigit()) => {
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
                rest = &escape[3..];
            }
            _ => {
                out.push('%');
                rest = &escape[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

impl HolderRegistry {
    pub fn load(records: &Records) -> Result<Self, StoreError> {
        let mut registry = Self::default();
        for (id, holder) in records.load::<Holder>(Table::Holders)? {
            registry
                .check_new(&holder)
                .map_err(|e| StoreError(format!("holder '{id}': {e}")))?;
            registry.add(holder);
        }
        Ok(registry)
    }

    pub fn len(&self) -> usize {
        self.holders.len()
    }

    pub fn is_empty(&self) -> bool {
        self.holders.is_empty()
    }

    pub fn get(&self, holder_id: &str) -> Option<&Holder> {
        self.holders.get(holder_id)
    }

    /// The holder whose DID is `did` in any spelling [`holder_key`] folds.
    pub fn by_did(&self, did: &str) -> Option<&Holder> {
        self.by_did
            .get(&holder_key(did))
            .and_then(|id| self.holders.get(id))
    }

    pub fn all(&self) -> impl Iterator<Item = &Holder> {
        self.order.iter().filter_map(|id| self.holders.get(id))
    }

    /// Inserts a new holder: `409` on a duplicate id or DID, `503` when the
    /// registry is full.
    pub fn insert(&mut self, holder: Holder, records: &Records) -> Result<Holder, IssuerError> {
        self.check_new(&holder)?;
        records.save(Changes::default().holder(&holder))?;
        self.add(holder.clone());
        Ok(holder)
    }

    fn check_new(&self, holder: &Holder) -> Result<(), IssuerError> {
        if self.holders.contains_key(&holder.holder_id) {
            return Err(IssuerError::Conflict(format!(
                "holder '{}' already exists",
                holder.holder_id
            )));
        }
        if let Some(existing) = self.by_did(&holder.did) {
            return Err(IssuerError::Conflict(format!(
                "a holder with did '{}' already exists",
                existing.did
            )));
        }
        if self.holders.len() >= MAX_HOLDERS {
            return Err(IssuerError::Full(format!(
                "holder registry is full ({MAX_HOLDERS})"
            )));
        }
        Ok(())
    }

    fn add(&mut self, holder: Holder) {
        let id = holder.holder_id.clone();
        self.by_did.insert(holder_key(&holder.did), id.clone());
        self.order.push(id.clone());
        self.holders.insert(id, holder);
    }

    /// Replaces the record of a holder, already saved. Its DID doesn't change.
    pub fn replace(&mut self, holder: Holder) {
        self.holders.insert(holder.holder_id.clone(), holder);
    }
}

// ---- issuance processes ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessState {
    /// Waiting for the holder to be approved.
    Submitted,
    /// Delivery in flight.
    Approved,
    Delivered,
    Errored,
    Rejected,
}

impl ProcessState {
    /// The DCP Credential Request Status API's view of this state
    /// (`credential.issuance.protocol.md#credentialstatus`).
    pub fn dcp_status(self) -> &'static str {
        match self {
            ProcessState::Submitted | ProcessState::Approved => "RECEIVED",
            ProcessState::Delivered => "ISSUED",
            ProcessState::Errored | ProcessState::Rejected => "REJECTED",
        }
    }

    /// DELIVERED, ERRORED and REJECTED never change again.
    pub fn is_terminal(self) -> bool {
        !self.is_active()
    }

    /// SUBMITTED and APPROVED still need their credential definitions.
    pub fn is_active(self) -> bool {
        matches!(self, ProcessState::Submitted | ProcessState::Approved)
    }
}

/// One accepted DCP Credential Request. Its `id` is the DCP `issuerPid`
/// (and the `Location: /requests/{id}` the request was answered with).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuanceProcess {
    pub id: String,
    pub state: ProcessState,
    pub holder_id: String,
    pub holder_did: String,
    pub holder_pid: String,
    pub credential_definitions: Vec<String>,
    pub error_detail: Option<String>,
    pub created_at: u64,
    pub state_timestamp: u64,
    /// The access token the holder put in its own Self-Issued ID Token's
    /// `token` claim, echoed back on delivery per
    /// `credential.issuance.protocol.md` step 7. Never exposed on the admin
    /// API: it is the holder's bearer credential. Forgotten once the process
    /// is over.
    #[serde(skip)]
    pub delivery_bearer: Option<String>,
    /// Set (under the requests lock) when the delivery task actually
    /// starts, so rejecting the holder can still stop an APPROVED process
    /// that is only queued behind the delivery semaphore.
    #[serde(skip)]
    pub delivery_started: bool,
}

impl IssuanceProcess {
    pub fn transition(&mut self, state: ProcessState, now: u64) {
        self.state = state;
        self.state_timestamp = now;
        if state.is_terminal() {
            self.delivery_bearer = None;
        }
    }
}

/// An [`IssuanceProcess`] as it is saved: with the holder's token, which the
/// admin API never shows.
#[derive(Serialize, Deserialize)]
pub struct StoredProcess {
    #[serde(flatten)]
    process: IssuanceProcess,
    delivery_bearer: Option<String>,
}

impl From<IssuanceProcess> for StoredProcess {
    fn from(process: IssuanceProcess) -> Self {
        Self {
            delivery_bearer: process.delivery_bearer.clone(),
            process,
        }
    }
}

impl From<StoredProcess> for IssuanceProcess {
    fn from(stored: StoredProcess) -> Self {
        Self {
            delivery_bearer: stored.delivery_bearer,
            ..stored.process
        }
    }
}

// ---- issued credentials and the status list ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialRecordStatus {
    Active,
    Revoked,
}

/// One credential the hub signed, recorded before it is sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedCredential {
    pub id: String,
    pub credential_type: String,
    pub credential_definition_id: String,
    pub holder_id: String,
    pub holder_did: String,
    pub issuance_process_id: String,
    pub format: CredentialFormat,
    pub issued_at: u64,
    pub expires_at: u64,
    /// The key that signed it. Empty in the records of earlier versions until they are loaded.
    #[serde(default)]
    pub key_id: String,
    pub status: CredentialRecordStatus,
    pub status_list_index: usize,
    /// Whether the holder is known to have it. `false` while it is being
    /// sent, and for good if the hub never learned how that ended.
    pub delivery_confirmed: bool,
}

/// The revocation bitstring behind both status lists (StatusList2021 and
/// Bitstring Status List): a credential has one index whatever its format, so
/// each list also has the revoked credentials of the other, at indexes none
/// of its own refer to. Bit `i` is the most significant
/// bit first of byte `i / 8`.
///
/// An index is picked at random among the free ones, as both specifications
/// recommend: in sequence, an index would say how many credentials were issued
/// before it, and which were issued together. It is taken for as long as the
/// credential has a record: until some time after it expired, or until its
/// delivery fails before anything was sent. Then its bit is cleared and it can
/// be picked again.
pub struct StatusList {
    bits: Vec<u8>,
    /// One bit per index that a credential has.
    taken: Vec<u64>,
    taken_count: usize,
    /// The last signed list credential of each format and until when to serve
    /// it, so the public, unauthenticated endpoints do not gzip and ECDSA-sign
    /// on every hit; dropped whenever a bit changes.
    pub cached: BTreeMap<CredentialFormat, (String, u64)>,
}

impl Default for StatusList {
    fn default() -> Self {
        Self {
            bits: vec![0; STATUS_LIST_BITS / 8],
            taken: vec![0; STATUS_LIST_BITS / 64],
            taken_count: 0,
            cached: BTreeMap::new(),
        }
    }
}

impl StatusList {
    /// Takes a free index, each as likely as the others, or `None` once all
    /// [`STATUS_LIST_BITS`] are taken (the issuer then refuses to issue).
    pub fn allocate(&mut self) -> Option<usize> {
        let free = STATUS_LIST_BITS - self.taken_count;
        let mut nth = (free > 0).then(|| rand::thread_rng().gen_range(0..free))?;
        for (i, word) in self.taken.iter().enumerate() {
            let free_here = word.count_zeros() as usize;
            if nth < free_here {
                let bit = (0..64).filter(|bit| word >> bit & 1 == 0).nth(nth)?;
                let index = i * 64 + bit;
                self.take(index);
                return Some(index);
            }
            nth -= free_here;
        }
        None
    }

    /// Takes `index`, unless it is taken or outside the list.
    fn take(&mut self, index: usize) -> bool {
        let Some(word) = self.taken.get_mut(index / 64) else {
            return false;
        };
        let is_free = *word >> (index % 64) & 1 == 0;
        if is_free {
            *word |= 1 << (index % 64);
            self.taken_count += 1;
        }
        is_free
    }

    /// How many indexes are taken.
    pub fn taken(&self) -> usize {
        self.taken_count
    }

    /// Frees `index`, whose credential no longer has a record.
    pub fn release(&mut self, index: usize) {
        let word = &mut self.taken[index / 64];
        if *word >> (index % 64) & 1 == 1 {
            *word &= !(1 << (index % 64));
            self.taken_count -= 1;
        }
        if self.is_set(index) {
            self.bits[index / 8] &= !(0x80u8 >> (index % 8));
            self.cached.clear();
        }
    }

    pub fn set(&mut self, index: usize) {
        if !self.is_set(index) {
            self.bits[index / 8] |= 0x80u8 >> (index % 8);
            self.cached.clear();
        }
    }

    pub fn is_set(&self, index: usize) -> bool {
        self.bits[index / 8] & (0x80u8 >> (index % 8)) != 0
    }

    /// `encodedList`: GZIP of the bitstring, in base64 as StatusList2021 says,
    /// or in multibase base64url as Bitstring Status List does.
    pub fn encoded(&self, format: CredentialFormat) -> String {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&self.bits)
            .expect("writing to an in-memory gzip encoder cannot fail");
        let gzipped = encoder
            .finish()
            .expect("finishing an in-memory gzip encoder cannot fail");
        match format {
            #[cfg(feature = "vc11")]
            CredentialFormat::Vc11Jwt => STANDARD.encode(gzipped),
            CredentialFormat::Vc20Jose => format!("u{}", URL_SAFE_NO_PAD.encode(gzipped)),
        }
    }
}

/// Issued-credential records plus the status list their indexes live in,
/// which is not saved: it follows from them.
#[derive(Default)]
pub struct IssuedCredentials {
    records: HashMap<String, IssuedCredential>,
    order: VecDeque<String>,
    pub status_list: StatusList,
}

impl IssuedCredentials {
    /// `first` is the first key of the issuer, the only one that an earlier version had.
    pub fn load(records: &Records, first: &str) -> Result<Self, StoreError> {
        let mut issued = Self::default();
        for (id, mut credential) in records.load::<IssuedCredential>(Table::Credentials)? {
            if credential.key_id.is_empty() {
                credential.key_id = first.to_string();
            }
            let index = credential.status_list_index;
            if !issued.status_list.take(index) {
                return Err(StoreError(format!(
                    "credential '{id}': its status list index {index} is not free"
                )));
            }
            if credential.status == CredentialRecordStatus::Revoked {
                issued.status_list.set(index);
            }
            issued.insert(credential);
        }
        Ok(issued)
    }

    /// Adds a credential, already saved, whose index was allocated.
    pub fn insert(&mut self, record: IssuedCredential) {
        self.order.push_back(record.id.clone());
        self.records.insert(record.id.clone(), record);
    }

    /// Replaces a record, already saved.
    pub fn replace(&mut self, record: IssuedCredential) {
        self.records.insert(record.id.clone(), record);
    }

    /// Forgets `ids`, already deleted from the saved state, and frees their
    /// indexes.
    pub fn remove(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            if let Some(record) = self.records.remove(id) {
                self.status_list.release(record.status_list_index);
            }
        }
        self.order.retain(|id| self.records.contains_key(id));
    }

    pub fn get(&self, id: &str) -> Option<&IssuedCredential> {
        self.records.get(id)
    }

    pub fn all(&self) -> impl Iterator<Item = &IssuedCredential> {
        self.order.iter().filter_map(|id| self.records.get(id))
    }

    /// When the last credential that `key_id` signed expires; 0 if there is none.
    pub fn signed_until(&self, key_id: &str) -> u64 {
        let signed = self.records.values().filter(|c| c.key_id == key_id);
        signed.map(|c| c.expires_at).max().unwrap_or_default()
    }

    /// Marks `id` revoked and sets its status-list bit. Idempotent.
    pub fn revoke(&mut self, id: &str, records: &Records) -> Result<IssuedCredential, IssuerError> {
        let record = self
            .records
            .get_mut(id)
            .ok_or_else(|| IssuerError::NotFound(format!("no issued credential '{id}'")))?;
        if record.status != CredentialRecordStatus::Revoked {
            let revoked = IssuedCredential {
                status: CredentialRecordStatus::Revoked,
                ..record.clone()
            };
            records.save(Changes::default().credential(&revoked))?;
            *record = revoked;
            self.status_list.set(record.status_list_index);
        }
        Ok(record.clone())
    }
}

// ---- QuerySpec ----

/// EDC's QuerySpec, as the contract restricts it: `=` only, on top-level
/// scalar fields of the returned objects.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuerySpec {
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub filter_expression: Option<Vec<Criterion>>,
    #[serde(default)]
    pub sort_field: Option<String>,
    #[serde(default)]
    pub sort_order: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Criterion {
    pub operand_left: String,
    pub operator: String,
    #[serde(default)]
    pub operand_right: Value,
}

/// `=` between a stored field and a filter operand. A string operand also
/// matches a number/boolean field that prints the same (`"7"` matches
/// `7`), since query UIs commonly send every operand as a string.
fn operand_matches(field: Option<&Value>, operand: &Value) -> bool {
    let field = field.unwrap_or(&Value::Null);
    if field == operand {
        return true;
    }
    match (field, operand) {
        (Value::Number(n), Value::String(s)) => n.to_string() == *s,
        (Value::Bool(b), Value::String(s)) => b.to_string() == *s,
        _ => false,
    }
}

fn compare_values(a: Option<&Value>, b: Option<&Value>) -> Ordering {
    match (a, b) {
        (Some(Value::Number(x)), Some(Value::Number(y))) => x
            .as_f64()
            .partial_cmp(&y.as_f64())
            .unwrap_or(Ordering::Equal),
        (Some(Value::String(x)), Some(Value::String(y))) => x.cmp(y),
        (Some(Value::Bool(x)), Some(Value::Bool(y))) => x.cmp(y),
        (None | Some(Value::Null), None | Some(Value::Null)) => Ordering::Equal,
        (None | Some(Value::Null), _) => Ordering::Less,
        (_, None | Some(Value::Null)) => Ordering::Greater,
        _ => Ordering::Equal,
    }
}

impl QuerySpec {
    /// Filters, sorts (stably, so equal keys keep insertion order) and pages
    /// `items`. `Err` is a `400` message.
    pub fn apply(&self, items: Vec<Value>) -> Result<Vec<Value>, String> {
        let offset = match self.offset {
            None => 0,
            Some(o) if o >= 0 => o as usize,
            Some(_) => return Err("offset must be >= 0".into()),
        };
        let limit = match self.limit {
            None => DEFAULT_QUERY_LIMIT,
            Some(l) if l >= 0 => (l as usize).min(MAX_QUERY_LIMIT),
            Some(_) => return Err("limit must be >= 0".into()),
        };
        let descending = match self.sort_order.as_deref().map(str::to_ascii_uppercase) {
            None => false,
            Some(o) if o == "ASC" => false,
            Some(o) if o == "DESC" => true,
            Some(o) => return Err(format!("sortOrder must be ASC or DESC, not '{o}'")),
        };
        let criteria = self.filter_expression.as_deref().unwrap_or_default();
        if criteria.len() > MAX_FILTER_CRITERIA {
            return Err(format!(
                "at most {MAX_FILTER_CRITERIA} filterExpression criteria"
            ));
        }
        if let Some(c) = criteria.iter().find(|c| c.operator != "=") {
            return Err(format!(
                "operator '{}' is not supported; only '='",
                c.operator
            ));
        }
        let mut matched: Vec<Value> = items
            .into_iter()
            .filter(|item| {
                criteria
                    .iter()
                    .all(|c| operand_matches(item.get(&c.operand_left), &c.operand_right))
            })
            .collect();
        if let Some(field) = &self.sort_field {
            matched.sort_by(|a, b| {
                let ordering = compare_values(a.get(field), b.get(field));
                if descending {
                    ordering.reverse()
                } else {
                    ordering
                }
            });
        } else if descending {
            matched.reverse();
        }
        Ok(matched.into_iter().skip(offset).take(limit).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn holder_key_folds_only_what_did_web_resolution_folds() {
        let did = "did:web:127.0.0.1%3A8080:holder";
        assert_eq!(holder_key("did:web:127.0.0.1%3a8080:holder"), did);
        assert_eq!(
            holder_key("did:web:Acme.EXAMPLE%3a443:Users:Bob"),
            "did:web:acme.example%3A443:Users:Bob",
            "the host is case-insensitive, the path is not"
        );
        assert_eq!(
            holder_key("did:web:a.example:x%2fy"),
            "did:web:a.example:x%2Fy"
        );
        assert_eq!(
            holder_key("did:web:a.example:100%"),
            "did:web:a.example:100%"
        );
        assert_eq!(holder_key("did:web:a.example:%zz"), "did:web:a.example:%zz");
        assert_eq!(holder_key("did:key:z6MkAbC"), "did:key:z6MkAbC");
    }

    #[test]
    fn status_list_bits_are_msb_first() {
        let mut list = StatusList::default();
        list.set(0);
        list.set(9);
        assert_eq!(list.bits[0], 0x80);
        assert_eq!(list.bits[1], 0x40);
        assert!(list.is_set(9) && !list.is_set(8));
    }

    #[test]
    fn every_index_is_allocated_once_then_none() {
        let mut list = StatusList::default();
        let mut indexes: Vec<_> = std::iter::from_fn(|| list.allocate()).collect();
        assert!(
            !indexes.is_sorted(),
            "they must not say the order of issuance"
        );
        indexes.sort_unstable();
        assert!(indexes.into_iter().eq(0..STATUS_LIST_BITS));

        list.set(70);
        list.release(70);
        assert!(!list.is_set(70), "the next credential is not revoked");
        assert_eq!(list.taken(), STATUS_LIST_BITS - 1);
        assert_eq!(list.allocate(), Some(70));
        assert_eq!(list.allocate(), None);
    }

    #[test]
    fn an_index_is_taken_once_and_inside_the_list() {
        let mut list = StatusList::default();
        assert!(list.take(STATUS_LIST_BITS - 1));
        assert!(!list.take(STATUS_LIST_BITS - 1));
        assert!(!list.take(STATUS_LIST_BITS));
        list.release(5);
        assert_eq!(list.taken(), 1);
    }

    #[test]
    fn credential_type_pattern() {
        for ok in ["A", "Membership.Credential-v1_2", "x"] {
            assert!(valid_credential_type(ok), "{ok}");
        }
        for bad in ["", "1A", "_A", "A B", "A/B", "Ä"] {
            assert!(!valid_credential_type(bad), "{bad}");
        }
    }

    #[test]
    fn string_operands_match_numbers() {
        assert!(operand_matches(Some(&json!(7)), &json!("7")));
        assert!(operand_matches(Some(&json!(7)), &json!(7)));
        assert!(!operand_matches(None, &json!("x")));
    }
}
