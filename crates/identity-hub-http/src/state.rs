use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use identity_hub_core::identity::{ReplacedKey, ServiceIdentity};
use identity_hub_core::keys::{EphemeralKeys, KeyStoreError, key_id};
use identity_hub_core::records::{StoreError, Table, Vault};
use identity_hub_core::scope::ScopeMatcher;
use identity_hub_core::store::CredentialStore;
use identity_hub_core::sts::StsConfig;

use crate::config::{Config, Mode};
use crate::issuer::{
    DefinitionCatalog, HolderRegistry, IssuanceProcess, IssuedCredentials, IssuerError,
    ProcessState, StoredProcess,
};
use crate::outbound::OutboundPolicy;
use crate::persistence::{Changes, Records};
#[cfg(feature = "trusted-issuers-registry")]
use crate::registry_trust::RegistryTrust;

/// The one host every `host.docker.internal` reference in this process
/// shares - both the static `reqwest` DNS override below and the
/// derived outbound allow-list - so the two can never drift apart. See
/// "A real networking gotcha" in `../../ARCHITECTURE.md` for why this host
/// is resolved at all.
const HOST_DOCKER_INTERNAL: &str = "host.docker.internal";

/// How long this process's shared `reqwest::Client` waits to establish a
/// TCP connection to any outbound destination before giving up - see
/// `../../ARCHITECTURE.md`'s "What's simplified or stubbed" (the outbound
/// timeouts entry) for why these specific values.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The total time budget (including connect) for any single outbound
/// request this process's shared `reqwest::Client` makes - covers DID
/// resolution, issued-credential delivery, and the offer-catalog metadata
/// fetch alike, since all three share this one client.
const OUTBOUND_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// The maximum number of `jti` values [`AppState::seen_jti`] may remember at
/// once, fixed and oldest-evicted rather than unbounded - 2026-09-20
/// independent security audit, MEDIUM (unbounded process-lifetime growth).
/// See `../../ARCHITECTURE.md`, "What's simplified or stubbed", and
/// `../tests/bounded_state_growth.rs` for why this exact value: generous
/// enough that no real traffic (including a full `dcp-tck-runtime` run)
/// ever reaches it, while still a fixed ceiling an attacker cannot push
/// past.
pub const MAX_SEEN_JTI: usize = 4096;

/// The maximum number of Credential Request records [`AppState::requests`]
/// may track at once, for the same reason as [`MAX_SEEN_JTI`]; smaller
/// because a record is a multi-field struct rather than one short string.
pub const MAX_TRACKED_REQUESTS: usize = 2048;

/// The maximum number of `deliver_issued_credential` delivery tasks allowed
/// to be doing outbound network I/O at once. Unlike [`MAX_SEEN_JTI`] and
/// [`MAX_TRACKED_REQUESTS`] this bounds *concurrency*, not a stored
/// structure's size, and it never changes any protocol-visible response: a
/// Credential Request is still accepted and recorded (and answered `201`)
/// immediately, the cap only serializes how many spawned tasks are
/// concurrently talking to the network.
pub const MAX_IN_FLIGHT_DELIVERIES: usize = 32;

/// A fixed-capacity, insertion-ordered set of previously seen `jti` claims,
/// used for replay protection (`crate::auth::verify_bearer_token`). A plain
/// `HashSet` cannot evict in insertion order, so this pairs one with a
/// `VecDeque` that records arrival order; once `capacity` is exceeded, the
/// oldest entries are evicted first, never the one just inserted.
pub struct SeenJtiCache {
    seen: HashSet<String>,
    order: VecDeque<String>,
    capacity: usize,
}

impl SeenJtiCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    /// The number of `jti` values currently remembered.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Records `jti` as seen. Returns `false` if it was already present (a
    /// replay - the caller must reject the request), `true` if this is the
    /// first time it has been seen. On a fresh insert, evicts the oldest
    /// remembered entries, oldest-first, until the cache is back at or under
    /// `capacity` - the entry just inserted is never evicted by this call.
    pub fn insert(&mut self, jti: &str) -> bool {
        if !self.seen.insert(jti.to_string()) {
            return false;
        }
        self.order.push_back(jti.to_string());
        while self.seen.len() > self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.seen.remove(&oldest);
                }
                None => break,
            }
        }
        true
    }
}

/// A fixed-capacity, insertion-ordered table of [`IssuanceProcess`]es (one
/// per accepted Credential Request), keyed by process id (the DCP
/// `issuerPid`). Same shape as [`SeenJtiCache`]: O(1) lookup by id via the
/// `HashMap`, with a `VecDeque` recording arrival order so eviction, once
/// `capacity` is exceeded, takes the oldest record first.
pub struct RequestTable {
    records: HashMap<String, IssuanceProcess>,
    order: VecDeque<String>,
    capacity: usize,
}

impl RequestTable {
    pub fn new(capacity: usize) -> Self {
        Self {
            records: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    /// The number of requests currently tracked.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The saved processes. An APPROVED one with a credential was being
    /// delivered when the hub stopped: the holder may have it, so the process
    /// ends there and the credential keeps its record. Without a credential,
    /// nothing was sent yet, and the delivery can start (`crate::start_tasks`).
    /// If that end can't be saved (a full disk), the hub starts all the same:
    /// the next start comes to it again.
    pub fn load(
        capacity: usize,
        issued: &IssuedCredentials,
        now: u64,
        records: &Records,
    ) -> Result<Self, StoreError> {
        let mut table = Self::new(capacity);
        let with_credential: HashSet<&str> = issued
            .all()
            .map(|c| c.issuance_process_id.as_str())
            .collect();
        let mut changes = Changes::default();
        for (_, stored) in records.load::<StoredProcess>(Table::Processes)? {
            let mut process = IssuanceProcess::from(stored);
            if process.state == ProcessState::Approved
                && with_credential.contains(process.id.as_str())
            {
                process.transition(ProcessState::Errored, now);
                process.error_detail = Some(
                    "the hub stopped during the delivery: the holder may have the credential, \
                     which can be revoked"
                        .to_string(),
                );
                changes = changes.process(&process);
            }
            table.push(process);
        }
        // A failure is already logged.
        let _ = records.save(changes);
        Ok(table)
    }

    /// Records a newly accepted Credential Request, whose id is always a
    /// freshly minted UUID. See [`insertion`](Self::insertion).
    pub fn insert(
        &mut self,
        process: IssuanceProcess,
        records: &Records,
    ) -> Result<(), IssuerError> {
        let (evicted, changes) = self.insertion(&process)?;
        records.save(changes)?;
        self.remove(&evicted);
        self.push(process);
        Ok(())
    }

    /// What adding `process` changes, and which records are evicted for it.
    /// When the table is at `capacity`, the
    /// oldest *terminal* (DELIVERED/ERRORED/REJECTED) record is evicted to
    /// make room. SUBMITTED processes wait on an operator decision and
    /// APPROVED ones are mid-delivery, so neither is ever evicted by other
    /// callers' traffic (review finding, 2026-10-14); if nothing is
    /// evictable the new request is refused instead.
    pub fn insertion(
        &self,
        process: &IssuanceProcess,
    ) -> Result<(Vec<String>, Changes), IssuerError> {
        let excess = (self.records.len() + 1).saturating_sub(self.capacity);
        let evicted: Vec<String> = self
            .iter()
            .filter(|p| p.state.is_terminal())
            .take(excess)
            .map(|p| p.id.clone())
            .collect();
        if evicted.len() < excess {
            return Err(IssuerError::Full(
                "too many credential requests in flight".into(),
            ));
        }
        let mut changes = Changes::default().process(process);
        for id in &evicted {
            changes = changes.delete(Table::Processes, id);
        }
        Ok((evicted, changes))
    }

    /// Adds a process, already saved.
    pub fn push(&mut self, process: IssuanceProcess) {
        self.order.push_back(process.id.clone());
        self.records.insert(process.id.clone(), process);
    }

    /// SUBMITTED processes of `holder_id`, and in total - for the pending
    /// caps (`issuer::MAX_PENDING_PROCESSES_PER_HOLDER`,
    /// `issuer::MAX_PENDING_PROCESSES`). A linear scan: the table is small
    /// and bounded.
    pub fn pending_counts(&self, holder_id: &str) -> (usize, usize) {
        self.records
            .values()
            .filter(|p| p.state == ProcessState::Submitted)
            .fold((0, 0), |(mine, all), p| {
                (mine + usize::from(p.holder_id == holder_id), all + 1)
            })
    }

    pub fn get(&self, id: &str) -> Option<&IssuanceProcess> {
        self.records.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut IssuanceProcess> {
        self.records.get_mut(id)
    }

    /// Every tracked process, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &IssuanceProcess> {
        self.order.iter().filter_map(|id| self.records.get(id))
    }

    /// Replaces the record of a tracked process, already saved.
    pub fn replace(&mut self, process: IssuanceProcess) {
        if let Some(record) = self.records.get_mut(&process.id) {
            *record = process;
        }
    }

    /// Forgets `ids`, already deleted from the saved state.
    pub fn remove(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            self.records.remove(id);
        }
        self.order.retain(|id| self.records.contains_key(id));
    }
}

/// What [`AppState::with_vault`] could not read.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error(transparent)]
    Keys(#[from] KeyStoreError),
    #[error(transparent)]
    Records(#[from] StoreError),
}

/// Shared application state. Deliberately a single struct used by both
/// process modes rather than two entirely separate types - see
/// `../../ARCHITECTURE.md`, "Why one AppState" for why this bootstrap's
/// scope doesn't justify the extra split.
pub struct AppState {
    pub config: Config,
    /// This process's own identity: the Credential Service's `did.holder`
    /// or the Issuer Service's `did.issuer`.
    pub identity: ServiceIdentity,
    pub sts_config: StsConfig,
    pub scope_matcher: ScopeMatcher,
    /// The credentials received (Credential Service mode), saved in the vault
    /// if there is one.
    pub store: CredentialStore,
    /// Issuance processes - in-flight/completed credential requests (Issuer
    /// Service mode), exposed both on DCP `GET /requests/<id>` and on the
    /// Issuer Admin API's `issuanceprocesses`,
    /// capped at [`MAX_TRACKED_REQUESTS`] with oldest-first eviction - see
    /// `../../ARCHITECTURE.md`, "What's simplified or stubbed" (2026-09-20
    /// independent security audit, MEDIUM). An evicted request's `GET
    /// /requests/<id>` answers `404`, same as an id that never existed; its
    /// in-flight delivery task (if still running) finishes normally and
    /// simply has no record left to update.
    pub requests: Mutex<RequestTable>,
    /// Bounds how many `deliver_issued_credential` delivery tasks may be
    /// doing outbound network I/O at once, to
    /// [`MAX_IN_FLIGHT_DELIVERIES`] - see that constant's own doc comment.
    /// Acquired inside the spawned task itself, never on the request path,
    /// so it changes no protocol-visible response.
    pub delivery_semaphore: tokio::sync::Semaphore,
    /// The credential catalog (Issuer Service mode): what `/metadata`
    /// advertises, what the Credential Request API and OID4VCI accept, and
    /// what the Issuer Admin API edits. Seeded with `membership-credential`.
    /// See `crate::issuer` for the lock order across these four tables.
    pub definitions: Mutex<DefinitionCatalog>,
    /// Holder registry (Issuer Service mode), capped at
    /// `issuer::MAX_HOLDERS` with refusal, not eviction.
    pub holders: Mutex<HolderRegistry>,
    /// Issued-credential records and the StatusList2021 revocation list.
    pub issued: Mutex<IssuedCredentials>,
    /// Where the four tables of the issuer are saved (Issuer Service mode, with a
    /// vault).
    pub records: Records,
    pub http: reqwest::Client,
    /// [`Self::http`], but a redirect is the answer: for the delivery of a
    /// credential, which goes to one endpoint, once.
    pub http_no_redirects: reqwest::Client,
    /// Deny-by-default allow-list every outbound request this process makes
    /// to a destination not entirely of its own choosing must be checked
    /// against before the network call happens - see `crate::outbound`'s
    /// module doc comment and this constructor's own comment on how it's
    /// derived.
    pub outbound: OutboundPolicy,
    /// The trusted issuers registry this service trusts issuers through,
    /// when `Config::trusted_issuers_registry` is set (see
    /// `crate::registry_trust`); `None` keeps the static
    /// `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` list.
    #[cfg(feature = "trusted-issuers-registry")]
    pub registry_trust: Option<RegistryTrust>,
    /// `jti` values already accepted by `crate::auth::verify_bearer_token`,
    /// across every endpoint that calls it - process-lifetime only, per
    /// `../../ARCHITECTURE.md`'s "No durable storage": sufficient to satisfy
    /// this bootstrap's own replay-protection scope without needing a
    /// persisted store, since a real deployment's tokens are short-lived
    /// (5 minutes) relative to any plausible process uptime concern here.
    /// Capped at [`MAX_SEEN_JTI`] with oldest-first eviction (2026-09-20
    /// independent security audit, MEDIUM) - see `../../ARCHITECTURE.md`,
    /// "What's simplified or stubbed".
    pub seen_jti: Mutex<SeenJtiCache>,
    /// OID4VCI Credential Issuer state (Issuer Service mode): offers,
    /// pre-authorized codes, access tokens and `c_nonce`s - see
    /// `crate::oid4vci`. Unused, and empty, in Credential Service mode.
    #[cfg(feature = "oid4vci")]
    pub oid4vci: crate::oid4vci::IssuerState,
}

impl AppState {
    /// State whose identities have new keys, lost with the process.
    pub fn new(config: Config) -> Self {
        Self::with_vault(config, &EphemeralKeys).expect("an empty state is always valid")
    }

    /// State with the identities, and the issuer's state or the credentials
    /// received, that `vault` holds. Fails rather than start without a part of it.
    pub fn with_vault(config: Config, vault: &dyn Vault) -> Result<Self, VaultError> {
        let mut identity = ServiceIdentity::with_keys(&config.did_host, &config.did_path, vault)?;
        let saved = vault.records(identity.own_did())?;
        let (records, store) = match config.mode {
            Mode::IssuerService => (Records::new(saved), CredentialStore::new()),
            Mode::CredentialService => (Records::default(), CredentialStore::load(saved)?),
        };
        let scope_matcher = ScopeMatcher::new(&config.scope_pattern)
            .expect("configured scope pattern is a valid regex");
        let sts_config = StsConfig::new(
            config.sts_client_id.clone(),
            config.sts_client_secret.clone(),
        );
        // The single source of truth for every host this process will ever
        // make an outbound HTTP request to - see `crate::outbound`'s module
        // doc comment for the matching rule and `../../ARCHITECTURE.md`'s
        // "What's simplified or stubbed" for the full derivation reasoning
        // and its one residual limitation (127.0.0.1 staying allow-listed).
        let outbound_hosts = [
            // This service's own externally-advertised did:web host - it
            // must be able to resolve, and be resolved as, itself.
            config
                .did_host
                .split(':')
                .next()
                .unwrap_or(config.did_host.as_str())
                .to_string(),
            // Local set-ups: the tests, the benchmark.
            "127.0.0.1".to_string(),
            // The exact same host the reqwest DNS override above pins - see
            // `HOST_DOCKER_INTERNAL`'s own doc comment for why this process
            // needs to resolve it at all.
            HOST_DOCKER_INTERNAL.to_string(),
        ]
        .into_iter()
        .chain(config.allowed_outbound_hosts.iter().cloned());
        // The trusted issuers registry: its API (the snapshot) and the host
        // its did:web resolves to (the snapshot key).
        #[cfg(feature = "trusted-issuers-registry")]
        let outbound_hosts =
            outbound_hosts.chain(config.trusted_issuers_registry.iter().flat_map(|registry| {
                [
                    url_host(&registry.base_url),
                    dcp_core::did_web_to_url(&registry.did, config.insecure_http)
                        .ok()
                        .and_then(|url| url_host(&url)),
                ]
                .into_iter()
                .flatten()
            }));
        let outbound = OutboundPolicy::new(outbound_hosts);
        let http = http_client(&config, redirect_policy(outbound.clone()));
        let http_no_redirects = http_client(&config, reqwest::redirect::Policy::none());

        #[cfg(feature = "trusted-issuers-registry")]
        let registry_trust = config
            .trusted_issuers_registry
            .clone()
            .map(RegistryTrust::new);

        let now = dcp_core::now_secs();
        let definitions = DefinitionCatalog::load(&config.issuer, now, &records)?;
        let holders = HolderRegistry::load(&records)?;
        let issued = IssuedCredentials::load(&records)?;
        let requests = RequestTable::load(MAX_TRACKED_REQUESTS, &issued, now, &records)?;
        // Only this process signs from now on, so the last credential of a replaced key is known.
        let first = key_id(identity.own_did(), 1);
        let retired = vault.retired(identity.own_did(), now)?.into_iter();
        identity.replaced = retired
            .map(|key| ReplacedKey {
                signed_until: issued.signed_until(&key.key_id, &first),
                key,
            })
            .collect();

        Ok(Self {
            config,
            identity,
            sts_config,
            scope_matcher,
            store,
            requests: Mutex::new(requests),
            delivery_semaphore: tokio::sync::Semaphore::new(MAX_IN_FLIGHT_DELIVERIES),
            definitions: Mutex::new(definitions),
            holders: Mutex::new(holders),
            issued: Mutex::new(issued),
            records,
            http,
            http_no_redirects,
            outbound,
            #[cfg(feature = "trusted-issuers-registry")]
            registry_trust,
            seen_jti: Mutex::new(SeenJtiCache::new(MAX_SEEN_JTI)),
            #[cfg(feature = "oid4vci")]
            oid4vci: crate::oid4vci::IssuerState::default(),
        })
    }

    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    /// Deletes what expired at least `Config::credential_retention_secs` before
    /// `now`. In Credential Service mode, the credentials received; returns how
    /// many deliveries. In Issuer Service mode, the records of the credentials,
    /// whose status-list indexes become free, and the processes that ended as
    /// long ago and have no credential left; returns how many credentials.
    pub fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        let before = now.saturating_sub(self.config.credential_retention_secs);
        if self.mode() == Mode::CredentialService {
            return self.store.purge_expired(before);
        }
        let mut requests = self.requests.lock().expect("requests lock poisoned");
        let mut issued = self.issued.lock().expect("issued lock poisoned");
        let (old, kept): (Vec<_>, Vec<_>) = issued.all().partition(|c| c.expires_at < before);
        let in_use: HashSet<&str> = kept
            .iter()
            .map(|c| c.issuance_process_id.as_str())
            .collect();
        let credentials: Vec<String> = old.iter().map(|c| c.id.clone()).collect();
        let processes: Vec<String> = requests
            .iter()
            .filter(|p| p.state.is_terminal() && p.state_timestamp < before)
            .filter(|p| !in_use.contains(p.id.as_str()))
            .map(|p| p.id.clone())
            .collect();
        let mut changes = Changes::default();
        for id in &credentials {
            changes = changes.delete(Table::Credentials, id);
        }
        for id in &processes {
            changes = changes.delete(Table::Processes, id);
        }
        self.records.save(changes)?;
        issued.remove(&credentials);
        requests.remove(&processes);
        Ok(credentials.len())
    }

    pub fn base_url(&self) -> String {
        self.config.base_url()
    }
}

/// A client for outbound requests, which follows redirects as `redirects` says.
fn http_client(config: &Config, redirects: reqwest::redirect::Policy) -> reqwest::Client {
    // `host.docker.internal` always resolves to loopback for this
    // process's own outbound requests - it never means anything else
    // outside a container. This is what lets this process, when run
    // natively alongside a Dockerized `dcp-tck-runtime` container (see
    // `tests/dcp_tck.rs`), resolve `did:web:host.docker.internal%3A<port>:...`
    // identities the TCK hosts and self-references (e.g. its own
    // `issuer`/`verifier` DIDs) via the exact same docker-published port
    // the container itself reaches back through - see
    // `tests/dcp_tck.rs`'s module doc comment for the full networking
    // picture (this "hairpin" round trip is why a single, fixed
    // published port works for both directions rather than needing
    // `host.docker.internal` to be independently resolvable on the bare
    // host). `reqwest::ClientBuilder::resolve` overrides only the IP;
    // the port from the request URL is used unchanged.
    let mut http = reqwest::Client::builder()
        .connect_timeout(OUTBOUND_CONNECT_TIMEOUT)
        .timeout(OUTBOUND_REQUEST_TIMEOUT)
        .resolve(
            HOST_DOCKER_INTERNAL,
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        )
        .redirect(redirects);
    // Operator-supplied trust anchors (`IDENTITY_HUB_EXTRA_ROOT_CERTS`), added to -
    // never replacing - the built-in web roots.
    for pem in &config.extra_root_certs {
        http = crate::config::add_root_certs(http, pem)
            .expect("extra_root_certs has PEM certificates");
    }
    http.build()
        .expect("reqwest client with a static host.docker.internal override builds")
}

/// How many redirects one outbound request may follow, the same ceiling
/// `reqwest`'s default policy uses.
const MAX_OUTBOUND_REDIRECTS: usize = 10;

/// The shared client's redirect policy: every hop is held to the same
/// outbound allow-list as the URL the request started at, so an
/// allow-listed host cannot bounce this service to one no part of its
/// configuration names (2026-11-01 audit, M1). `reqwest`'s default policy
/// follows any redirect to any host.
fn redirect_policy(outbound: OutboundPolicy) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_OUTBOUND_REDIRECTS {
            attempt.error("too many redirects")
        } else if let Err(e) = outbound.check_url(attempt.url().as_str()) {
            attempt.error(format!("redirect refused: {e}"))
        } else {
            attempt.follow()
        }
    })
}

/// The host of `url` (no port), for the outbound allow-list.
#[cfg(feature = "trusted-issuers-registry")]
fn url_host(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}
