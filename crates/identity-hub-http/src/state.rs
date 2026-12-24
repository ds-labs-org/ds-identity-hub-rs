use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use identity_hub_core::identity::ServiceIdentity;
use identity_hub_core::keys::{EphemeralKeys, KeyStore, KeyStoreError};
use identity_hub_core::scope::ScopeMatcher;
use identity_hub_core::store::InMemoryCredentialStore;
use identity_hub_core::sts::StsConfig;

use crate::config::{Config, Mode};
use crate::issuer::{DefinitionCatalog, HolderRegistry, IssuanceProcess, IssuedCredentials};
use crate::outbound::OutboundPolicy;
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

/// [`RequestTable::insert`] found the table full of non-evictable
/// (SUBMITTED/APPROVED) processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableFull;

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

    /// Records a newly accepted Credential Request under `id`. `id` is
    /// always a freshly minted UUID at every call site, so this never
    /// overwrites an existing entry. When the table is at `capacity`, the
    /// oldest *terminal* (DELIVERED/ERRORED/REJECTED) record is evicted to
    /// make room. SUBMITTED processes wait on an operator decision and
    /// APPROVED ones are mid-delivery, so neither is ever evicted by other
    /// callers' traffic (review finding, 2026-10-14); if nothing is
    /// evictable the new request is refused ([`TableFull`]) instead.
    pub fn insert(&mut self, id: String, record: IssuanceProcess) -> Result<(), TableFull> {
        while self.records.len() >= self.capacity {
            let oldest_terminal = self.order.iter().position(|id| {
                self.records
                    .get(id)
                    .is_none_or(|record| record.state.is_terminal())
            });
            match oldest_terminal.and_then(|position| self.order.remove(position)) {
                Some(oldest) => {
                    self.records.remove(&oldest);
                }
                None => return Err(TableFull),
            }
        }
        self.records.insert(id.clone(), record);
        self.order.push_back(id);
        Ok(())
    }

    /// SUBMITTED processes of `holder_id`, and in total - for the pending
    /// caps (`issuer::MAX_PENDING_PROCESSES_PER_HOLDER`,
    /// `issuer::MAX_PENDING_PROCESSES`). A linear scan: the table is small
    /// and bounded.
    pub fn pending_counts(&self, holder_id: &str) -> (usize, usize) {
        self.records
            .values()
            .filter(|p| p.state == crate::issuer::ProcessState::Submitted)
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

    /// Every tracked process, mutably, in no particular order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut IssuanceProcess> {
        self.records.values_mut()
    }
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
    /// A second, synthetic identity this process also generates and hosts a
    /// `did:web` document for, used only to sign tokens minted by the
    /// embedded STS - see `identity_hub_core::sts`'s module doc for why this
    /// must be a separate identity from `identity` above.
    pub sts_party: ServiceIdentity,
    pub sts_config: StsConfig,
    pub scope_matcher: ScopeMatcher,
    /// Storage API backing store (Credential Service mode).
    pub store: InMemoryCredentialStore,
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
    pub http: reqwest::Client,
    /// Deny-by-default allow-list every outbound request this process makes
    /// to a destination not entirely of its own choosing must be checked
    /// against before the network call happens - see `crate::outbound`'s
    /// module doc comment and this constructor's own comment on how it's
    /// derived.
    pub outbound: OutboundPolicy,
    /// The trusted issuers registry this service trusts issuers through,
    /// when `Config::trusted_issuers_registry` is set (see
    /// `crate::registry_trust`); `None` keeps the static
    /// `--trusted-issuer-did` list.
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
    pub oid4vci: crate::oid4vci::IssuerState,
}

impl AppState {
    /// State whose identities have new keys, lost with the process.
    pub fn new(config: Config) -> Self {
        Self::with_keys(config, &EphemeralKeys).expect("ephemeral keys never fail")
    }

    /// State whose identities sign with the keys `keys` holds for them.
    pub fn with_keys(config: Config, keys: &dyn KeyStore) -> Result<Self, KeyStoreError> {
        let identity =
            ServiceIdentity::with_keys(&config.did_host, config.mode.did_path_segment(), keys)?;
        let sts_party_host = format!("127.0.0.1:{}", config.bind_addr.port());
        let sts_party = ServiceIdentity::with_keys(&sts_party_host, "sts-party", keys)?;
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
        // and its one residual limitation (127.0.0.1 staying allow-listed
        // for as long as `sts_party` is bootstrapped there).
        let outbound_hosts = [
            // This service's own externally-advertised did:web host - it
            // must be able to resolve, and be resolved as, itself.
            config
                .did_host
                .split(':')
                .next()
                .unwrap_or(config.did_host.as_str())
                .to_string(),
            // `sts_party` is bootstrapped at exactly this host (see above) -
            // this process must be able to resolve its own STS-party DID.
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
        // `host.docker.internal` always resolves to loopback for this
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
            .redirect(redirect_policy(outbound.clone()));
        // Operator-supplied trust anchors (`--extra-root-cert`), added to -
        // never replacing - the built-in web roots.
        for pem in &config.extra_root_certs {
            let certificate = reqwest::Certificate::from_pem(pem)
                .expect("--extra-root-cert is a PEM certificate");
            http = http.add_root_certificate(certificate);
        }
        let http = http
            .build()
            .expect("reqwest client with a static host.docker.internal override builds");

        #[cfg(feature = "trusted-issuers-registry")]
        let registry_trust = config
            .trusted_issuers_registry
            .clone()
            .map(RegistryTrust::new);

        Ok(Self {
            config,
            identity,
            sts_party,
            sts_config,
            scope_matcher,
            store: InMemoryCredentialStore::new(),
            requests: Mutex::new(RequestTable::new(MAX_TRACKED_REQUESTS)),
            delivery_semaphore: tokio::sync::Semaphore::new(MAX_IN_FLIGHT_DELIVERIES),
            definitions: Mutex::new(DefinitionCatalog::seeded(dcp_core::now_secs())),
            holders: Mutex::new(HolderRegistry::default()),
            issued: Mutex::new(IssuedCredentials::default()),
            http,
            outbound,
            #[cfg(feature = "trusted-issuers-registry")]
            registry_trust,
            seen_jti: Mutex::new(SeenJtiCache::new(MAX_SEEN_JTI)),
            oid4vci: crate::oid4vci::IssuerState::default(),
        })
    }

    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    pub fn base_url(&self) -> String {
        self.config.base_url()
    }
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
