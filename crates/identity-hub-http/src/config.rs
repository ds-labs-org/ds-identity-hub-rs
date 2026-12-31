use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use identity_hub_core::identity::did_web;
use identity_hub_core::scope::{DEFAULT_SCOPE_PATTERN, ScopeMatcher};

use crate::issuer_config::IssuerConfig;

/// Which of the two roles this process boots as. A Credential Service has
/// both VPP and CIP obligations; a minimal Issuer Service has CIP
/// obligations only - see `../../ARCHITECTURE.md` and the real
/// `eclipse-dataspacetck/dcp-tck`'s own SUT matrix.
/// Default `IDENTITY_HUB_ADMIN_BIND`: loopback only.
pub const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:8182";
/// Default `IDENTITY_HUB_PARTICIPANT_CONTEXT_ID`.
pub const DEFAULT_PARTICIPANT_CONTEXT_ID: &str = "issuer";
/// Default `IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`.
pub const DEFAULT_CREDENTIAL_RETENTION_DAYS: u64 = 7;
pub const SECS_PER_DAY: u64 = 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    CredentialService,
    IssuerService,
}

impl Mode {
    pub fn did_path_segment(self) -> &'static str {
        match self {
            Mode::CredentialService => "credential-service",
            Mode::IssuerService => "issuer-service",
        }
    }
}

/// What happens to a DCP Credential Request from a DID the Issuer Service
/// has no holder record for (`IDENTITY_HUB_HOLDER_APPROVAL`). See the Issuer Admin API
/// section of `../../README.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HolderApproval {
    /// The holder is created `approved` and the credential is delivered
    /// immediately - the behaviour the DCP TCK expects, hence the default.
    #[default]
    Auto,
    /// The holder is created `pending`; its requests wait as `SUBMITTED`
    /// until an operator approves or rejects it on the admin API.
    Manual,
}

/// Where to find the dataspace's trusted issuers registry
/// (`IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY`; `trusted-issuers-registry` feature).
#[cfg(feature = "trusted-issuers-registry")]
#[derive(Debug, Clone)]
pub struct TrustedIssuersRegistry {
    /// Base URL of the registry's public API (`https://registry.example`);
    /// the snapshot is `{base_url}/v1/snapshot`.
    pub base_url: String,
    /// The registry's own `did:web`, whose DID document holds the key that
    /// signs the snapshot.
    pub did: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    /// The socket this process actually binds and listens on.
    pub bind_addr: SocketAddr,
    /// The `host[:port]` embedded in this service's own `did:web` identity
    /// and advertised as its service endpoint's base URL - must be whatever
    /// a caller (a real verifier/issuer, or the `dcp-tck` container) can
    /// actually reach this process at, e.g. `localhost:8080` for local
    /// development or `host.docker.internal:8080` when a Dockerized TCK
    /// container calls back into a host-run instance of this process (see
    /// `tests/dcp_tck.rs`). Deliberately independent from `bind_addr`'s own
    /// host part, which is usually `0.0.0.0`.
    pub did_host: String,
    /// The path of this service's DID under `did_host`, without a `/` at its ends:
    /// [`Mode::did_path_segment`], unless this process hosts several identities (the
    /// `multi-did` feature).
    pub did_path: String,
    /// What comes before the path of each endpoint, such as `/dcp/issuer`. Empty unless this
    /// process hosts several identities.
    pub endpoint_path: String,
    /// Hardcoded Secure Token Service client credentials - see
    /// `identity_hub_core::sts`'s module doc for why one hardcoded pair is
    /// sufficient for this bootstrap's scope.
    pub sts_client_id: String,
    pub sts_client_secret: String,
    /// The regex used to extract a requested credential type out of a DCP
    /// scope string (`identity_hub_core::scope::ScopeMatcher`). Defaults to
    /// the same pattern the real `dcp-tck`'s own
    /// `dataspacetck.vc.scope.pattern` defaults to.
    pub scope_pattern: String,
    /// Resolve `did:web` DIDs (and advertise this service's own DID
    /// document / service endpoints) over plain HTTP instead of HTTPS - for
    /// local/test environments only. `base.protocol.md` mandates HTTPS for
    /// a real deployment's base URL.
    pub insecure_http: bool,
    /// Allow-list of caller DIDs trusted to deliver a `CredentialMessage`
    /// (Storage API) or `CredentialOfferMessage` (Credential Offer API) to
    /// this Credential Service - the DCP spec's own "Verify Trust" step,
    /// distinct from (and enforced after) `verify_bearer_token`'s signature/
    /// envelope checks, which only prove a token's `iss` really signed it,
    /// not that this service has any reason to trust that `iss` as *the*
    /// issuer.
    ///
    /// **Deny by default**: empty means no issuer is trusted, so a service
    /// booted with no `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` at all rejects every Storage
    /// API/Credential Offer API write with `401` (2026-09-20 independent
    /// security audit, HIGH - see `crate::auth::check_trusted_issuer`'s doc
    /// comment, `crate::handlers::storage_write`'s doc comment, and
    /// `../../ARCHITECTURE.md`'s "What's simplified or stubbed"). The
    /// opt-in is `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` /
    /// [`Config::with_trusted_issuer_dids`] / the real
    /// `eclipse-dataspacetck/dcp-tck`'s own `dataspacetck.did.issuer`
    /// SUT-configuration property. A small explicit list is sufficient for
    /// this bootstrap's scope rather than a full trust-registry
    /// integration.
    ///
    /// Wired to the real `eclipse-dataspacetck/dcp-tck`'s own SUT
    /// convention for exactly this signal: `dataspacetck.did.issuer`
    /// (`BaseAssembly::parseDid`/`getIssuerDid`, decompiled from
    /// `eclipsedataspacetck/dcp-tck-runtime:latest` to confirm, not
    /// guessed) - see `tests/dcp.tck.properties`, which pins it explicitly,
    /// and `tests/dcp_tck.rs`, which passes the identical value here via
    /// [`Config::with_trusted_issuer_dids`].
    pub trusted_issuer_dids: Vec<String>,
    /// The dataspace's trusted issuers registry
    /// (`ds-trusted-issuers-registry-rs`). When set, it replaces
    /// [`trusted_issuer_dids`](Self::trusted_issuer_dids) as the
    /// "Verify Trust" step: an issuer is trusted for the credential types
    /// its accreditation chain in the registry's signed snapshot covers,
    /// and only for those - see `crate::registry_trust`.
    #[cfg(feature = "trusted-issuers-registry")]
    pub trusted_issuers_registry: Option<TrustedIssuersRegistry>,
    /// Allow-list of `holderPid` correlation ids this Credential Service was
    /// configured to expect on the Storage API (`POST /credentials`) - the
    /// DCP spec's own correlation mechanism between a Credential Request and
    /// the `CredentialMessage`(s) that eventually deliver it, distinct from
    /// (and checked independently of) `trusted_issuer_dids`, which is about
    /// *who* sent the message rather than *which request* it claims to
    /// answer. Empty means no restriction is configured - this bootstrap's
    /// permissive default (see `crate::validation::check_known_holder_pid`
    /// and `../../ARCHITECTURE.md`'s "What's simplified or stubbed"), not a
    /// claim that an empty list is a safe default for a real deployment: a
    /// real Credential Service would populate this from its own
    /// Credential-Request-tracking state as requests come in, which this
    /// bootstrap's Credential Service mode does not yet keep (see
    /// `../../ARCHITECTURE.md`'s "A holder-driven response to a Credential
    /// Offer").
    ///
    /// Wired to the real `eclipse-dataspacetck/dcp-tck`'s own
    /// `dataspacetck.credentials.correlation.id` SUT-configuration property
    /// (`BaseAssembly::getHolderPid`, decompiled from
    /// `eclipsedataspacetck/dcp-tck-runtime:latest` to confirm, not
    /// guessed) - see `tests/dcp.tck.properties`, which pins it explicitly,
    /// and `tests/dcp_tck.rs`, which passes the identical value here via
    /// [`Config::with_known_holder_pids`].
    pub known_holder_pids: Vec<String>,
    /// Operator-supplied extra hosts to add to `state::AppState::new`'s
    /// derived outbound-request allow-list (`outbound::OutboundPolicy`),
    /// on top of the hosts that policy always derives from this service's
    /// own configuration (its own `did_host`, `127.0.0.1`, and
    /// `host.docker.internal`) - see that constructor's own doc comment.
    /// Empty by default: this bootstrap's own configuration is normally
    /// sufficient on its own. Wired to the setting
    /// `IDENTITY_HUB_ALLOW_RESOLVE_HOSTS`.
    pub allowed_outbound_hosts: Vec<String>,
    /// OAuth `client_id` the OID4VCI Wallet authenticates as at an issuer's
    /// token endpoint, with an RFC 7523 `private_key_jwt` assertion signed
    /// by this service's own DID key (`kid` = its DID URL). `None` (the
    /// default) keeps the Pre-Authorized Code flow anonymous. Wired to
    /// `IDENTITY_HUB_OID4VCI_CLIENT_ID`.
    #[cfg(feature = "oid4vci")]
    pub oid4vci_client_id: Option<String>,
    /// Mounts the Wallet's unauthenticated Credential Offer Endpoint,
    /// `GET /oid4vci/wallet/credential_offer` (see `crate::oid4vci`). Off by
    /// default. Wired to `IDENTITY_HUB_OID4VCI_OFFER_ENDPOINT`.
    #[cfg(feature = "oid4vci")]
    pub oid4vci_offer_endpoint: bool,
    /// Transaction Code that endpoint answers an offer's `tx_code` with,
    /// since nobody is there to type one in. Meant for conformance testing,
    /// where the test issuer's code is known in advance. Wired to
    /// `IDENTITY_HUB_OID4VCI_OFFER_TX_CODE`.
    #[cfg(feature = "oid4vci")]
    pub oid4vci_offer_tx_code: Option<String>,
    /// Extra PEM trust anchors for this process's outbound TLS (e.g. a test
    /// issuer's private CA), on top of the built-in web roots. Wired to the
    /// setting `IDENTITY_HUB_EXTRA_ROOT_CERTS`.
    pub extra_root_certs: Vec<Vec<u8>>,
    /// Where the admin API listens (`IDENTITY_HUB_ADMIN_BIND`). Loopback by
    /// default: it is an operator surface, never meant to share the public
    /// DCP listener's exposure.
    pub admin_bind: SocketAddr,
    /// Bearer token every Issuer Admin API request must carry
    /// (`IDENTITY_HUB_ADMIN_TOKEN`). `None` means no admin
    /// listener at all - deny by default.
    pub admin_token: Option<String>,
    /// The one participant context this single-tenant hub answers to on the
    /// admin API's `{pc}` path segment (`IDENTITY_HUB_PARTICIPANT_CONTEXT_ID`).
    pub participant_context_id: String,
    /// `IDENTITY_HUB_HOLDER_APPROVAL`: see [`HolderApproval`].
    pub holder_approval: HolderApproval,
    /// The credentials the Issuer Service issues (`IDENTITY_HUB_ISSUER_CONFIG`).
    pub issuer: IssuerConfig,
    /// How long after a credential expires it, or its record, is deleted
    /// (`IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`).
    pub credential_retention_secs: u64,
}

/// What the hub starts with: the settings, checked.
#[derive(Debug)]
pub struct Startup {
    /// The services, which share a listener and the vault: one, or one for each identity (the
    /// `multi-did` feature).
    pub services: Vec<Config>,
    pub vault: Option<VaultFiles>,
}

/// Where the identity keys, the issuer's state and the credentials received are
/// kept across restarts.
#[derive(Debug, PartialEq, Eq)]
pub struct VaultFiles {
    /// Directory of the encrypted vault, created on first use. One running hub
    /// per vault.
    pub path: PathBuf,
    /// The 32 random bytes that encrypt it. Losing them loses the identities.
    pub key_file: PathBuf,
}

/// The values of a comma-separated list, which has at least one: no list often
/// means no restriction.
pub(crate) fn list(value: &str) -> anyhow::Result<Vec<String>> {
    let values = value.split(',').map(str::trim).filter(|v| !v.is_empty());
    let values: Vec<_> = values.map(String::from).collect();
    anyhow::ensure!(!values.is_empty(), "'{value}' lists nothing");
    Ok(values)
}

impl Startup {
    /// From the settings, by the names in `settings.rs`. Refuses whatever the
    /// hub could not start with.
    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let get = |name: &str| get(&format!("IDENTITY_HUB_{name}"));
        fn parse<T: std::str::FromStr>(
            name: &str,
            value: Option<String>,
            default: T,
        ) -> anyhow::Result<T>
        where
            T::Err: std::fmt::Display,
        {
            value.map_or(Ok(default), |v| {
                v.parse()
                    .map_err(|e| anyhow::anyhow!("IDENTITY_HUB_{name} '{v}': {e}"))
            })
        }
        let list = |name: &str| {
            let values = get(name).map_or(Ok(Vec::new()), |v| list(&v));
            values.with_context(|| format!("IDENTITY_HUB_{name}"))
        };

        let mode = match get("MODE").as_deref() {
            Some("credential-service") => Mode::CredentialService,
            Some("issuer-service") => Mode::IssuerService,
            _ => anyhow::bail!("IDENTITY_HUB_MODE must be credential-service or issuer-service"),
        };
        // No default: whoever holds it can mint STS tokens that read this
        // service's stored credentials, and create OID4VCI offers (2026-10-16
        // audit, C1: it used to default to the DCP TCK's public `tck-secret`).
        let sts_client_secret = get("STS_CLIENT_SECRET").context(
            "IDENTITY_HUB_STS_CLIENT_SECRET must be set: it has no default, as it protects the credentials",
        )?;
        let bind_addr = parse("BIND", get("BIND"), SocketAddr::from(([0, 0, 0, 0], 8080)))?;
        let scope_pattern =
            get("SCOPE_PATTERN").unwrap_or_else(|| DEFAULT_SCOPE_PATTERN.to_string());
        ScopeMatcher::new(&scope_pattern).context("IDENTITY_HUB_SCOPE_PATTERN")?;
        let holder_approval = match get("HOLDER_APPROVAL").as_deref() {
            None | Some("auto") => HolderApproval::Auto,
            Some("manual") => HolderApproval::Manual,
            _ => anyhow::bail!("IDENTITY_HUB_HOLDER_APPROVAL must be auto or manual"),
        };
        let retention_days = parse(
            "CREDENTIAL_RETENTION_DAYS",
            get("CREDENTIAL_RETENTION_DAYS"),
            DEFAULT_CREDENTIAL_RETENTION_DAYS,
        )?;
        // A verifier may have a late clock, or a list cached for a day.
        anyhow::ensure!(
            retention_days >= 1,
            "IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS must be at least 1"
        );
        let issuer = match get("ISSUER_CONFIG") {
            Some(json) => IssuerConfig::parse(&json)
                .map_err(|e| anyhow::anyhow!("IDENTITY_HUB_ISSUER_CONFIG: {e}"))?,
            None => IssuerConfig::default(),
        };
        let extra_root_certs: Vec<_> = get("EXTRA_ROOT_CERTS")
            .map(String::into_bytes)
            .into_iter()
            .collect();
        for pem in &extra_root_certs {
            check_root_certs(pem).context("IDENTITY_HUB_EXTRA_ROOT_CERTS")?;
        }
        #[cfg(feature = "trusted-issuers-registry")]
        let trusted_issuers_registry = match (
            get("TRUSTED_ISSUERS_REGISTRY"),
            get("TRUSTED_ISSUERS_REGISTRY_DID"),
        ) {
            (None, None) => None,
            (Some(base_url), did) => {
                let did = did.unwrap_or_else(|| registry_did_from_url(&base_url));
                Some(TrustedIssuersRegistry { base_url, did })
            }
            (None, Some(_)) => anyhow::bail!(
                "IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY_DID needs IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY"
            ),
        };
        // One alone must not start a hub with throwaway keys.
        let vault = match (get("VAULT_PATH"), get("VAULT_KEY_FILE")) {
            (None, None) => None,
            (Some(path), Some(key_file)) => Some(VaultFiles {
                path: path.into(),
                key_file: key_file.into(),
            }),
            _ => anyhow::bail!(
                "IDENTITY_HUB_VAULT_PATH and IDENTITY_HUB_VAULT_KEY_FILE must be set together"
            ),
        };
        if let Some(VaultFiles { path, key_file }) = &vault {
            // Else a hub started elsewhere would have a new vault, so new keys.
            anyhow::ensure!(
                path.is_absolute() && key_file.is_absolute(),
                "IDENTITY_HUB_VAULT_PATH and IDENTITY_HUB_VAULT_KEY_FILE must be absolute paths"
            );
        }
        let config = Config {
            mode,
            bind_addr,
            did_host: get("DID_HOST").unwrap_or_else(|| format!("localhost:{}", bind_addr.port())),
            // Not settings of the hub: an identity has them.
            did_path: get("DID_PATH").unwrap_or_else(|| mode.did_path_segment().to_string()),
            endpoint_path: get("ENDPOINT_PATH").unwrap_or_default(),
            sts_client_id: get("STS_CLIENT_ID").unwrap_or_else(|| "tck-client".to_string()),
            sts_client_secret,
            scope_pattern,
            insecure_http: parse("INSECURE_HTTP", get("INSECURE_HTTP"), true)?,
            trusted_issuer_dids: list("TRUSTED_ISSUER_DIDS")?,
            #[cfg(feature = "trusted-issuers-registry")]
            trusted_issuers_registry,
            known_holder_pids: list("KNOWN_HOLDER_PIDS")?,
            allowed_outbound_hosts: list("ALLOW_RESOLVE_HOSTS")?,
            #[cfg(feature = "oid4vci")]
            oid4vci_client_id: get("OID4VCI_CLIENT_ID"),
            #[cfg(feature = "oid4vci")]
            oid4vci_offer_endpoint: parse(
                "OID4VCI_OFFER_ENDPOINT",
                get("OID4VCI_OFFER_ENDPOINT"),
                false,
            )?,
            #[cfg(feature = "oid4vci")]
            oid4vci_offer_tx_code: get("OID4VCI_OFFER_TX_CODE"),
            extra_root_certs,
            admin_bind: parse(
                "ADMIN_BIND",
                get("ADMIN_BIND"),
                DEFAULT_ADMIN_BIND.parse().expect("a valid default"),
            )?,
            admin_token: get("ADMIN_TOKEN"),
            participant_context_id: get("PARTICIPANT_CONTEXT_ID")
                .unwrap_or_else(|| DEFAULT_PARTICIPANT_CONTEXT_ID.to_string()),
            holder_approval,
            issuer,
            credential_retention_secs: retention_days.saturating_mul(SECS_PER_DAY),
        };
        Ok(Self {
            services: vec![config],
            vault,
        })
    }
}

fn check_root_certs(pem: &[u8]) -> anyhow::Result<()> {
    // It would be kept in clear.
    anyhow::ensure!(
        !String::from_utf8_lossy(pem).contains("PRIVATE KEY"),
        "it has a private key"
    );
    add_root_certs(reqwest::Client::builder(), pem)?.build()?;
    Ok(())
}

/// Makes `client` trust the certificates of `pem` too.
pub(crate) fn add_root_certs(
    client: reqwest::ClientBuilder,
    pem: &[u8],
) -> anyhow::Result<reqwest::ClientBuilder> {
    let certificates = reqwest::Certificate::from_pem_bundle(pem)?;
    anyhow::ensure!(!certificates.is_empty(), "no PEM certificate");
    let certificates = certificates.into_iter();
    Ok(certificates.fold(client, |client, c| client.add_root_certificate(c)))
}

/// The `did:web` a registry base URL's host and port resolve to:
/// `https://registry.example:8443/` is `did:web:registry.example%3A8443`.
#[cfg(feature = "trusted-issuers-registry")]
fn registry_did_from_url(base_url: &str) -> String {
    let authority = base_url
        .split_once("://")
        .map_or(base_url, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    format!("did:web:{}", authority.replacen(':', "%3A", 1))
}

impl Config {
    pub fn scheme(&self) -> &'static str {
        if self.insecure_http { "http" } else { "https" }
    }

    /// The DID of this service.
    pub fn own_did(&self) -> String {
        did_web(&self.did_host, &self.did_path)
    }

    /// This service's own externally reachable base URL - the
    /// `serviceEndpoint` advertised in its DID document's
    /// `CredentialService`/`IssuerService` entry.
    pub fn base_url(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme(),
            self.did_host,
            self.endpoint_path
        )
    }

    pub fn for_test(mode: Mode, bind_addr: SocketAddr, did_host: impl Into<String>) -> Self {
        Self {
            mode,
            bind_addr,
            did_host: did_host.into(),
            did_path: mode.did_path_segment().to_string(),
            endpoint_path: String::new(),
            sts_client_id: "tck-client".to_string(),
            sts_client_secret: "tck-secret".to_string(),
            scope_pattern: DEFAULT_SCOPE_PATTERN.to_string(),
            insecure_http: true,
            trusted_issuer_dids: Vec::new(),
            #[cfg(feature = "trusted-issuers-registry")]
            trusted_issuers_registry: None,
            known_holder_pids: Vec::new(),
            allowed_outbound_hosts: Vec::new(),
            #[cfg(feature = "oid4vci")]
            oid4vci_client_id: None,
            #[cfg(feature = "oid4vci")]
            oid4vci_offer_endpoint: false,
            #[cfg(feature = "oid4vci")]
            oid4vci_offer_tx_code: None,
            extra_root_certs: Vec::new(),
            admin_bind: DEFAULT_ADMIN_BIND
                .parse()
                .expect("valid default admin bind"),
            admin_token: None,
            participant_context_id: DEFAULT_PARTICIPANT_CONTEXT_ID.to_string(),
            holder_approval: HolderApproval::Auto,
            issuer: IssuerConfig::default(),
            credential_retention_secs: DEFAULT_CREDENTIAL_RETENTION_DAYS * SECS_PER_DAY,
        }
    }

    /// Builder-style setter for
    /// [`trusted_issuers_registry`](Self::trusted_issuers_registry).
    #[cfg(feature = "trusted-issuers-registry")]
    pub fn with_trusted_issuers_registry(
        mut self,
        base_url: impl Into<String>,
        did: impl Into<String>,
    ) -> Self {
        self.trusted_issuers_registry = Some(TrustedIssuersRegistry {
            base_url: base_url.into(),
            did: did.into(),
        });
        self
    }

    /// Builder-style setter for [`trusted_issuer_dids`](Self::trusted_issuer_dids),
    /// so the common case (`for_test`'s permissive empty default) doesn't
    /// need every call site updated just to opt in.
    pub fn with_trusted_issuer_dids(mut self, trusted_issuer_dids: Vec<String>) -> Self {
        self.trusted_issuer_dids = trusted_issuer_dids;
        self
    }

    /// Builder-style setter for [`known_holder_pids`](Self::known_holder_pids),
    /// mirroring [`Config::with_trusted_issuer_dids`].
    pub fn with_known_holder_pids(mut self, known_holder_pids: Vec<String>) -> Self {
        self.known_holder_pids = known_holder_pids;
        self
    }
}
