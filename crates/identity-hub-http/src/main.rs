use std::net::SocketAddr;

use clap::{Parser, Subcommand};
use identity_hub_core::keys::EphemeralKeys;
use identity_hub_core::records::Vault;
use identity_hub_core::scope::DEFAULT_SCOPE_PATTERN;
use identity_hub_http::config::{
    DEFAULT_ADMIN_BIND, DEFAULT_CREDENTIAL_RETENTION_DAYS, DEFAULT_PARTICIPANT_CONTEXT_ID,
    HolderApproval, Mode, SECS_PER_DAY,
};
use identity_hub_http::issuer_config::IssuerConfig;
use identity_hub_http::{Config, build_admin, build_with_vault, start_tasks};

/// ds-identity-hub-rs: a from-scratch Rust DCP Identity Hub bootstrap. Boots
/// as either a Credential Service (Verifiable Presentation Protocol +
/// Credential Issuance Protocol) or a minimal Issuer Service (Credential
/// Issuance Protocol only) - see ARCHITECTURE.md.
#[derive(Debug, Parser)]
#[command(name = "identity-hub", version)]
struct Cli {
    #[command(subcommand)]
    mode: CliMode,
}

#[derive(Debug, Subcommand)]
enum CliMode {
    /// Run as a Credential Service: Presentation API, Storage API,
    /// Credential Offer API, DID hosting, and the embedded STS.
    CredentialService(CommonArgs),
    /// Run as a minimal Issuer Service: Credential Request API, Credential
    /// Request Status API, Issuer Metadata API, DID hosting, and the
    /// embedded STS.
    IssuerService(CommonArgs),
}

#[derive(Debug, clap::Args)]
struct CommonArgs {
    /// Address to bind the HTTP server on.
    #[arg(long, default_value = "0.0.0.0:8080")]
    bind: SocketAddr,
    /// `host[:port]` this service is externally reachable at - embedded in
    /// its own `did:web` identity and advertised service endpoint. Defaults
    /// to `localhost:<bind port>`.
    #[arg(long)]
    did_host: Option<String>,
    /// Client id of the embedded STS, and of the OID4VCI operator endpoints if
    /// this build has them.
    #[arg(long, default_value = "tck-client")]
    sts_client_id: String,
    /// Client secret paired with `--sts-client-id`. Required, with no
    /// default: whoever holds it can mint STS tokens that read this
    /// service's stored credentials and create OID4VCI offers (2026-10-16
    /// audit, C1: it used to default to the DCP TCK's public `tck-secret`).
    /// Prefer the environment variable, which keeps it out of the process
    /// list.
    #[arg(
        long,
        env = "IDENTITY_HUB_STS_CLIENT_SECRET",
        hide_env_values = true,
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    sts_client_secret: String,
    #[arg(long, default_value = DEFAULT_SCOPE_PATTERN)]
    scope_pattern: String,
    /// Resolve/advertise `did:web` over plain HTTP instead of HTTPS - for
    /// local/test environments only. Defaults to `true` (unchanged); pass
    /// `--insecure-http false` (or `--insecure-http=false`) to turn it off
    /// and switch every `did:web` resolution this process performs, and
    /// the `serviceEndpoint` it advertises in its own DID document, to
    /// HTTPS (2026-09-20 fix, MEDIUM: previously a bare `bool` field, for
    /// which clap derives `ArgAction::SetTrue` - the flag took no value
    /// and there was no way, on any command line, to reach
    /// `insecure_http == false`; see `cli_scheme_switch_tests` below).
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
    insecure_http: bool,
    /// A DID trusted to deliver a `CredentialMessage`/`CredentialOfferMessage`
    /// to this Credential Service (may be repeated). Empty (the default)
    /// means NO issuer is trusted - the Storage API and Credential Offer
    /// API reject every write with 401 until at least one of these is
    /// given (2026-09-20 fix, HIGH; see `Config::trusted_issuer_dids`'s doc
    /// comment).
    #[arg(long = "trusted-issuer-did")]
    trusted_issuer_dids: Vec<String>,
    /// Base URL of the dataspace's trusted issuers registry
    /// (`ds-trusted-issuers-registry-rs`), e.g. `https://registry.example`.
    /// When given, it replaces `--trusted-issuer-did`: an issuer is trusted
    /// for exactly the credential types the registry's signed snapshot
    /// accredits it for, checked for the caller and for each delivered
    /// credential's own issuer. Its host is added to the outbound allow-list.
    #[cfg(feature = "trusted-issuers-registry")]
    #[arg(long)]
    trusted_issuers_registry: Option<String>,
    /// The registry's own `did:web`, holding the key that signs its
    /// snapshot. Defaults to the `did:web` of `--trusted-issuers-registry`'s
    /// host and port.
    #[cfg(feature = "trusted-issuers-registry")]
    #[arg(long, requires = "trusted_issuers_registry")]
    trusted_issuers_registry_did: Option<String>,
    /// A `holderPid` this Credential Service should accept on the Storage
    /// API (may be repeated). Empty (the default) means no restriction is
    /// configured - see `Config::known_holder_pids`'s doc comment for why
    /// that's this bootstrap's default, not a recommendation for a real
    /// deployment.
    #[arg(long = "known-holder-pid")]
    known_holder_pids: Vec<String>,
    /// An extra host (no port) this process is allowed to make outbound
    /// HTTP requests to (may be repeated), on top of the hosts
    /// `AppState::new` always derives from this process's own
    /// configuration (its own `did_host`, `127.0.0.1`, and
    /// `host.docker.internal`) - see `identity_hub_http::outbound` and
    /// `Config::allowed_outbound_hosts`'s doc comment. Empty (the default)
    /// is normally sufficient.
    #[arg(long = "allow-resolve-host")]
    allow_resolve_host: Vec<String>,
    /// OAuth client_id the OID4VCI wallet authenticates as (private_key_jwt,
    /// signed with this service's DID key). Unset keeps the pre-authorized
    /// code flow anonymous.
    #[arg(long)]
    #[cfg(feature = "oid4vci")]
    oid4vci_client_id: Option<String>,
    /// Mount the wallet's unauthenticated Credential Offer Endpoint
    /// (`GET /oid4vci/wallet/credential_offer`). Off by default.
    #[arg(long)]
    #[cfg(feature = "oid4vci")]
    oid4vci_offer_endpoint: bool,
    /// Transaction Code the Credential Offer Endpoint answers a tx_code
    /// prompt with (conformance testing).
    #[arg(long)]
    #[cfg(feature = "oid4vci")]
    oid4vci_offer_tx_code: Option<String>,
    /// Extra PEM trust anchor for outbound TLS (may be repeated).
    #[arg(long = "extra-root-cert")]
    extra_root_certs: Vec<std::path::PathBuf>,
    /// Issuer Admin API listen address (issuer-service only; loopback by
    /// default - put a gateway in front of it rather than exposing it).
    #[arg(long, default_value = DEFAULT_ADMIN_BIND)]
    admin_bind: SocketAddr,
    /// Bearer token for the Issuer Admin API. Unset (or empty) means no
    /// admin listener at all. Prefer the environment variable, which keeps
    /// the token out of the process list.
    #[arg(long, env = "IDENTITY_HUB_ADMIN_TOKEN", hide_env_values = true)]
    admin_token: Option<String>,
    /// The single participant context id the Issuer Admin API answers to
    /// (base64-encoded in its `{pc}` path segment).
    #[arg(long, default_value = DEFAULT_PARTICIPANT_CONTEXT_ID)]
    participant_context_id: String,
    /// What a Credential Request from an unknown DID does: `auto` approves
    /// the holder and delivers immediately (DCP TCK behaviour); `manual`
    /// creates a pending holder whose requests wait for an operator.
    #[arg(long, value_enum, default_value_t = HolderApproval::Auto)]
    holder_approval: HolderApproval,
    /// JSON file of the credentials to issue: the attestations, and per
    /// credential type its validity and how its claims are filled
    /// (issuer-service only; see README.md). Unset issues a
    /// MembershipCredential.
    #[arg(long, env = "IDENTITY_HUB_ISSUER_CONFIG")]
    issuer_config: Option<std::path::PathBuf>,
    /// How many days after a credential expires to delete it
    /// (credential-service), or its record, which frees its place in the
    /// revocation list (issuer-service). At least 1: a verifier may have a late
    /// clock, or a list cached for a day.
    #[arg(
        long,
        env = "IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS",
        default_value_t = DEFAULT_CREDENTIAL_RETENTION_DAYS,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    credential_retention_days: u64,
    #[cfg(feature = "vault-oxnative")]
    #[command(flatten)]
    vault: VaultArgs,
}

/// Where the identity keys, the issuer's state and the credentials received are
/// kept across restarts. Without these flags all are lost at each restart.
#[cfg(feature = "vault-oxnative")]
#[derive(Debug, Clone, clap::Args)]
struct VaultArgs {
    /// Directory of the encrypted vault, created on first use. One
    /// running hub per vault.
    #[arg(long, env = "IDENTITY_HUB_VAULT_PATH", requires = "vault_key_file")]
    vault_path: Option<std::path::PathBuf>,
    /// File holding the 32 random bytes that encrypt the vault, not
    /// accessible to "others". Losing it loses the identities.
    #[arg(long, env = "IDENTITY_HUB_VAULT_KEY_FILE", requires = "vault_path")]
    vault_key_file: Option<std::path::PathBuf>,
}

#[cfg(feature = "vault-oxnative")]
impl VaultArgs {
    fn open(&self) -> Result<Option<Box<dyn Vault>>, identity_hub_core::keys::KeyStoreError> {
        let (Some(path), Some(key_file)) = (&self.vault_path, &self.vault_key_file) else {
            return Ok(None);
        };
        let vault = identity_hub_vault_oxnative::OxnativeVault::open(path, key_file)?;
        Ok(Some(Box::new(vault)))
    }
}

/// Stops the process: a hub that can't read its keys or its state must not
/// start with others.
fn exit_on_vault_error(err: impl std::fmt::Display) -> ! {
    tracing::error!(error = %err, "cannot load the vault");
    std::process::exit(1);
}

impl CommonArgs {
    fn into_config(self, mode: Mode) -> Config {
        let extra_root_certs = self
            .extra_root_certs
            .iter()
            .map(|path| {
                std::fs::read(path)
                    .unwrap_or_else(|e| panic!("reading --extra-root-cert {}: {e}", path.display()))
            })
            .collect();
        let issuer = self.issuer_config.map_or_else(IssuerConfig::default, |path| {
            std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|json| IssuerConfig::parse(&json))
                .unwrap_or_else(|e| {
                    tracing::error!(error = %e, path = %path.display(), "cannot use --issuer-config");
                    std::process::exit(1)
                })
        });
        let did_host = self
            .did_host
            .unwrap_or_else(|| format!("localhost:{}", self.bind.port()));
        Config {
            mode,
            bind_addr: self.bind,
            did_host,
            sts_client_id: self.sts_client_id,
            sts_client_secret: self.sts_client_secret,
            scope_pattern: self.scope_pattern,
            insecure_http: self.insecure_http,
            trusted_issuer_dids: self.trusted_issuer_dids,
            #[cfg(feature = "trusted-issuers-registry")]
            trusted_issuers_registry: self.trusted_issuers_registry.map(|base_url| {
                let did = self
                    .trusted_issuers_registry_did
                    .unwrap_or_else(|| registry_did_from_url(&base_url));
                identity_hub_http::config::TrustedIssuersRegistry { base_url, did }
            }),
            known_holder_pids: self.known_holder_pids,
            allowed_outbound_hosts: self.allow_resolve_host,
            #[cfg(feature = "oid4vci")]
            oid4vci_client_id: self.oid4vci_client_id,
            #[cfg(feature = "oid4vci")]
            oid4vci_offer_endpoint: self.oid4vci_offer_endpoint,
            #[cfg(feature = "oid4vci")]
            oid4vci_offer_tx_code: self.oid4vci_offer_tx_code,
            extra_root_certs,
            admin_bind: self.admin_bind,
            // An empty token would accept `Authorization: Bearer ` - treat
            // it as no token (no admin listener).
            admin_token: self.admin_token.filter(|t| !t.is_empty()),
            participant_context_id: self.participant_context_id,
            holder_approval: self.holder_approval,
            issuer,
            credential_retention_secs: self.credential_retention_days.saturating_mul(SECS_PER_DAY),
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    #[cfg(feature = "vault-oxnative")]
    let vault = {
        let (CliMode::CredentialService(args) | CliMode::IssuerService(args)) = &cli.mode;
        args.vault.open().unwrap_or_else(|e| exit_on_vault_error(e))
    };
    #[cfg(not(feature = "vault-oxnative"))]
    let vault: Option<Box<dyn Vault>> = None;
    let config = match cli.mode {
        CliMode::CredentialService(args) => args.into_config(Mode::CredentialService),
        CliMode::IssuerService(args) => args.into_config(Mode::IssuerService),
    };

    tracing::info!(
        mode = ?config.mode,
        bind = %config.bind_addr,
        did_host = %config.did_host,
        "starting ds-identity-hub-rs"
    );

    // 2026-09-20 fix (HIGH): an empty trusted-issuer allow-list now means
    // "trust nobody", not "no restriction" - see
    // `Config::trusted_issuer_dids`'s doc comment. Booting still succeeds
    // (a real deployment may legitimately add its first `--trusted-issuer-did`
    // after standing the process up), but an operator who forgot the flag
    // entirely should find out from the logs, not from every write silently
    // getting 401.
    #[cfg(feature = "trusted-issuers-registry")]
    let via_registry = match &config.trusted_issuers_registry {
        Some(registry) => {
            tracing::info!(
                registry = %registry.base_url,
                registry_did = %registry.did,
                "issuers are trusted through the trusted issuers registry's signed snapshot"
            );
            true
        }
        None => false,
    };
    #[cfg(not(feature = "trusted-issuers-registry"))]
    let via_registry = false;
    if !via_registry
        && config.mode == Mode::CredentialService
        && config.trusted_issuer_dids.is_empty()
    {
        tracing::warn!(
            "no --trusted-issuer-did (or --trusted-issuers-registry) configured: the Storage API \
             (POST /credentials) and Credential Offer API (POST /offers) will reject every write \
             with 401 until one is given"
        );
    }

    if vault.is_none() {
        tracing::warn!(
            "no vault configured: the identity keys, the issuer's state (holders, credential \
             records, revocation list) and the credentials received are lost at each restart, and \
             what this process signs then stops verifying"
        );
    }
    let vault = vault.as_deref().unwrap_or(&EphemeralKeys);
    let (state, router) =
        build_with_vault(config.clone(), vault).unwrap_or_else(|e| exit_on_vault_error(e));

    // Proves the Contreforts round trip at startup, mirroring
    // ds-sql-dps-rs's dataplane/src/lib.rs::build(): the same graph this
    // process's Storage API/Credential Offer API write into
    // (state.store.graph()) is reachable through Contreforts' own
    // connector interface, keyed by this project's own EntityKinds - see
    // identity-hub-contreforts's crate docs and ../../ARCHITECTURE.md,
    // "Provenance: Contreforts". Only meaningful in Credential Service mode
    // (the Issuer Service mode has no credential graph to speak of).
    if config.mode == Mode::CredentialService {
        use contreforts_core::ContrefortsConnector;
        let connector =
            identity_hub_contreforts::CredentialGraphConnector::new(state.store.graph());
        match connector
            .pull(
                contreforts_core::EntityKind::new(identity_hub_contreforts::STORED_CREDENTIAL_KIND),
                None,
            )
            .await
        {
            Ok(docs) => {
                tracing::info!(
                    count = docs.len(),
                    "ContrefortsConnector::pull round trip (stored credentials)"
                )
            }
            Err(e) => tracing::warn!(error = %e, "ContrefortsConnector::pull round trip failed"),
        }
    }

    if config.admin_token.is_some() && config.mode != Mode::IssuerService {
        tracing::warn!(
            "--admin-token is ignored: the Issuer Admin API exists in issuer-service mode only"
        );
    }
    let admin = match build_admin(&state) {
        Some(admin_router) => {
            let listener = match tokio::net::TcpListener::bind(config.admin_bind).await {
                Ok(listener) => listener,
                Err(err) => {
                    tracing::error!(error = %err, bind = %config.admin_bind, "cannot bind the Issuer Admin API");
                    std::process::exit(1);
                }
            };
            tracing::info!(
                admin_bind = %config.admin_bind,
                participant_context_id = %config.participant_context_id,
                holder_approval = ?config.holder_approval,
                "serving the Issuer Admin API"
            );
            Some(tokio::spawn(async move {
                axum::serve(listener, admin_router).await
            }))
        }
        None => None,
    };

    let listener = match tokio::net::TcpListener::bind(config.bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(error = %err, bind = %config.bind_addr, "cannot bind the public API");
            std::process::exit(1);
        }
    };
    start_tasks(&state);
    let public = async { axum::serve(listener, router).await };
    let result = match admin {
        Some(admin) => tokio::select! {
            result = public => result,
            joined = admin => joined.unwrap_or_else(|e| Err(std::io::Error::other(e))),
        },
        None => public.await,
    };
    if let Err(err) = result {
        tracing::error!(error = %err, "server exited with an error");
        std::process::exit(1);
    }
}

/// TDD coverage for the 2026-09-20 independent security audit's
/// `--insecure-http` finding (MEDIUM): the flag that selects plain-HTTP
/// `did:web` resolution cannot be turned off by any command line, so this
/// binary has no way to do HTTPS `did:web` resolution at all.
///
/// `CommonArgs::insecure_http` is a bare `bool` field, for which clap
/// derives [`clap::ArgAction::SetTrue`]: the flag takes no value, so
/// `--insecure-http false` is rejected as an unexpected positional
/// argument, `--insecure-http=false` as "a value was provided but none was
/// expected", and there is no generated `--no-insecure-http` counterpart
/// (clap only derives one for [`clap::ArgAction::SetFalse`], which is not
/// what a `default_value_t = true` bare `bool` gets). The explicit
/// `default_value_t = true` then pins the field permanently `true` -
/// present or absent, the parsed value is the same.
///
/// Whether that matters is not a style question: [`Config::scheme`] turns
/// this one `bool` into the scheme used for *every* `did:web` resolution
/// this process performs (`auth::verify_bearer_token`,
/// `validation`'s issuer checks, `outbound::check_did`) and for the
/// `serviceEndpoint` this service advertises in its own DID document.
/// Stuck `true`, the binary can only ever fetch counterparties' DID
/// documents - the documents whose keys it then verifies signatures
/// against - over unauthenticated plain HTTP, and can only ever advertise
/// an `http://` endpoint of its own, which `base.protocol.md` forbids for
/// a real deployment.
///
/// ## Why the tests below enumerate candidate command lines
///
/// The fix has more than one defensible shape (an explicit-value
/// `--insecure-http <true|false>`, or a second `--secure-http` flag), and
/// this half of the pair deliberately does not pick one: what the finding
/// says is that *no* invocation reaches `insecure_http == false`, so the
/// tests try each form an operator would reasonably reach for and require
/// that at least one of them work. Today every one of them fails, three
/// by clap rejection and one by silently parsing to `true`.
///
/// ## What must not regress
///
/// The permissive default is not the bug and is not in scope: a bare
/// `credential-service` with no scheme flag at all must still come out
/// `insecure_http == true`, matching this bootstrap's local/test-only
/// scope and every existing invocation in `ARCHITECTURE.md`, the TCK
/// harness, and `bench/`. `insecure_http_still_defaults_to_true` pins
/// that, and passes both before and after the fix.
#[cfg(test)]
mod cli_scheme_switch_tests {
    use super::*;

    /// Every command line an operator could reasonably reach for to ask
    /// this binary for HTTPS `did:web` resolution. The fix needs to make
    /// (at least) one of them work; it does not matter to these tests
    /// which.
    const OFF_SWITCH_CANDIDATES: &[&[&str]] = &[
        &["--insecure-http", "false"],
        &["--insecure-http=false"],
        &["--no-insecure-http"],
        &["--secure-http"],
    ];

    fn argv(subcommand: &str, extra: &[&str]) -> Vec<String> {
        let mut argv = vec![
            "identity-hub".to_string(),
            subcommand.to_string(),
            "--sts-client-secret".to_string(),
            "test-secret".to_string(),
        ];
        argv.extend(extra.iter().map(|arg| (*arg).to_string()));
        argv
    }

    fn parse(subcommand: &str, extra: &[&str]) -> Result<Cli, String> {
        Cli::try_parse_from(argv(subcommand, extra)).map_err(|err| {
            err.to_string()
                .lines()
                .next()
                .unwrap_or("<no message>")
                .to_string()
        })
    }

    fn parsed_insecure_http(subcommand: &str, extra: &[&str]) -> Result<bool, String> {
        parse(subcommand, extra).map(|cli| match cli.mode {
            CliMode::CredentialService(args) | CliMode::IssuerService(args) => args.insecure_http,
        })
    }

    fn parsed_config(subcommand: &str, extra: &[&str]) -> Result<Config, String> {
        parse(subcommand, extra).map(|cli| match cli.mode {
            CliMode::CredentialService(args) => args.into_config(Mode::CredentialService),
            CliMode::IssuerService(args) => args.into_config(Mode::IssuerService),
        })
    }

    /// The first candidate command line that actually reaches
    /// `insecure_http == false` for `subcommand`, or a report of why every
    /// one of them failed.
    fn off_switch_for(subcommand: &str) -> Result<&'static [&'static str], String> {
        let mut report = String::new();
        for candidate in OFF_SWITCH_CANDIDATES {
            match parsed_insecure_http(subcommand, candidate) {
                Ok(false) => return Ok(candidate),
                Ok(true) => report.push_str(&format!(
                    "  {candidate:?}: accepted, but insecure_http still parsed as true\n"
                )),
                Err(err) => {
                    report.push_str(&format!("  {candidate:?}: rejected by clap: {err}\n"));
                }
            }
        }
        Err(report)
    }

    #[test]
    fn insecure_http_can_be_turned_off_from_the_command_line() {
        if let Err(report) = off_switch_for("credential-service") {
            panic!(
                "no command line makes `identity-hub credential-service` resolve `did:web` over \
                 HTTPS - `insecure_http` is unreachable except as `true`:\n{report}"
            );
        }
    }

    #[test]
    fn turning_insecure_http_off_selects_https_did_web_resolution() {
        let off_switch = off_switch_for("credential-service").unwrap_or_else(|report| {
            panic!("no command line turns plain-HTTP `did:web` resolution off:\n{report}")
        });

        let config = parsed_config("credential-service", off_switch)
            .unwrap_or_else(|err| panic!("{off_switch:?} no longer parses: {err}"));

        assert!(
            !config.insecure_http,
            "{off_switch:?} must reach Config::insecure_http == false"
        );
        assert_eq!(
            config.scheme(),
            "https",
            "with the scheme switch off, every did:web resolution and this service's own \
             advertised serviceEndpoint must use HTTPS"
        );
        assert!(
            config.base_url().starts_with("https://"),
            "advertised base URL must be HTTPS, got {}",
            config.base_url()
        );
    }

    #[test]
    fn both_subcommands_accept_the_scheme_switch() {
        let off_switch = off_switch_for("credential-service").unwrap_or_else(|report| {
            panic!("no command line turns plain-HTTP `did:web` resolution off:\n{report}")
        });

        // The flag lives on the shared `CommonArgs`, so whatever shape the
        // fix gives it must work identically for the Issuer Service, which
        // resolves holder DIDs on exactly the same code path.
        assert_eq!(
            parsed_insecure_http("issuer-service", off_switch),
            Ok(false),
            "{off_switch:?} works for credential-service but not for issuer-service"
        );
    }

    /// Regression floor: the permissive default is out of scope for this
    /// finding and must survive the fix untouched.
    #[test]
    fn insecure_http_still_defaults_to_true() {
        assert_eq!(
            parsed_insecure_http("credential-service", &[]),
            Ok(true),
            "omitting the scheme flag must still mean plain-HTTP did:web resolution"
        );
        assert_eq!(
            parsed_insecure_http("issuer-service", &["--bind", "0.0.0.0:8081"]),
            Ok(true),
            "omitting the scheme flag must still mean plain-HTTP did:web resolution"
        );
        let config = parsed_config("credential-service", &[])
            .expect("the documented default invocation must keep parsing");
        assert_eq!(config.scheme(), "http");
    }
}

/// The Issuer Admin API flags (governance contract, section 1).
#[cfg(test)]
mod cli_admin_flag_tests {
    use super::*;

    fn config(extra: &[&str]) -> Config {
        let mut argv = vec![
            "identity-hub",
            "issuer-service",
            "--sts-client-secret",
            "test-secret",
        ];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).expect("parses").mode {
            CliMode::IssuerService(args) => args.into_config(Mode::IssuerService),
            CliMode::CredentialService(_) => unreachable!(),
        }
    }

    #[test]
    fn defaults() {
        // SAFETY: test-only; no other test in this binary reads this variable.
        unsafe { std::env::remove_var("IDENTITY_HUB_ADMIN_TOKEN") };
        let config = config(&[]);
        assert_eq!(config.admin_bind.to_string(), "127.0.0.1:8182");
        assert_eq!(config.admin_token, None);
        assert_eq!(config.participant_context_id, "issuer");
        assert_eq!(config.holder_approval, HolderApproval::Auto);
    }

    #[test]
    fn explicit_flags() {
        let config = config(&[
            "--admin-bind",
            "0.0.0.0:9000",
            "--admin-token",
            "s3cret",
            "--participant-context-id",
            "tenant",
            "--holder-approval",
            "manual",
        ]);
        assert_eq!(config.admin_bind.to_string(), "0.0.0.0:9000");
        assert_eq!(config.admin_token.as_deref(), Some("s3cret"));
        assert_eq!(config.participant_context_id, "tenant");
        assert_eq!(config.holder_approval, HolderApproval::Manual);
    }

    #[test]
    fn empty_token_means_no_admin_api() {
        assert_eq!(config(&["--admin-token", ""]).admin_token, None);
    }
}

#[cfg(feature = "trusted-issuers-registry")]
/// The `did:web` a registry base URL's host and port resolve to:
/// `https://registry.example:8443/` is `did:web:registry.example%3A8443`.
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

#[cfg(test)]
mod registry_feature_tests {
    use super::Cli;
    use clap::Parser;

    fn parses(extra: &[&str]) -> bool {
        let mut argv = vec![
            "identity-hub",
            "credential-service",
            "--sts-client-secret",
            "test-secret",
        ];
        argv.extend_from_slice(extra);
        Cli::try_parse_from(argv).is_ok()
    }

    /// The registry integration is behind the `trusted-issuers-registry`
    /// feature: a default build has no registry flags at all.
    #[test]
    #[cfg(not(feature = "trusted-issuers-registry"))]
    fn without_the_feature_the_registry_flags_do_not_exist() {
        assert!(!parses(&[
            "--trusted-issuers-registry",
            "https://registry.example"
        ]));
        assert!(!parses(&[
            "--trusted-issuers-registry-did",
            "did:web:registry.example"
        ]));
    }

    #[test]
    #[cfg(feature = "trusted-issuers-registry")]
    fn with_the_feature_the_registry_flags_exist() {
        assert!(parses(&[
            "--trusted-issuers-registry",
            "https://registry.example"
        ]));
    }
}

#[cfg(all(test, feature = "trusted-issuers-registry"))]
mod registry_did_tests {
    use super::registry_did_from_url;

    #[test]
    fn the_registry_did_defaults_to_the_did_web_of_its_url() {
        assert_eq!(
            registry_did_from_url("https://Registry.example"),
            "did:web:registry.example"
        );
        assert_eq!(
            registry_did_from_url("http://localhost:8090/"),
            "did:web:localhost%3A8090"
        );
    }
}

/// 2026-10-16 audit, C1 (CRITICAL): `--sts-client-secret` defaulted to the
/// DCP TCK's public `tck-secret`, so a hub started without it let anyone
/// mint STS tokens (reading every stored credential through the
/// Presentation API) and OID4VCI offers (credentials signed by this
/// issuer). The secret is now required, from the flag or
/// `IDENTITY_HUB_STS_CLIENT_SECRET`, and must not be empty.
#[cfg(test)]
mod sts_client_secret_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("identity-hub").chain(args.iter().copied()))
    }

    #[test]
    fn a_hub_without_an_sts_client_secret_does_not_start() {
        for mode in ["credential-service", "issuer-service"] {
            let err = parse(&[mode]).expect_err("no operator secret, no hub");
            assert!(
                err.to_string().contains("--sts-client-secret"),
                "{mode}: the error names the missing flag: {err}"
            );
        }
    }

    #[test]
    fn an_empty_sts_client_secret_is_refused() {
        assert!(parse(&["issuer-service", "--sts-client-secret", ""]).is_err());
    }

    #[test]
    fn an_explicit_sts_client_secret_reaches_the_config() {
        let cli = parse(&["issuer-service", "--sts-client-secret", "s3cret"]).unwrap();
        let CliMode::IssuerService(args) = cli.mode else {
            panic!("issuer-service parses as IssuerService");
        };
        let config = args.into_config(Mode::IssuerService);
        assert_eq!(config.sts_client_secret, "s3cret");
        assert_eq!(config.sts_client_id, "tck-client");
    }
}

/// The wallet's OID4VCI options (`oid4vci` feature).
#[cfg(test)]
mod oid4vci_flag_tests {
    use super::*;

    #[test]
    fn the_flags_exist_only_with_the_feature() {
        for flag in [
            &["--oid4vci-client-id", "c"][..],
            &["--oid4vci-offer-endpoint"],
            &["--oid4vci-offer-tx-code", "1234"],
        ] {
            let argv = ["identity-hub", "credential-service"];
            let secret = ["--sts-client-secret", "test-secret"];
            let argv = argv.iter().chain(&secret).chain(flag);
            let parsed = Cli::try_parse_from(argv).is_ok();
            assert_eq!(parsed, cfg!(feature = "oid4vci"), "{flag:?}");
        }
    }
}

#[cfg(test)]
mod credential_retention_tests {
    use super::*;

    fn days(extra: &[&str]) -> Option<u64> {
        let argv = ["identity-hub", "issuer-service", "--sts-client-secret", "s"];
        let cli = Cli::try_parse_from(argv.iter().chain(extra)).ok()?;
        let (CliMode::IssuerService(args) | CliMode::CredentialService(args)) = cli.mode;
        Some(args.credential_retention_days)
    }

    #[test]
    fn it_is_a_week_unless_set_and_never_nothing() {
        assert_eq!(days(&[]), Some(7));
        assert_eq!(days(&["--credential-retention-days", "1"]), Some(1));
        assert_eq!(days(&["--credential-retention-days", "0"]), None);
    }
}

/// Persistent identity keys (`vault-oxnative` feature).
#[cfg(test)]
mod vault_flag_tests {
    use super::*;

    fn parses(extra: &[&str]) -> bool {
        let argv = [
            "identity-hub",
            "issuer-service",
            "--sts-client-secret",
            "test-secret",
        ];
        Cli::try_parse_from(argv.iter().chain(extra)).is_ok()
    }

    const BOTH: [&str; 4] = ["--vault-path", "/v", "--vault-key-file", "/k"];

    #[test]
    #[cfg(not(feature = "vault-oxnative"))]
    fn without_the_feature_the_vault_flags_do_not_exist() {
        assert!(!parses(&BOTH));
    }

    /// One flag alone must not start a hub with throwaway keys.
    #[test]
    #[cfg(feature = "vault-oxnative")]
    fn the_vault_flags_only_work_together() {
        assert!(parses(&[]));
        assert!(parses(&BOTH));
        assert!(!parses(&BOTH[..2]));
        assert!(!parses(&BOTH[2..]));
    }
}
