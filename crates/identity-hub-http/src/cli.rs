//! The program: starts the hub, or changes its settings. `identity-hub` is this and nothing else;
//! another program can be this too, with routes of its own.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use identity_hub_core::keys::EphemeralKeys;
use identity_hub_core::records::Vault;
use tracing_subscriber::filter::{FilterFn, filter_fn};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::commands::Commands;
use crate::config::{Startup, VaultFiles};
use crate::{AppState, Mode, build_hub_admin, build_together, settings, start_tasks};

pub struct Program {
    pub name: &'static str,
    pub version: &'static str,
    /// Served next to the hub's own, on the same listener.
    pub routes: Router,
}

#[cfg(feature = "multi-did")]
const IDENTITIES: &str = "
       PROGRAM identity set NAME [FIELD=VALUE ...]
                                    make an identity, or change it. FIELD is role
                                    (credential-service or issuer-service), didPath,
                                    endpointPath, stsClientId, trustedIssuerDids,
                                    knownHolderPids or oid4vciClientId; no value is the
                                    default. Its secret is the variable
                                    IDENTITY_HUB_STS_CLIENT_SECRET
       PROGRAM identity remove NAME forget it; the vault keeps its key and credentials
       PROGRAM identity purge DID   erase these from the vault, for good, once no identity
                                    has the DID
       PROGRAM identity change-key DID [--compromised]
                                    give it a new key. What the old one signed stays valid
                                    until it expires, unless the key was compromised";
#[cfg(not(feature = "multi-did"))]
const IDENTITIES: &str = "";

const USAGE: &str = "usage: PROGRAM                 start
       PROGRAM config import   keep the settings given as variables
       PROGRAM config show     print the settings, without the secrets
       PROGRAM --versionIDENTITIES

Each command has an endpoint of the admin API too: see README.md, \"Admin API\".

There are no options any more: `--did-host H` is the setting IDENTITY_HUB_DID_HOST=H,
and `credential-service` or `issuer-service` is IDENTITY_HUB_MODE. See README.md, \"Settings\".";

/// The variables that are, or look like, settings.
fn variables() -> anyhow::Result<BTreeMap<String, String>> {
    let mut variables = BTreeMap::new();
    for (name, value) in std::env::vars_os() {
        let Ok(name) = name.into_string() else {
            continue;
        };
        if settings::is_read(&name) || settings::is_unknown(&name) {
            // A secret of random bytes would lose most of them.
            let Ok(value) = value.into_string() else {
                anyhow::bail!("{name} is not valid UTF-8");
            };
            variables.insert(name, value);
        }
    }
    Ok(variables)
}

/// The vault, for a command that changes it. `endpoint` does the same while the hub runs.
#[cfg(feature = "multi-did")]
fn stopped_vault(files: Option<VaultFiles>, endpoint: &str) -> anyhow::Result<Box<dyn Vault>> {
    let files = files.ok_or_else(settings::no_vault)?;
    // To open it would make one.
    let path = files.path.display();
    anyhow::ensure!(files.path.exists(), "there is no vault at {path}");
    open_vault(&files).map_err(|e| {
        anyhow::anyhow!(
            "{e}. While the hub runs only its admin API can: POST /v1alpha/vault/{endpoint}"
        )
    })
}

#[cfg(feature = "vault-oxdb")]
fn open_vault(
    files: &VaultFiles,
) -> Result<Box<dyn Vault>, identity_hub_core::keys::KeyStoreError> {
    let vault = identity_hub_vault_oxdb::OxdbVault::open(&files.path, &files.key_file)?;
    Ok(Box::new(vault))
}

/// `settings` lets no build without the feature get here.
#[cfg(not(feature = "vault-oxdb"))]
fn open_vault(_: &VaultFiles) -> Result<Box<dyn Vault>, String> {
    Err("this build has no vault".to_string())
}

/// Stops the process: a hub that can't read its keys or its state must not
/// start with others.
fn exit_on_vault_error(err: impl std::fmt::Display) -> ! {
    tracing::error!(error = %err, "cannot load the vault");
    std::process::exit(1);
}

/// Refuses the debug logs of the validator of the settings: they have the values it checks, secrets
/// included. `contreforts-config` silences them in its own thread only, and with more than one shape the
/// validator has others. Not directives of the `RUST_LOG` filter, where a more specific one would win.
fn without_secrets() -> FilterFn {
    filter_fn(|event| {
        let validator = event.target().split("::").next() == Some("shacl_rust");
        !validator || *event.level() <= tracing::Level::WARN
    })
}

/// Runs with the arguments and the variables of the process.
pub async fn run(program: Program) -> anyhow::Result<()> {
    let usage = USAGE
        .replace("IDENTITIES", IDENTITIES)
        .replace("PROGRAM", program.name);
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The commands have an output of their own.
    let log = match args.is_empty() {
        true => BoxMakeWriter::new(std::io::stdout),
        false => BoxMakeWriter::new(std::io::stderr),
    };
    tracing_subscriber::fmt()
        .with_writer(log)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .finish()
        .with(without_secrets())
        .init();

    let variables = variables()?;
    let variable = |name: &str| variables.get(name).cloned();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["config", "import"] => {
            let [kept, removed] = settings::import(variable)?;
            if !kept.is_empty() {
                println!("kept: {}", kept.join(", "));
            }
            if !removed.is_empty() {
                println!("removed: {}", removed.join(", "));
            }
            let names = variables.keys().map(String::as_str);
            let unknown: Vec<_> = names.filter(|name| settings::is_unknown(name)).collect();
            if !unknown.is_empty() {
                eprintln!("ignored, not settings: {}", unknown.join(", "));
            }
            return Ok(());
        }
        ["config", "show"] => {
            print!("{}", settings::show(variable)?);
            return Ok(());
        }
        ["--version" | "-V"] => {
            println!("{} {}", program.name, program.version);
            return Ok(());
        }
        ["--help" | "-h"] => {
            println!("{usage}");
            return Ok(());
        }
        #[cfg(feature = "multi-did")]
        ["identity", "set", name, ..] => {
            println!("{}", settings::set_identity(variable, name, &args[3..])?);
            return Ok(());
        }
        #[cfg(feature = "multi-did")]
        ["identity", "remove", name] => {
            let did = settings::remove_identity(variable, name)?;
            let did = did.as_deref().unwrap_or("DID");
            println!(
                "removed: {name}. A vault keeps its key and its credentials, for whoever has the \
                 same DID next. To erase them for good: {} identity purge {did}",
                program.name
            );
            return Ok(());
        }
        #[cfg(feature = "multi-did")]
        ["identity", "purge", did] => {
            settings::purge(variable, did, |files| {
                settings::forget(stopped_vault(files, "purge")?.as_ref(), did)
            })?;
            println!("purged: {did}. Its key and its credentials are gone for good");
            return Ok(());
        }
        #[cfg(feature = "multi-did")]
        ["identity", "change-key", did] | ["identity", "change-key", did, "--compromised"] => {
            use identity_hub_core::keys::KeyChange;
            let (change, then) = match args.len() {
                3 => (
                    KeyChange::Planned,
                    "What the old key signed stays valid until it expires",
                ),
                _ => (
                    KeyChange::Compromised,
                    "Nothing that the old keys signed is valid any more: issue the credentials again",
                ),
            };
            let key = settings::change_key(variable, did, |files| {
                settings::new_key(stopped_vault(files, "change-key")?.as_ref(), did, change)
            })?;
            println!("new key: {key}. {then}");
            return Ok(());
        }
        _ => anyhow::bail!("{usage}"),
    }

    let Startup { services, vault } = settings::load(variable)?;
    let vault: Option<Arc<dyn Vault>> = vault.map(|files| {
        open_vault(&files)
            .unwrap_or_else(|e| exit_on_vault_error(e))
            .into()
    });

    if vault.is_none() {
        tracing::warn!(
            "no vault configured: the identity keys, the issuer's state (holders, credential \
             records, revocation list) and the credentials received are lost at each restart, and \
             what this process signs then stops verifying"
        );
    }
    let (states, router) = build_together(services, vault.as_deref().unwrap_or(&EphemeralKeys))
        .unwrap_or_else(|e| exit_on_vault_error(e));
    for state in &states {
        tracing::info!(
            mode = ?state.config.mode,
            did = %state.identity.own_did(),
            endpoint = %state.base_url(),
            "hosting"
        );
        check(state).await;
    }
    // The settings for all: the same in each.
    let config = states[0].config.clone();

    let place = variables
        .iter()
        .filter(|(name, _)| settings::is_place(name));
    let commands = Commands {
        place: place.map(|(k, v)| (k.clone(), v.clone())).collect(),
        #[cfg(feature = "multi-did")]
        vault: vault.clone(),
        #[cfg(feature = "multi-did")]
        hosted: states
            .iter()
            .map(|s| s.identity.own_did().to_string())
            .collect(),
        one_at_a_time: Default::default(),
    };
    let admin = match build_hub_admin(&states, commands) {
        Some(admin_router) => {
            let listener = match tokio::net::TcpListener::bind(config.admin_bind).await {
                Ok(listener) => listener,
                Err(err) => {
                    tracing::error!(error = %err, bind = %config.admin_bind, "cannot bind the admin API");
                    std::process::exit(1);
                }
            };
            tracing::info!(
                admin_bind = %config.admin_bind,
                participant_context_id = %config.participant_context_id,
                holder_approval = ?config.holder_approval,
                "serving the admin API"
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
    tracing::info!(bind = %config.bind_addr, "listening");
    states.iter().for_each(start_tasks);
    let router = router.merge(program.routes);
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
    Ok(())
}

/// Says in the logs what an operator could have forgotten for a Credential Service.
async fn check(state: &AppState) {
    if state.mode() != Mode::CredentialService {
        return;
    }
    #[cfg(feature = "trusted-issuers-registry")]
    if let Some(registry) = &state.config.trusted_issuers_registry {
        tracing::info!(
            registry = %registry.base_url,
            registry_did = %registry.did,
            "issuers are trusted through the trusted issuers registry's signed snapshot"
        );
    }
    // 2026-09-20 fix (HIGH): an empty trusted-issuer allow-list now means
    // "trust nobody", not "no restriction" - see
    // `Config::trusted_issuer_dids`'s doc comment. Booting still succeeds
    // (a real deployment may legitimately add its first trusted issuer
    // after standing the process up), but an operator who forgot the setting
    // entirely should find out from the logs, not from every write silently
    // getting 401.
    if !crate::registry_trust::registry_configured(state)
        && state.config.trusted_issuer_dids.is_empty()
    {
        tracing::warn!(
            did = %state.identity.own_did(),
            "no IDENTITY_HUB_TRUSTED_ISSUER_DIDS (or IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY) configured: the Storage API \
             (POST /credentials) and Credential Offer API (POST /offers) will reject every write \
             with 401 until one is given"
        );
    }
    // Proves the Contreforts round trip at startup, mirroring
    // ds-sql-dps-rs's dataplane/src/lib.rs::build(): the same graph this
    // process's Storage API/Credential Offer API write into
    // (state.store.graph()) is reachable through Contreforts' own
    // connector interface, keyed by this project's own EntityKinds - see
    // identity-hub-contreforts's crate docs and ../../ARCHITECTURE.md,
    // "Provenance: Contreforts".
    use contreforts_core::ContrefortsConnector;
    let connector = identity_hub_contreforts::CredentialGraphConnector::new(state.store.graph());
    let kind = contreforts_core::EntityKind::new(identity_hub_contreforts::STORED_CREDENTIAL_KIND);
    match connector.pull(kind, None).await {
        Ok(docs) => {
            tracing::info!(
                count = docs.len(),
                "ContrefortsConnector::pull round trip (stored credentials)"
            )
        }
        Err(e) => tracing::warn!(error = %e, "ContrefortsConnector::pull round trip failed"),
    }
}
