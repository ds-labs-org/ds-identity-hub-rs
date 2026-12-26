//! `identity-hub`: starts the hub, or changes its settings. See
//! `../../../README.md` and `../../../ARCHITECTURE.md`.

use std::collections::BTreeMap;

use identity_hub_core::keys::EphemeralKeys;
use identity_hub_core::records::Vault;
use identity_hub_http::config::{Startup, VaultFiles};
use identity_hub_http::{Mode, build_admin, build_with_vault, settings, start_tasks};
use tracing_subscriber::fmt::writer::BoxMakeWriter;

const USAGE: &str = "usage: identity-hub                 start
       identity-hub config import   keep the settings given as variables
       identity-hub config show     print the settings, without the secrets
       identity-hub --version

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

#[cfg(feature = "vault-oxnative")]
fn open_vault(
    files: &VaultFiles,
) -> Result<Box<dyn Vault>, identity_hub_core::keys::KeyStoreError> {
    let vault = identity_hub_vault_oxnative::OxnativeVault::open(&files.path, &files.key_file)?;
    Ok(Box::new(vault))
}

/// `settings` lets no build without the feature get here.
#[cfg(not(feature = "vault-oxnative"))]
fn open_vault(_: &VaultFiles) -> Result<Box<dyn Vault>, String> {
    Err("this build has no vault".to_string())
}

/// Stops the process: a hub that can't read its keys or its state must not
/// start with others.
fn exit_on_vault_error(err: impl std::fmt::Display) -> ! {
    tracing::error!(error = %err, "cannot load the vault");
    std::process::exit(1);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
            println!("identity-hub {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        ["--help" | "-h"] => {
            println!("{USAGE}");
            return Ok(());
        }
        _ => anyhow::bail!("{USAGE}"),
    }

    let Startup { config, vault } = settings::load(variable)?;
    let vault = vault.map(|files| open_vault(&files).unwrap_or_else(|e| exit_on_vault_error(e)));

    tracing::info!(
        mode = ?config.mode,
        bind = %config.bind_addr,
        did_host = %config.did_host,
        "starting ds-identity-hub-rs"
    );

    // 2026-09-20 fix (HIGH): an empty trusted-issuer allow-list now means
    // "trust nobody", not "no restriction" - see
    // `Config::trusted_issuer_dids`'s doc comment. Booting still succeeds
    // (a real deployment may legitimately add its first trusted issuer
    // after standing the process up), but an operator who forgot the setting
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
            "no IDENTITY_HUB_TRUSTED_ISSUER_DIDS (or IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY) configured: the Storage API \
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
            "IDENTITY_HUB_ADMIN_TOKEN is ignored: the Issuer Admin API exists in issuer-service mode only"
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
    Ok(())
}
