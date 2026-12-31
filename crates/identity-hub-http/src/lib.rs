//! axum HTTP surface for `ds-identity-hub-rs`. See `../../ARCHITECTURE.md`
//! for scope, and `tests/dcp_tck.rs` for the real, official `dcp-tck`
//! conformance test this crate is checked against.

mod admin;
pub mod auth;
pub mod cli;
mod commands;
pub mod config;
mod handlers;
pub mod issuer;
pub mod issuer_config;
#[cfg(feature = "oid4vci")]
pub mod oid4vci;
pub mod outbound;
pub mod persistence;
pub mod registry_trust;
pub mod settings;
pub mod state;
pub mod validation;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use tokio::net::TcpListener;

pub use config::{Config, Mode};
use identity_hub_core::records::Vault;
pub use state::{AppState, VaultError};

/// Builds the full application: state plus router, not yet bound to a
/// socket. Its identity keys and state are new and lost with the process; see
/// [`build_with_vault`].
pub fn build(config: Config) -> (Arc<AppState>, Router) {
    with_router(AppState::new(config))
}

/// [`build`], with the keys and the state that `vault` holds for this service.
pub fn build_with_vault(
    config: Config,
    vault: &dyn Vault,
) -> Result<(Arc<AppState>, Router), VaultError> {
    Ok(with_router(AppState::with_vault(config, vault)?))
}

/// [`build_with_vault`] for services that share a listener: one router for all. Each needs its own
/// `Config::did_path` and `Config::endpoint_path`.
pub fn build_together(
    services: Vec<Config>,
    vault: &dyn Vault,
) -> Result<(Vec<Arc<AppState>>, Router), VaultError> {
    let mut states = Vec::new();
    let mut routers = Router::new();
    for config in services {
        let (state, router) = build_with_vault(config, vault)?;
        states.push(state);
        routers = routers.merge(router);
    }
    Ok((states, routers))
}

fn with_router(state: AppState) -> (Arc<AppState>, Router) {
    let state = Arc::new(state);
    let router = handlers::router(state.clone());
    (state, router)
}

/// Starts what this service does on its own: the deletion, now and every hour,
/// of what `AppState::purge_expired` finds and, for an Issuer Service, the
/// deliveries approved before a restart. To call once it can be reached,
/// since holders resolve its DID.
pub fn start_tasks(state: &Arc<AppState>) {
    if state.mode() == Mode::IssuerService {
        handlers::resume_deliveries(state);
    }
    let state = Arc::downgrade(state);
    tokio::spawn(async move {
        let mut every_hour = tokio::time::interval(Duration::from_secs(3600));
        loop {
            every_hour.tick().await;
            let Some(state) = state.upgrade() else { return };
            match state.purge_expired(dcp_core::now_secs()) {
                Ok(0) => {}
                Ok(deleted) => tracing::info!(deleted, "deleted credentials long expired"),
                Err(e) => tracing::error!(error = %e, "expired credentials could not be deleted"),
            }
        }
    });
}

/// Builds the Issuer Admin API router (see `admin`), to be served on its
/// own listener (`Config::admin_bind`). `None` - no admin surface at all -
/// unless this is an Issuer Service *and* a non-empty admin token is
/// configured: deny by default.
pub fn build_admin(state: &Arc<AppState>) -> Option<Router> {
    let token = admin_token(&state.config)?;
    (state.mode() == Mode::IssuerService)
        .then(|| admin::router(admin::issuer_routes(state.clone()), token))
}

fn admin_token(config: &Config) -> Option<&str> {
    config.admin_token.as_deref().filter(|t| !t.is_empty())
}

/// The admin API of a whole hub, which has `states`: its `commands` and, if one of them is an Issuer
/// Service, what [`build_admin`] has. `None` without an admin token.
fn build_hub_admin(states: &[Arc<AppState>], commands: commands::Commands) -> Option<Router> {
    // The same in each.
    let token = admin_token(&states.first()?.config)?;
    let issuer = states.iter().find(|s| s.mode() == Mode::IssuerService);
    let routes = commands::routes(commands);
    let routes = match issuer {
        Some(issuer) => routes.merge(admin::issuer_routes(issuer.clone())),
        None => routes,
    };
    Some(admin::router(routes, token))
}

/// Binds `config.bind_addr` and serves `router` until the process is
/// stopped (or, in a test, until the returned future is dropped/aborted).
pub async fn serve(config: &Config, router: Router) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    axum::serve(listener, router).await
}
