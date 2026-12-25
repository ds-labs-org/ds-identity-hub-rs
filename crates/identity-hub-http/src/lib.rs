//! axum HTTP surface for `ds-identity-hub-rs`. See `../../ARCHITECTURE.md`
//! for scope, and `tests/dcp_tck.rs` for the real, official `dcp-tck`
//! conformance test this crate is checked against.

mod admin;
pub mod auth;
pub mod config;
mod handlers;
pub mod issuer;
pub mod issuer_config;
#[cfg(feature = "oid4vci")]
pub mod oid4vci;
pub mod outbound;
pub mod persistence;
pub mod registry_trust;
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

fn with_router(state: AppState) -> (Arc<AppState>, Router) {
    let state = Arc::new(state);
    let router = handlers::router(state.clone());
    (state, router)
}

/// Starts what an Issuer Service does on its own: the deliveries approved
/// before a restart, and the deletion, now and every hour, of what
/// `AppState::purge_expired` finds. To call once this service can be reached,
/// since holders resolve its DID. Does nothing in Credential Service mode.
pub fn start_issuer(state: &Arc<AppState>) {
    if state.mode() != Mode::IssuerService {
        return;
    }
    handlers::resume_deliveries(state);
    let state = Arc::downgrade(state);
    tokio::spawn(async move {
        let mut every_hour = tokio::time::interval(Duration::from_secs(3600));
        loop {
            every_hour.tick().await;
            let Some(state) = state.upgrade() else { return };
            // A failure is already logged.
            if let Ok(deleted @ 1..) = state.purge_expired(dcp_core::now_secs()) {
                tracing::info!(deleted, "deleted the records of credentials long expired");
            }
        }
    });
}

/// Builds the Issuer Admin API router (see `admin`), to be served on its
/// own listener (`Config::admin_bind`). `None` - no admin surface at all -
/// unless this is an Issuer Service *and* a non-empty admin token is
/// configured: deny by default.
pub fn build_admin(state: &Arc<AppState>) -> Option<Router> {
    let has_token = state
        .config
        .admin_token
        .as_deref()
        .is_some_and(|t| !t.is_empty());
    (state.mode() == Mode::IssuerService && has_token).then(|| admin::router(state.clone()))
}

/// Binds `config.bind_addr` and serves `router` until the process is
/// stopped (or, in a test, until the returned future is dropped/aborted).
pub async fn serve(config: &Config, router: Router) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    axum::serve(listener, router).await
}
