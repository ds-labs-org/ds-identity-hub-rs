//! The commands of the program over HTTP, for whoever has the admin token:
//!
//! | Command | Endpoint |
//! |---|---|
//! | `config show` | `GET /v1alpha/settings` |
//! | `config import` | `PATCH /v1alpha/settings` |
//! | `identity set NAME` | `PATCH /v1alpha/identities/{name}` |
//! | `identity remove NAME` | `DELETE /v1alpha/identities/{name}` |
//! | `identity purge DID` | `POST /v1alpha/vault/purge` |
//! | `identity change-key DID` | `POST /v1alpha/vault/change-key` |
//!
//! They do what the commands do, with `crate::settings`, and like them for the next start. Only a new key
//! is published before, for those who keep the DID document for a while. The store of
//! the settings is opened for each request only, so the command line can have it in between. The vault is
//! the hub's while it runs: only this API can change a key in it then, or erase what the hub does not
//! host.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
#[cfg(feature = "multi-did")]
use identity_hub_core::{identity::ServiceIdentity, records::Vault};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

#[cfg(feature = "multi-did")]
use crate::AppState;
use crate::admin::{error, parse_body};
use crate::settings::{self, Refused};

pub(crate) struct Commands {
    /// Where the settings are: the variables that say it.
    pub place: BTreeMap<String, String>,
    #[cfg(feature = "multi-did")]
    pub vault: Option<Arc<dyn Vault>>,
    /// The services that this process hosts.
    #[cfg(feature = "multi-did")]
    pub hosted: Vec<Arc<AppState>>,
    /// The store can only be opened once.
    pub one_at_a_time: Mutex<()>,
}

pub(crate) fn routes(commands: Commands) -> Router {
    let routes = Router::new().route("/v1alpha/settings", get(show).patch(import));
    #[cfg(feature = "multi-did")]
    let routes = routes
        .route(
            "/v1alpha/identities/{name}",
            axum::routing::patch(identities::set).delete(identities::remove),
        )
        .route(
            "/v1alpha/vault/purge",
            axum::routing::post(identities::purge),
        )
        .route(
            "/v1alpha/vault/change-key",
            axum::routing::post(identities::change_key),
        );
    routes.with_state(Arc::new(commands))
}

impl Commands {
    /// The identity `did`, if this process hosts it.
    #[cfg(feature = "multi-did")]
    fn hosted(&self, did: &str) -> Option<&ServiceIdentity> {
        let mut identities = self.hosted.iter().map(|state| &state.identity);
        identities.find(|identity| identity.own_did() == did)
    }

    /// The variables that a command would have, with `given`.
    fn env(&self, given: BTreeMap<String, String>) -> impl Fn(&str) -> Option<String> {
        let mut variables = given;
        variables.extend(self.place.clone());
        move |name| variables.get(name).cloned()
    }

    /// Runs `command` where it can wait for the disk.
    async fn run<T: Send + 'static>(
        self: Arc<Self>,
        command: impl FnOnce(&Self) -> anyhow::Result<T> + Send + 'static,
    ) -> Result<T, Failed> {
        let done = tokio::task::spawn_blocking(move || {
            let _one = self
                .one_at_a_time
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            command(&self)
        });
        match done.await {
            Ok(result) => result.map_err(refusal),
            Err(e) => Err(refusal(Refused::Storage(e.to_string()).into())),
        }
    }
}

/// The answer when a command was not done.
struct Failed(StatusCode, String);

impl IntoResponse for Failed {
    fn into_response(self) -> Response {
        error(self.0, self.1)
    }
}

fn body<T: DeserializeOwned>(body: &[u8]) -> Result<T, Failed> {
    parse_body(body).map_err(|e| Failed(StatusCode::BAD_REQUEST, e.to_string()))
}

fn refusal(why: anyhow::Error) -> Failed {
    let (status, message) = match why.downcast_ref::<Refused>() {
        Some(Refused::NotFound(why)) => (StatusCode::NOT_FOUND, why.clone()),
        Some(Refused::Conflict(why)) => (StatusCode::CONFLICT, why.clone()),
        Some(Refused::Unavailable(why)) => {
            tracing::error!(error = %why, "the admin API can't open the settings");
            let message = "the settings can't be opened, maybe as a command uses them: try again";
            (StatusCode::SERVICE_UNAVAILABLE, message.to_string())
        }
        Some(Refused::Storage(why)) => {
            tracing::error!(error = %why, "a command of the admin API failed");
            let message = "it could not be done: the logs of the hub say why";
            (StatusCode::INTERNAL_SERVER_ERROR, message.to_string())
        }
        None => (StatusCode::BAD_REQUEST, format!("{why:#}")),
    };
    Failed(status, message)
}

/// The values of a JSON object by name. `null` is an empty one, which stands for none.
fn values(given: &[u8]) -> Result<BTreeMap<String, String>, Failed> {
    let given = body::<BTreeMap<String, Option<String>>>(given)?.into_iter();
    Ok(given.map(|(k, v)| (k, v.unwrap_or_default())).collect())
}

async fn show(State(commands): State<Arc<Commands>>) -> Result<Json<Value>, Failed> {
    let shown = commands
        .run(|commands| settings::shown(commands.env(BTreeMap::new())))
        .await?;
    let (secrets, settings): (Vec<_>, Vec<_>) =
        shown.settings.into_iter().partition(|(_, v)| v.is_none());
    let secrets: Vec<_> = secrets.into_iter().map(|(name, _)| name).collect();
    let settings = settings.into_iter().map(|(k, v)| (k.to_string(), json!(v)));
    let settings: Map<_, _> = settings.collect();
    #[cfg_attr(not(feature = "multi-did"), expect(unused_mut))]
    let mut answer = json!({"settings": settings, "secrets": secrets});
    #[cfg(feature = "multi-did")]
    {
        let identities = shown.identities.iter();
        let identities = identities.map(|(i, did)| identities::to_json(i, did.as_deref()));
        answer["identities"] = identities.collect();
    }
    Ok(Json(answer))
}

async fn import(
    State(commands): State<Arc<Commands>>,
    given: Bytes,
) -> Result<Json<Value>, Failed> {
    let given = values(&given)?;
    // The command line says it and goes on, as other programs have variables too.
    let unknown = given.keys().filter(|name| !settings::is_setting(name));
    let unknown: Vec<_> = unknown.map(String::as_str).collect();
    if !unknown.is_empty() {
        let message = format!("not settings: {}", unknown.join(", "));
        return Err(Failed(StatusCode::BAD_REQUEST, message));
    }
    let [kept, removed] = commands
        .run(|commands| settings::import_contents(commands.env(given)))
        .await?;
    tracing::info!(
        ?kept,
        ?removed,
        "settings changed over the admin API, for the next start"
    );
    Ok(Json(json!({"kept": kept, "removed": removed})))
}

#[cfg(feature = "multi-did")]
mod identities {
    use identity_hub_core::keys::KeyChange;
    use identity_hub_identities::Identity;

    use super::*;
    use crate::admin::AdminPath;

    pub(super) fn to_json(identity: &Identity, did: Option<&str>) -> Value {
        let fields = identity.shown().map(|(k, v)| (k.to_string(), json!(v)));
        let mut fields: Map<_, _> = fields.collect();
        fields.insert("name".to_string(), json!(identity.name));
        fields.insert("did".to_string(), json!(did));
        Value::Object(fields)
    }

    pub(super) async fn set(
        State(commands): State<Arc<Commands>>,
        AdminPath(name): AdminPath<String>,
        given: Bytes,
    ) -> Result<Json<Value>, Failed> {
        let changes = values(&given)?;
        let (identity, did) = commands
            .run(move |commands| {
                settings::change_identity(commands.env(BTreeMap::new()), &name, &changes)
            })
            .await?;
        tracing::info!(name = %identity.name, %did, "identity set over the admin API, for the next start");
        Ok(Json(to_json(&identity, Some(&did))))
    }

    pub(super) async fn remove(
        State(commands): State<Arc<Commands>>,
        AdminPath(name): AdminPath<String>,
    ) -> Result<Json<Value>, Failed> {
        let (name, did) = commands
            .run(move |commands| {
                let did = settings::remove_identity(commands.env(BTreeMap::new()), &name)?;
                Ok((name, did))
            })
            .await?;
        tracing::info!(%name, did, "identity removed over the admin API, for the next start");
        Ok(Json(json!({"name": name, "did": did})))
    }

    #[derive(serde::Deserialize)]
    struct Purge {
        did: String,
    }

    pub(super) async fn purge(
        State(commands): State<Arc<Commands>>,
        given: Bytes,
    ) -> Result<StatusCode, Failed> {
        let Purge { did } = body(&given)?;
        let purged = did.clone();
        commands
            .run(move |commands| {
                settings::purge(commands.env(BTreeMap::new()), &did, |_| {
                    if commands.hosted(&did).is_some() {
                        let why = format!("the hub hosts {did} until its next start");
                        return Err(Refused::Conflict(why).into());
                    }
                    let vault = commands.vault.as_ref();
                    let vault = vault.ok_or_else(settings::no_vault)?;
                    settings::forget(vault.as_ref(), &did)
                })
            })
            .await?;
        tracing::info!(did = %purged, "a DID was erased from the vault over the admin API");
        Ok(StatusCode::NO_CONTENT)
    }

    #[derive(serde::Deserialize)]
    struct ChangeKey {
        did: String,
        /// Has to be said: the two do very different things.
        compromised: bool,
    }

    pub(super) async fn change_key(
        State(commands): State<Arc<Commands>>,
        given: Bytes,
    ) -> Result<Json<Value>, Failed> {
        let ChangeKey { did, compromised } = body(&given)?;
        let change = match compromised {
            true => KeyChange::Compromised,
            false => KeyChange::Planned,
        };
        let key_id = commands
            .run(move |commands| {
                settings::change_key(commands.env(BTreeMap::new()), &did, |_| {
                    let vault = commands.vault.as_ref();
                    let vault = vault.ok_or_else(settings::no_vault)?;
                    let changed = settings::new_key(vault.as_ref(), &did, change)?;
                    if let (Some(_), Some(identity)) = (&changed, commands.hosted(&did)) {
                        match vault.load_or_create(&did) {
                            Ok(next) => identity.announce(&next),
                            // The change is done all the same.
                            Err(e) => {
                                tracing::warn!(error = %e, "the new key is not published yet")
                            }
                        }
                    }
                    Ok(changed)
                })
            })
            .await?;
        tracing::info!(%key_id, ?change, "a key was changed over the admin API, for the next start");
        Ok(Json(json!({"keyId": key_id})))
    }
}
