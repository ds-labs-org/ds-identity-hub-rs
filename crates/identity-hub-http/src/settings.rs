//! The hub's settings and secrets, kept by `contreforts-config` in the directory
//! `CONFIG_STORE_PATH`, the secrets encrypted under the key in
//! `CONFIG_STORE_KEY_FILE`. Those two variables are the only ones read at the
//! start.
//!
//! A setting is named as the variable [`import`] reads it from. The identity
//! keys, the issuer's state and the credentials received are not settings: the
//! vault has them, and only where it is and its key file are set here.
//!
//! With the `multi-did` feature the store can have identities too
//! (`identity-hub-identities`). Each then says what [`OWN`] are for it, and the other
//! settings apply to all.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::Context;
use contreforts_config::{
    ConfigGraph, ConfigGraphError, ConfigStore, Scope, all_connector_kinds, register_connector_kind,
};
use contreforts_declaration::ConnectorValidator;
#[cfg(feature = "multi-did")]
use identity_hub_identities::Identity;

use crate::config::Startup;
use crate::issuer_config::IssuerConfig;

const PATH: &str = "CONFIG_STORE_PATH";
const KEY_FILE: &str = "CONFIG_STORE_KEY_FILE";

const PREFIX: &str = "IDENTITY_HUB_";
const NAMES: [&str; 24] = [
    "IDENTITY_HUB_MODE",
    "IDENTITY_HUB_BIND",
    "IDENTITY_HUB_DID_HOST",
    "IDENTITY_HUB_STS_CLIENT_ID",
    "IDENTITY_HUB_STS_CLIENT_SECRET",
    "IDENTITY_HUB_SCOPE_PATTERN",
    "IDENTITY_HUB_INSECURE_HTTP",
    "IDENTITY_HUB_TRUSTED_ISSUER_DIDS",
    "IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY",
    "IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY_DID",
    "IDENTITY_HUB_KNOWN_HOLDER_PIDS",
    "IDENTITY_HUB_ALLOW_RESOLVE_HOSTS",
    "IDENTITY_HUB_OID4VCI_CLIENT_ID",
    "IDENTITY_HUB_OID4VCI_OFFER_ENDPOINT",
    "IDENTITY_HUB_OID4VCI_OFFER_TX_CODE",
    ROOT_CERTS,
    "IDENTITY_HUB_ADMIN_BIND",
    "IDENTITY_HUB_ADMIN_TOKEN",
    "IDENTITY_HUB_PARTICIPANT_CONTEXT_ID",
    "IDENTITY_HUB_HOLDER_APPROVAL",
    ISSUER_CONFIG,
    "IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS",
    "IDENTITY_HUB_VAULT_PATH",
    "IDENTITY_HUB_VAULT_KEY_FILE",
];
const STS_SECRET: &str = "IDENTITY_HUB_STS_CLIENT_SECRET";
const SECRETS: [&str; 3] = [
    STS_SECRET,
    "IDENTITY_HUB_OID4VCI_OFFER_TX_CODE",
    "IDENTITY_HUB_ADMIN_TOKEN",
];
// Their variables name files, whose content is what is kept.
const ISSUER_CONFIG: &str = "IDENTITY_HUB_ISSUER_CONFIG";
const ROOT_CERTS: &str = "IDENTITY_HUB_EXTRA_ROOT_CERTS";

const KIND: &str = "ds-identity-hub";
const CLASS: &str = "IdentityHubSettings";
/// The shape of the settings, and that of an identity when there can be some.
fn shapes() -> &'static str {
    #[cfg(not(feature = "multi-did"))]
    return include_str!("settings.ttl");
    #[cfg(feature = "multi-did")]
    {
        static ALL: LazyLock<String> = LazyLock::new(|| {
            [
                include_str!("settings.ttl"),
                identity_hub_identities::SHAPES,
            ]
            .concat()
        });
        &ALL
    }
}

/// What each identity has of its own, when there are some.
#[cfg(feature = "multi-did")]
const OWN: [&str; 5] = [
    "IDENTITY_HUB_MODE",
    "IDENTITY_HUB_STS_CLIENT_ID",
    STS_SECRET,
    "IDENTITY_HUB_KNOWN_HOLDER_PIDS",
    OID4VCI_CLIENT_ID,
];
#[cfg(feature = "multi-did")]
const OID4VCI_CLIENT_ID: &str = "IDENTITY_HUB_OID4VCI_CLIENT_ID";

static VALIDATOR: LazyLock<Result<ConnectorValidator, String>> = LazyLock::new(|| {
    #[cfg(feature = "multi-did")]
    identity_hub_identities::register().map_err(|e| e.to_string())?;
    register_connector_kind(KIND, CLASS, true).map_err(|e| e.to_string())?;
    ConnectorValidator::new(shapes(), &all_connector_kinds()).map_err(|e| e.to_string())
});

/// What was not done for another reason than what was asked, which any other error is about.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    /// Another program has the store open, or it can't be read.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Storage(String),
}

/// Values by the names of [`NAMES`].
type Values = BTreeMap<&'static str, String>;

/// The open store. One process at a time can have it.
struct Settings(ConfigStore);

impl Settings {
    /// The store the variables name, created if there is none.
    fn from_env(env: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let (Some(path), Some(key)) = (value(env, PATH), value(env, KEY_FILE)) else {
            anyhow::bail!(
                "set {PATH} to the directory of the settings, and {KEY_FILE} to a file of 32 random bytes that only this program can read (umask 077; head -c 32 /dev/urandom > FILE). {IMPORT}"
            );
        };
        ConfigStore::open_with_secrets(Path::new(&path), Path::new(&key), shapes())
            .map(Self)
            .map_err(|e| Refused::Unavailable(format!("{PATH} {path}: {e}")).into())
    }

    fn with_graph<R>(
        &self,
        f: impl FnOnce(&ConfigGraph) -> Result<R, ConfigGraphError>,
    ) -> anyhow::Result<R> {
        let validator = VALIDATOR
            .as_ref()
            .map_err(|e| anyhow::Error::msg(e.clone()))?;
        let graph = ConfigGraph::with_validator(&self.0, validator.declarations(), validator);
        f(&graph).map_err(|e| match e {
            ConfigGraphError::Store(_) => Refused::Storage(e.to_string()).into(),
            e => anyhow::anyhow!("{e}"),
        })
    }

    /// A build without the feature would host none of them, and say nothing.
    #[cfg(not(feature = "multi-did"))]
    fn refuse_identities(&self) -> anyhow::Result<()> {
        let found = self.0.select(
            "SELECT ?i WHERE { GRAPH ?g { \
             ?i a <https://ds42.org/ontologies/ds-identity-hub-rs/config#HostedIdentity> } } LIMIT 1",
        );
        let found = found.map_err(|e| Refused::Storage(e.to_string()))?;
        anyhow::ensure!(
            found.is_empty(),
            "{PATH} has identities, which need a build with the feature `multi-did`"
        );
        Ok(())
    }

    fn read(&self) -> anyhow::Result<Values> {
        #[cfg(not(feature = "multi-did"))]
        self.refuse_identities()?;
        let stored = self
            .with_graph(|graph| graph.get_declared_connector(Scope::Installation, KIND, None))?
            .unwrap_or_default();
        let names = NAMES.into_iter();
        Ok(names
            .filter_map(|name| Some((name, stored.get(&field(name))?.clone())))
            .collect())
    }

    /// Sets each value of `changes`, or removes it if it is empty, all at once.
    /// The hub must be able to start with what they lead to.
    fn change(&self, changes: &Values) -> anyhow::Result<()> {
        let mut new = self.read()?;
        new.extend(changes.iter().map(|(name, v)| (*name, v.clone())));
        new.retain(|_, value| !value.is_empty());
        #[cfg(feature = "multi-did")]
        identities::check(&new, &self.identities()?)?;
        #[cfg(not(feature = "multi-did"))]
        startup(&new)?;
        let patch = changes
            .iter()
            .map(|(name, v)| (field(name), Some(v.clone()).filter(|v| !v.is_empty())))
            .collect();
        self.with_graph(|graph| {
            graph.set_declared_connector(Scope::Installation, KIND, None, &patch, &[], &[])
        })
    }
}

const IMPORT: &str = "`identity-hub config import` keeps the settings it is given as variables";

/// What the variable `name` is set to, if it is to something.
fn value(env: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    let value = env(name)?.trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// `IDENTITY_HUB_DID_HOST` is `didHost` in the store.
fn field(name: &str) -> String {
    let mut words = name[PREFIX.len()..].split('_').map(str::to_lowercase);
    let mut field = words.next().unwrap_or_default();
    for word in words {
        field.push_str(&word[..1].to_uppercase());
        field.push_str(&word[1..]);
    }
    field
}

fn startup(kept: &Values) -> anyhow::Result<Startup> {
    startup_with(kept, |name| kept.get(name).cloned())
}

fn startup_with(kept: &Values, get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Startup> {
    // A setting this build would ignore must not look as if it applied.
    for name in kept.keys() {
        if let Some(feature) = missing_feature(name) {
            anyhow::bail!("{name} needs a build with the feature `{feature}`");
        }
    }
    Startup::from_lookup(get)
}

/// The identities of the store, each a service of the one process.
#[cfg(feature = "multi-did")]
mod identities {
    use identity_hub_core::keys::KeyChange;
    use identity_hub_core::records::Vault;
    use identity_hub_identities::{SECRET, check_together, list, names, remove, set};

    use super::*;
    use crate::config::VaultFiles;

    impl Settings {
        pub(super) fn identities(&self) -> anyhow::Result<Vec<Identity>> {
            self.with_graph(list)
        }
    }

    /// The settings with which `identity` is a service.
    fn of(identity: &Identity, kept: &Values) -> anyhow::Result<Startup> {
        let name = &identity.name;
        // What would be ignored must not look as if it applied.
        anyhow::ensure!(
            identity.trusted_issuer_dids().is_none()
                || !kept.contains_key("IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY"),
            "identity {name}: trustedIssuerDids would be ignored, as IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY says whom to trust"
        );
        if identity.oid4vci_client_id().is_some()
            && let Some(feature) = missing_feature(OID4VCI_CLIENT_ID)
        {
            anyhow::bail!(
                "identity {name}: oid4vciClientId needs a build with the feature `{feature}`"
            );
        }
        startup_with(kept, |name| match name {
            "IDENTITY_HUB_MODE" => Some(identity.role().as_str().into()),
            "IDENTITY_HUB_DID_PATH" => Some(identity.did_path().into()),
            "IDENTITY_HUB_ENDPOINT_PATH" => Some(identity.endpoint_path().into()),
            "IDENTITY_HUB_STS_CLIENT_ID" => Some(identity.sts_client_id().into()),
            STS_SECRET => Some(identity.sts_client_secret().into()),
            "IDENTITY_HUB_KNOWN_HOLDER_PIDS" => identity.known_holder_pids().map(String::from),
            OID4VCI_CLIENT_ID => identity.oid4vci_client_id().map(String::from),
            "IDENTITY_HUB_TRUSTED_ISSUER_DIDS" if identity.trusted_issuer_dids().is_some() => {
                identity.trusted_issuer_dids().map(String::from)
            }
            _ => kept.get(name).cloned(),
        })
        .with_context(|| format!("identity {}", identity.name))
    }

    /// The DID of `identity`.
    pub(super) fn did(identity: &Identity, kept: &Values) -> anyhow::Result<String> {
        Ok(of(identity, kept)?.services[0].own_did())
    }

    pub(super) fn startup(kept: &Values, identities: &[Identity]) -> anyhow::Result<Startup> {
        if identities.is_empty() {
            anyhow::ensure!(
                OWN.iter().any(|name| kept.contains_key(name)),
                "no identity: `identity set` makes one, or IDENTITY_HUB_MODE makes the hub a single service"
            );
            return super::startup(kept);
        }
        // `load` refuses it too.
        anyhow::ensure!(
            !kept.is_empty(),
            "the settings for all come first, and {PATH} has none: {IMPORT}"
        );
        let both: Vec<_> = OWN.into_iter().filter(|n| kept.contains_key(n)).collect();
        anyhow::ensure!(
            both.is_empty(),
            "each identity has its own {}: remove the setting, by importing it empty",
            both.join(", ")
        );
        check_together(identities)?;
        let mut all = of(&identities[0], kept)?;
        for identity in &identities[1..] {
            all.services.extend(of(identity, kept)?.services);
        }
        Ok(all)
    }

    /// Whether `kept` can be, before the first identity too: the settings for all come first.
    pub(super) fn check(kept: &Values, identities: &[Identity]) -> anyhow::Result<()> {
        if !identities.is_empty() || OWN.iter().any(|name| kept.contains_key(name)) {
            return startup(kept, identities).map(|_| ());
        }
        let any = [("role", "credential-service"), (SECRET, "any")];
        let any = any.map(|(field, value)| (field.to_string(), value.to_string()));
        of(&Identity::changed(&[], "any", &any.into())?, kept).map(|_| ())
    }

    /// Makes the identity `name`, or changes `fields` of it: each `field=value`, where no value means the
    /// default. The secret is given as the variable `IDENTITY_HUB_STS_CLIENT_SECRET`. Returns the identity.
    pub fn set_identity(
        env: impl Fn(&str) -> Option<String>,
        name: &str,
        fields: &[String],
    ) -> anyhow::Result<Identity> {
        let mut changes = BTreeMap::new();
        for field in fields {
            let (field, value) = field
                .split_once('=')
                .with_context(|| format!("{field:?} must be field=value"))?;
            anyhow::ensure!(
                field != SECRET,
                "others could see the secret on the command line: give it as {STS_SECRET}"
            );
            let twice = changes.insert(field.to_string(), value.to_string());
            anyhow::ensure!(twice.is_none(), "{field} is given twice");
        }
        if let Some(secret) = value(&env, STS_SECRET) {
            changes.insert(SECRET.to_string(), secret);
        }
        change_identity(env, name, &changes).map(|(identity, _)| identity)
    }

    /// [`set_identity`], with the secret among the `changes`. Returns its DID too.
    pub(crate) fn change_identity(
        env: impl Fn(&str) -> Option<String>,
        name: &str,
        changes: &BTreeMap<String, String>,
    ) -> anyhow::Result<(Identity, String)> {
        let settings = Settings::from_env(&env)?;
        let kept = settings.read()?;
        let mut identities = settings.identities()?;
        let new = Identity::changed(&identities, name, changes)?;
        identities.retain(|i| i.name != name);
        identities.push(new.clone());
        startup(&kept, &identities)?;
        let did = did(&new, &kept)?;
        settings.with_graph(|graph| set(graph, &new))?;
        Ok((new, did))
    }

    /// Forgets the identity `name`, even one that the hub refuses to start with. The vault keeps its key
    /// and its credentials, so the same DID set again is the same identity, until [`purge`]. Returns the
    /// DID, if it had a valid one.
    pub fn remove_identity(
        env: impl Fn(&str) -> Option<String>,
        name: &str,
    ) -> anyhow::Result<Option<String>> {
        let settings = Settings::from_env(&env)?;
        if !settings.with_graph(names)?.iter().any(|n| n == name) {
            return Err(Refused::NotFound(format!("there is no identity {name}")).into());
        }
        let kept = settings.read()?;
        let identities = settings.identities().unwrap_or_default();
        let identity = identities.iter().find(|i| i.name == name);
        let did = identity.and_then(|identity| did(identity, &kept).ok());
        settings.with_graph(|graph| remove(graph, name))?;
        Ok(did)
    }

    pub(crate) fn no_vault() -> anyhow::Error {
        Refused::NotFound("the hub has no vault, so it keeps nothing".to_string()).into()
    }

    /// What [`purge`] takes to erase `did` from `vault`.
    pub(crate) fn forget(vault: &dyn Vault, did: &str) -> anyhow::Result<bool> {
        Ok(vault
            .forget(did)
            .map_err(|e| Refused::Storage(e.to_string()))?)
    }

    /// Erases `did` from the vault with `forget`, which is given where the vault is and returns whether
    /// it had something. Refuses the DID of an identity, or of the hub: it would have a new key at the
    /// next start. Nobody can set one meanwhile, as the store is open.
    pub fn purge(
        env: impl Fn(&str) -> Option<String>,
        did: &str,
        forget: impl FnOnce(Option<VaultFiles>) -> anyhow::Result<bool>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(did.starts_with("did:"), "{did:?} is not a DID");
        let settings = Settings::from_env(&env)?;
        let kept = settings.read()?;
        let identities = settings.identities()?;
        for identity in &identities {
            if self::did(identity, &kept)? == did {
                let name = &identity.name;
                let why = format!("{did} is that of the identity {name}: remove {name} first");
                return Err(Refused::Conflict(why).into());
            }
        }
        if identities.is_empty() && OWN.iter().any(|name| kept.contains_key(name)) {
            let hub = super::startup(&kept)?;
            if hub.services[0].own_did() == did {
                return Err(Refused::Conflict(format!("{did} is that of the hub")).into());
            }
        }
        match forget(vault_files(&kept))? {
            true => Ok(()),
            false => Err(nothing_of(did)),
        }
    }

    fn vault_files(kept: &Values) -> Option<VaultFiles> {
        let file = |name| kept.get(name).map(Into::into);
        let files = file("IDENTITY_HUB_VAULT_PATH").zip(file("IDENTITY_HUB_VAULT_KEY_FILE"));
        files.map(|(path, key_file)| VaultFiles { path, key_file })
    }

    fn nothing_of(did: &str) -> anyhow::Error {
        Refused::NotFound(format!("the vault has nothing of {did}")).into()
    }

    /// Gives `did` a new key for the next start, with `change`, which is given where the vault is.
    /// Returns the id of the key.
    pub fn change_key(
        env: impl Fn(&str) -> Option<String>,
        did: &str,
        change: impl FnOnce(Option<VaultFiles>) -> anyhow::Result<Option<String>>,
    ) -> anyhow::Result<String> {
        anyhow::ensure!(did.starts_with("did:"), "{did:?} is not a DID");
        let kept = Settings::from_env(&env)?.read()?;
        change(vault_files(&kept))?.ok_or_else(|| nothing_of(did))
    }

    /// What [`change_key`] takes to change the key of `did` in `vault`.
    pub(crate) fn new_key(
        vault: &dyn Vault,
        did: &str,
        change: KeyChange,
    ) -> anyhow::Result<Option<String>> {
        Ok(vault
            .change_key(did, change)
            .map_err(|e| Refused::Storage(e.to_string()))?)
    }
}
#[cfg(feature = "multi-did")]
pub(crate) use identities::{change_identity, forget, new_key, no_vault};
#[cfg(feature = "multi-did")]
pub use identities::{change_key, purge, remove_identity, set_identity};

/// The Cargo feature `name` belongs to, if this build is without it.
fn missing_feature(name: &str) -> Option<&'static str> {
    let of = |prefix| name[PREFIX.len()..].starts_with(prefix);
    if of("OID4VCI_") && !cfg!(feature = "oid4vci") {
        Some("oid4vci")
    } else if of("VAULT_") && !cfg!(feature = "vault-oxdb") {
        Some("vault-oxdb")
    } else if of("TRUSTED_ISSUERS_REGISTRY") && !cfg!(feature = "trusted-issuers-registry") {
        Some("trusted-issuers-registry")
    } else {
        None
    }
}

/// What to keep for a variable set to `given`.
fn content(name: &str, given: &str) -> anyhow::Result<String> {
    let read = |path: &str| {
        let bytes = std::fs::read(path).with_context(|| format!("{name}: {path}"))?;
        anyhow::ensure!(!bytes.trim_ascii().is_empty(), "{name}: {path} is empty");
        anyhow::Ok(bytes)
    };
    match name {
        _ if given.is_empty() => Ok(String::new()),
        ISSUER_CONFIG => issuer_config(
            &format!("{name}: {given}"),
            &String::from_utf8(read(given)?)?,
        ),
        ROOT_CERTS => {
            let mut pem = String::new();
            for path in crate::config::list(given).with_context(|| name.to_string())? {
                // Only the comments can have something else than ASCII.
                pem.push_str(&String::from_utf8_lossy(&read(&path)?));
                pem.push('\n');
            }
            Ok(pem.trim().to_string())
        }
        _ => Ok(given.to_string()),
    }
}

/// `json` in one line, if it can be the setting. `what` is for the error.
fn issuer_config(what: &str, json: &str) -> anyhow::Result<String> {
    // As it is, since reading it as any JSON would hide a repeated field.
    IssuerConfig::parse(json).map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
    let json: serde_json::Value = serde_json::from_str(json)?;
    Ok(json.to_string())
}

/// What to start with.
///
/// A setting given as a variable is an error unless the store has the same: to
/// ignore it could mean to trust or expose what the operator meant not to.
pub fn load(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Startup> {
    let settings = Settings::from_env(&env)?;
    let kept = settings.read()?;
    // A wrong path, say.
    anyhow::ensure!(!kept.is_empty(), "{PATH} has no settings: {IMPORT}");
    let given = NAMES
        .iter()
        .filter_map(|n| Some((*n, env(n)?.trim().to_string())));
    // An empty one says that there is no such setting.
    let given = given.filter(|(name, v)| !v.is_empty() || kept.contains_key(name));
    let (same, other): (Vec<_>, Vec<_>) =
        given.partition(|(name, v)| content(name, v).is_ok_and(|v| kept.get(name) == Some(&v)));
    let names = |of: Vec<(&'static str, String)>| {
        let names: Vec<_> = of.into_iter().map(|(name, _)| name).collect();
        names.join(", ")
    };
    anyhow::ensure!(
        other.is_empty(),
        "{} set as variables, but not to what {PATH} has, which is what counts. Remove them; {IMPORT}",
        names(other)
    );
    if !same.is_empty() {
        let same = names(same);
        tracing::warn!("no longer needed as variables, as {PATH} has them: {same}");
    }
    #[cfg(feature = "multi-did")]
    return identities::startup(&kept, &settings.identities()?);
    #[cfg(not(feature = "multi-did"))]
    startup(&kept)
}

/// Keeps the settings given as variables, removes those given empty, and leaves
/// the others as they are. Returns the names of those kept and those removed.
pub fn import(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<[Vec<&'static str>; 2]> {
    import_with(env, content)
}

/// [`import`], of settings that someone else gives: what a file would have is given itself, as the files
/// here are not theirs to name.
pub(crate) fn import_contents(
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<[Vec<&'static str>; 2]> {
    import_with(env, |name, given| match name {
        ISSUER_CONFIG if !given.is_empty() => issuer_config(name, given),
        _ => Ok(given.to_string()),
    })
}

fn import_with(
    env: impl Fn(&str) -> Option<String>,
    content: impl Fn(&str, &str) -> anyhow::Result<String>,
) -> anyhow::Result<[Vec<&'static str>; 2]> {
    let mut given = Values::new();
    for name in NAMES {
        if let Some(value) = env(name) {
            given.insert(name, content(name, value.trim())?);
        }
    }
    anyhow::ensure!(
        !given.is_empty(),
        "no setting is given as a variable: {}",
        NAMES.join(", ")
    );
    Settings::from_env(&env)?.change(&given)?;
    let (removed, kept) = given.keys().partition(|name| given[*name].is_empty());
    Ok([kept, removed])
}

/// What is kept, without the secrets.
pub(crate) struct Shown {
    /// Without the value of a secret.
    pub settings: Vec<(&'static str, Option<String>)>,
    /// Each with its DID, if the settings give it one.
    #[cfg(feature = "multi-did")]
    pub identities: Vec<(Identity, Option<String>)>,
}

pub(crate) fn shown(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Shown> {
    let settings = Settings::from_env(&env)?;
    let kept = settings.read()?;
    #[cfg(feature = "multi-did")]
    let identities = {
        let with_did = |identity| {
            let did = identities::did(&identity, &kept).ok();
            (identity, did)
        };
        let identities = settings.identities()?.into_iter();
        identities.map(with_did).collect()
    };
    let shown = |(name, value)| (name, (!SECRETS.contains(&name)).then_some(value));
    Ok(Shown {
        settings: kept.into_iter().map(shown).collect(),
        #[cfg(feature = "multi-did")]
        identities,
    })
}

/// The settings kept, one `NAME=value` a line, without the secrets. In a value,
/// a line break is `\n`.
pub fn show(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<String> {
    let shown = shown(env)?;
    let line = |(name, value): (&'static str, Option<String>)| match value {
        None => format!("{name} is set (secret)\n"),
        Some(value) => format!("{name}={}\n", value.replace('\n', "\\n")),
    };
    let lines: String = shown.settings.into_iter().map(line).collect();
    #[cfg(feature = "multi-did")]
    let lines = shown
        .identities
        .iter()
        .fold(lines, |lines, (identity, _)| format!("{lines}{identity}\n"));
    Ok(lines)
}

/// Whether the variable `name` says where the settings are.
pub(crate) fn is_place(name: &str) -> bool {
    [PATH, KEY_FILE].contains(&name)
}

pub(crate) fn is_setting(name: &str) -> bool {
    NAMES.contains(&name)
}

/// Whether the variable `name` is one that this module reads.
pub fn is_read(name: &str) -> bool {
    is_place(name) || is_setting(name)
}

/// Whether the variable `name` looks like a setting but isn't one.
pub fn is_unknown(name: &str) -> bool {
    name.starts_with(PREFIX) && !is_setting(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, HolderApproval, Mode, VaultFiles};

    struct Env(tempfile::TempDir, BTreeMap<String, String>);

    impl Env {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let key = dir.path().join("key");
            std::fs::write(&key, [7; 32]).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let store = dir.path().join("config");
            let at = |p: &Path| p.to_str().unwrap().to_string();
            let vars = [(PATH, at(&store)), (KEY_FILE, at(&key))];
            let vars = vars.map(|(name, value)| (name.to_string(), value));
            Self(dir, vars.into())
        }

        /// With `more`, the names without their prefix.
        fn with(&self, more: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
            let mut vars = self.1.clone();
            let more = more.iter();
            vars.extend(more.map(|(k, v)| (format!("{PREFIX}{k}"), v.to_string())));
            move |name| vars.get(name).cloned()
        }

        fn file(&self, name: &str, content: &str) -> String {
            let path = self.0.path().join(name);
            std::fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_string()
        }
    }

    const MINIMUM: [(&str, &str); 2] = [
        ("MODE", "credential-service"),
        ("STS_CLIENT_SECRET", "s3cret-of-the-sts"),
    ];
    const ROOT: &str = include_str!("../tests/test-root.pem");

    fn only(mut startup: Startup) -> (Config, Option<VaultFiles>) {
        assert_eq!(startup.services.len(), 1);
        (startup.services.remove(0), startup.vault)
    }

    fn error<T>(result: anyhow::Result<T>) -> String {
        format!("{:#}", result.err().expect("no error"))
    }

    /// What `settings` lead to, with [`MINIMUM`].
    fn started(settings: &[(&str, &str)]) -> anyhow::Result<Startup> {
        let env = Env::new();
        import(env.with(&[&MINIMUM, settings].concat()))?;
        load(env.with(&[]))
    }

    /// Else a secret would be stored in clear, or a setting not at all.
    #[test]
    fn the_declaration_has_every_setting_and_says_which_are_secret() {
        let shapes = include_str!("settings.ttl");
        for name in NAMES {
            let start = format!("hub:{} ; sh:name \"{name}\" ;", field(name));
            let at = shapes.find(&start).unwrap_or_else(|| panic!("{name}"));
            let property = shapes[at..].split(']').next().unwrap();
            let secret = property.contains("contreforts:secret true");
            assert_eq!(secret, SECRETS.contains(&name), "{name}");
        }
        assert_eq!(shapes.matches("sh:path").count(), NAMES.len());
    }

    #[test]
    fn the_defaults() {
        let (config, vault) = only(started(&[]).unwrap());
        assert_eq!(vault, None);
        assert_eq!(config.mode, Mode::CredentialService);
        assert_eq!(config.bind_addr.to_string(), "0.0.0.0:8080");
        assert_eq!(config.base_url(), "http://localhost:8080");
        assert_eq!(config.sts_client_id, "tck-client");
        assert!(config.trusted_issuer_dids.is_empty());
        assert_eq!(config.admin_bind.to_string(), "127.0.0.1:8182");
        assert_eq!(config.admin_token, None);
        assert_eq!(config.participant_context_id, "issuer");
        assert_eq!(config.holder_approval, HolderApproval::Auto);
        assert_eq!(config.credential_retention_secs, 7 * 24 * 3600);
        assert_eq!(config.issuer.definitions(0).len(), 1);
        #[cfg(feature = "oid4vci")]
        assert!(!config.oid4vci_offer_endpoint && config.oid4vci_client_id.is_none());
        let moved = only(started(&[("BIND", "127.0.0.1:81")]).unwrap()).0;
        assert_eq!(moved.did_host, "localhost:81");
    }

    #[test]
    fn every_setting_is_kept_and_used() {
        let env = Env::new();
        let issuer = env.file(
            "issuer.json",
            r#"{ "attestations": [{"id": "h", "attestationType": "holder"}],
                 "credentialDefinitions": [{"id": "of-the-file", "credentialType": "T",
                   "attestations": ["h"], "mappings": [{"input": "a", "output": "credentialSubject.a"}]}] }"#,
        );
        let commented = [b"Autorit\xe9 de test\n", ROOT.as_bytes()].concat();
        let commented_path = env.file("b.pem", "");
        std::fs::write(&commented_path, commented).unwrap();
        let roots = [env.file("a.pem", ROOT), commented_path].join(", ");
        let all = [
            ("MODE", "issuer-service"),
            ("BIND", "127.0.0.1:1"),
            ("DID_HOST", "hub.example"),
            ("STS_CLIENT_ID", "me"),
            ("STS_CLIENT_SECRET", "s3cret-of-the-sts"),
            ("SCOPE_PATTERN", "^x:(.*)$"),
            ("INSECURE_HTTP", "false"),
            ("TRUSTED_ISSUER_DIDS", "did:web:a, did:web:b"),
            ("TRUSTED_ISSUERS_REGISTRY", "https://Registry.example:8443/"),
            ("TRUSTED_ISSUERS_REGISTRY_DID", "did:web:r"),
            ("KNOWN_HOLDER_PIDS", "p,q"),
            ("ALLOW_RESOLVE_HOSTS", "h.example"),
            ("OID4VCI_CLIENT_ID", "wallet"),
            ("OID4VCI_OFFER_ENDPOINT", "true"),
            ("OID4VCI_OFFER_TX_CODE", "tx-code-1234"),
            ("EXTRA_ROOT_CERTS", &roots),
            ("ADMIN_BIND", "127.0.0.1:2"),
            ("ADMIN_TOKEN", "admin-token"),
            ("PARTICIPANT_CONTEXT_ID", "tenant"),
            ("HOLDER_APPROVAL", "manual"),
            ("ISSUER_CONFIG", &issuer),
            ("CREDENTIAL_RETENTION_DAYS", "1"),
            ("VAULT_PATH", "/v"),
            ("VAULT_KEY_FILE", "/k"),
        ];
        assert_eq!(all.len(), NAMES.len());
        // Those of a feature are refused by a build without it.
        let (known, unknown): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|(name, _)| missing_feature(&format!("{PREFIX}{name}")).is_none());
        assert_eq!(import(env.with(&known)).unwrap()[0].len(), known.len());
        for setting in unknown {
            let refused = error(import(env.with(&[setting])));
            assert!(refused.contains("a build with the feature"), "{refused}");
        }

        // With the files too, though only their content was kept.
        load(env.with(&known)).unwrap();
        std::fs::remove_file(&issuer).unwrap();
        let (config, vault) = only(load(env.with(&[])).unwrap());
        assert_eq!(config.mode, Mode::IssuerService);
        assert_eq!(config.bind_addr.to_string(), "127.0.0.1:1");
        assert_eq!(config.base_url(), "https://hub.example");
        assert_eq!(config.sts_client_id, "me");
        assert_eq!(config.sts_client_secret, "s3cret-of-the-sts");
        assert_eq!(config.scope_pattern, "^x:(.*)$");
        assert_eq!(config.trusted_issuer_dids, ["did:web:a", "did:web:b"]);
        assert_eq!(config.known_holder_pids, ["p", "q"]);
        assert_eq!(config.allowed_outbound_hosts, ["h.example"]);
        assert_eq!(config.admin_bind.to_string(), "127.0.0.1:2");
        assert_eq!(config.admin_token.as_deref(), Some("admin-token"));
        assert_eq!(config.participant_context_id, "tenant");
        assert_eq!(config.holder_approval, HolderApproval::Manual);
        assert_eq!(config.credential_retention_secs, 24 * 3600);
        assert_eq!(config.issuer.definitions(0)[0].id, "of-the-file");
        let roots = reqwest::Certificate::from_pem_bundle(&config.extra_root_certs[0]);
        assert_eq!(roots.unwrap().len(), 2);
        #[cfg(feature = "oid4vci")]
        {
            assert_eq!(config.oid4vci_client_id.as_deref(), Some("wallet"));
            assert!(config.oid4vci_offer_endpoint);
            let code = config.oid4vci_offer_tx_code.as_deref();
            assert_eq!(code, Some("tx-code-1234"));
        }
        #[cfg(feature = "trusted-issuers-registry")]
        {
            let registry = config.trusted_issuers_registry.unwrap();
            assert_eq!(registry.base_url, "https://Registry.example:8443/");
            assert_eq!(registry.did, "did:web:r");
        }
        let files = vault.map(|v| (v.path, v.key_file));
        let expected = cfg!(feature = "vault-oxdb").then(|| ("/v".into(), "/k".into()));
        assert_eq!(files, expected);

        let shown = show(env.with(&[])).unwrap();
        assert_eq!(shown.lines().count(), known.len(), "{shown}");
        assert!(shown.contains("IDENTITY_HUB_ADMIN_TOKEN is set (secret)\n"));
        assert!(shown.contains("IDENTITY_HUB_BIND=127.0.0.1:1\n"));
        for secret in ["s3cret-of-the-sts", "admin-token", "tx-code-1234"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    #[cfg(feature = "trusted-issuers-registry")]
    #[test]
    fn the_registry_did_defaults_to_the_did_web_of_its_url() {
        for (url, did) in [
            ("https://Registry.example", "did:web:registry.example"),
            ("http://localhost:8090/", "did:web:localhost%3A8090"),
        ] {
            let (config, _) = only(started(&[("TRUSTED_ISSUERS_REGISTRY", url)]).unwrap());
            assert_eq!(config.trusted_issuers_registry.unwrap().did, did);
        }
        assert!(started(&[("TRUSTED_ISSUERS_REGISTRY_DID", "did:web:r")]).is_err());
    }

    #[test]
    fn an_import_changes_only_what_it_is_given() {
        let env = Env::new();
        import(env.with(&MINIMUM)).unwrap();
        import(env.with(&[("DID_HOST", "a"), ("ADMIN_TOKEN", "t")])).unwrap();
        let imported = import(env.with(&[("DID_HOST", " b "), ("ADMIN_TOKEN", "")])).unwrap();
        let [kept, removed] = [["IDENTITY_HUB_DID_HOST"], ["IDENTITY_HUB_ADMIN_TOKEN"]];
        assert_eq!(imported, [kept, removed]);
        let (config, _) = only(load(env.with(&[])).unwrap());
        assert_eq!(config.did_host, "b");
        assert_eq!(config.admin_token, None);
        assert_eq!(config.sts_client_secret, "s3cret-of-the-sts");
    }

    #[test]
    fn what_could_not_start_is_not_kept() {
        let env = Env::new();
        assert!(error(import(env.with(&MINIMUM[..1]))).contains("STS_CLIENT_SECRET"));
        assert!(error(import(env.with(&MINIMUM[1..]))).contains("MODE"));
        import(env.with(&MINIMUM)).unwrap();
        let bad = env.file("bad", "{}");
        let definitions = r#""credentialDefinitions": []"#;
        let twice = env.file("twice", &format!("{{{definitions}, {definitions}}}"));
        let empty = env.file("empty", "\n");
        let rotten = ROOT.replacen("MII", "AAA", 1);
        let rotten = env.file("rotten.pem", &rotten);
        let private = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let private = env.file("private.pem", &format!("{ROOT}{private}"));
        for (name, value) in [
            ("MODE", "both"),
            ("MODE", ""),
            ("STS_CLIENT_SECRET", ""),
            ("BIND", "8080"),
            ("ADMIN_BIND", "localhost"),
            ("INSECURE_HTTP", "no"),
            ("SCOPE_PATTERN", "("),
            ("HOLDER_APPROVAL", "never"),
            ("CREDENTIAL_RETENTION_DAYS", "0"),
            ("VAULT_PATH", "/v"),
            ("VAULT_KEY_FILE", "/k"),
            ("KNOWN_HOLDER_PIDS", ","),
            ("TRUSTED_ISSUER_DIDS", " , "),
            ("ISSUER_CONFIG", "/nowhere"),
            ("ISSUER_CONFIG", &twice),
            ("ISSUER_CONFIG", &bad),
            ("ISSUER_CONFIG", &empty),
            ("EXTRA_ROOT_CERTS", ","),
            ("EXTRA_ROOT_CERTS", &bad),
            ("EXTRA_ROOT_CERTS", &empty),
            ("EXTRA_ROOT_CERTS", &rotten),
            ("EXTRA_ROOT_CERTS", &private),
        ] {
            let refused = import(env.with(&[(name, value)]));
            assert!(refused.is_err(), "{name}={value}");
        }
        assert!(error(import(env.with(&[]))).contains("no setting"));
        assert_eq!(show(env.with(&[])).unwrap().lines().count(), 2);
    }

    #[test]
    fn a_variable_that_would_be_ignored_stops_the_start() {
        let env = Env::new();
        assert!(error(load(|_| None)).contains(PATH));
        let no_key = |name: &str| (name == PATH).then(|| "/nowhere".to_string());
        assert!(error(load(no_key)).contains(KEY_FILE));
        assert!(error(load(env.with(&[]))).contains("has no settings"));

        import(env.with(&MINIMUM)).unwrap();
        assert!(load(env.with(&MINIMUM)).is_ok());
        assert!(load(env.with(&[("DID_HOST", "")])).is_ok());
        // Before, it meant to have no admin API.
        import(env.with(&[("ADMIN_TOKEN", "t")])).unwrap();
        let refused = error(load(env.with(&[("ADMIN_TOKEN", "")])));
        assert!(refused.starts_with("IDENTITY_HUB_ADMIN_TOKEN set"));
        let refused = error(load(env.with(&[
            MINIMUM[0],
            ("STS_CLIENT_SECRET", "0ther"),
            ("ISSUER_CONFIG", "/nowhere"),
        ])));
        let names = "IDENTITY_HUB_STS_CLIENT_SECRET, IDENTITY_HUB_ISSUER_CONFIG set";
        assert!(refused.starts_with(names), "{refused}");
        assert!(!refused.contains("s3cret") && !refused.contains("0ther"));
    }

    /// Elsewhere it would be another vault, so another identity.
    #[cfg(feature = "vault-oxdb")]
    #[test]
    fn the_vault_does_not_depend_on_where_the_hub_starts() {
        for (vault, key) in [("v", "/k"), ("/v", "k")] {
            let settings = [("VAULT_PATH", vault), ("VAULT_KEY_FILE", key)];
            assert!(error(started(&settings)).contains("absolute"));
        }
    }

    #[test]
    fn unknown_settings_are_noticed() {
        assert!(is_unknown("IDENTITY_HUB_TRUSTED_ISSUER_DID"));
        assert!(!is_unknown("IDENTITY_HUB_TRUSTED_ISSUER_DIDS"));
        assert!(!is_unknown("HOME"));
    }

    #[cfg(feature = "multi-did")]
    fn fields(fields: &[&str]) -> Vec<String> {
        fields.iter().map(|f| f.to_string()).collect()
    }

    #[cfg(feature = "multi-did")]
    #[test]
    fn each_identity_is_a_service_with_its_paths_and_the_settings_of_all() {
        let env = Env::new();
        let secret = |s: &str| env.with(&[("STS_CLIENT_SECRET", s)]);
        let all = [
            ("DID_HOST", "p.example"),
            ("INSECURE_HTTP", "false"),
            ("TRUSTED_ISSUER_DIDS", "did:web:p.example:id:issuer"),
            #[cfg(feature = "vault-oxdb")]
            ("VAULT_PATH", "/v"),
            #[cfg(feature = "vault-oxdb")]
            ("VAULT_KEY_FILE", "/k"),
        ];
        // First: an identity is only accepted with them.
        import(env.with(&all)).unwrap();
        assert!(error(load(env.with(&[]))).contains("no identity"));

        set_identity(secret("one"), "issuer", &fields(&["role=issuer-service"])).unwrap();
        let holder = fields(&["role=credential-service", "didPath=/", "knownHolderPids=p"]);
        set_identity(secret("two"), "participant", &holder).unwrap();
        let other = fields(&["role=credential-service", "trustedIssuerDids=did:web:other"]);
        set_identity(secret("three"), "matrix", &other).unwrap();

        let Startup { services, vault } = load(env.with(&[])).unwrap();
        assert_eq!(vault.is_some(), cfg!(feature = "vault-oxdb"));
        let seen = services.iter().map(|c| (c.did_path.as_str(), c.base_url()));
        assert_eq!(
            seen.collect::<Vec<_>>(),
            [
                ("id/issuer", "https://p.example/dcp/issuer".to_string()),
                ("id/matrix", "https://p.example/dcp/matrix".to_string()),
                ("", "https://p.example/dcp/participant".to_string()),
            ]
        );
        assert_eq!(services[0].mode, Mode::IssuerService);
        assert_eq!(services[0].sts_client_secret, "one");
        assert_eq!(services[1].trusted_issuer_dids, ["did:web:other"]);
        assert!(services[1].known_holder_pids.is_empty());
        let issuers = &services[2].trusted_issuer_dids;
        assert_eq!(issuers, &["did:web:p.example:id:issuer"]);
        assert_eq!(services[2].known_holder_pids, ["p"]);

        let shown = show(env.with(&[])).unwrap();
        assert!(shown.contains("identity matrix: role=credential-service didPath=/id/matrix"));
        assert!(!shown.contains("three"), "{shown}");

        // One is changed alone, and its secret stays.
        set_identity(env.with(&[]), "matrix", &fields(&["endpointPath=/hub"])).unwrap();
        remove_identity(env.with(&[]), "participant").unwrap();
        let services = load(env.with(&[])).unwrap().services;
        assert_eq!(services.len(), 2);
        assert_eq!(services[1].base_url(), "https://p.example/hub");
        assert_eq!(services[1].sts_client_secret, "three");
    }

    #[cfg(feature = "multi-did")]
    #[test]
    fn a_single_service_and_identities_exclude_each_other() {
        let env = Env::new();
        let role = fields(&["role=credential-service"]);
        let secret = |s: &str| env.with(&[("STS_CLIENT_SECRET", s)]);
        import(env.with(&MINIMUM)).unwrap();
        let refused = error(set_identity(secret("one"), "matrix", &role));
        assert!(refused.contains("IDENTITY_HUB_MODE"), "{refused}");

        import(env.with(&[("MODE", ""), ("STS_CLIENT_SECRET", ""), ("DID_HOST", "a")])).unwrap();
        set_identity(secret("one"), "matrix", &role).unwrap();
        assert!(import(env.with(&MINIMUM)).is_err());
        // Nothing that could not start is kept.
        assert!(set_identity(secret("one"), "agent", &role).is_err());
        assert!(set_identity(env.with(&[]), "agent", &role).is_err());
        assert!(set_identity(env.with(&[]), "matrix", &fields(&["didPath=/x"])).is_err());
        assert!(set_identity(env.with(&[]), "matrix", &fields(&["trustedIssuerDids=,"])).is_err());
        assert!(set_identity(env.with(&[]), "matrix", &fields(&["role"])).is_err());
        let on_the_line = fields(&["stsClientSecret=x"]);
        assert!(error(set_identity(env.with(&[]), "matrix", &on_the_line)).contains("others"));
        assert!(import(env.with(&[("BIND", "8080")])).is_err());
        assert!(remove_identity(env.with(&[]), "agent").is_err());
        assert_eq!(load(env.with(&[])).unwrap().services.len(), 1);
        // Nor would it start without a setting for all.
        assert!(error(import(env.with(&[("DID_HOST", "")]))).contains("come first"));
        let new = Env::new();
        let first = set_identity(new.with(&[("STS_CLIENT_SECRET", "s")]), "x", &role);
        assert!(error(first).contains("come first"));
    }

    /// One that something else wrote, say.
    #[cfg(feature = "multi-did")]
    #[test]
    fn an_identity_that_stops_the_hub_can_be_removed() {
        let env = Env::new();
        import(env.with(&[("DID_HOST", "p.example")])).unwrap();
        let role = fields(&["role=credential-service"]);
        set_identity(env.with(&[("STS_CLIENT_SECRET", "s")]), "matrix", &role).unwrap();
        let path = [("endpointPath".to_string(), Some("no-slash".to_string()))].into();
        let kind = identity_hub_identities::KIND;
        Settings::from_env(&env.with(&[]))
            .unwrap()
            .with_graph(|graph| {
                let at = Scope::Installation;
                graph.set_declared_connector(at, kind, Some("matrix"), &path, &[], &[])
            })
            .unwrap();
        assert!(error(load(env.with(&[]))).contains("no-slash"));
        remove_identity(env.with(&[]), "matrix").unwrap();
        assert!(error(load(env.with(&[]))).contains("no identity"));
    }

    /// An issuer knows a client by its key, and each holder has its own.
    #[cfg(all(feature = "multi-did", feature = "oid4vci"))]
    #[test]
    fn each_holder_has_its_own_oid4vci_client() {
        let env = Env::new();
        let secret = |s: &str| env.with(&[("STS_CLIENT_SECRET", s)]);
        import(env.with(&[("DID_HOST", "p.example")])).unwrap();
        let matrix = fields(&["role=credential-service", "oid4vciClientId=wallet-1"]);
        set_identity(secret("one"), "matrix", &matrix).unwrap();
        set_identity(secret("two"), "other", &matrix[..1]).unwrap();
        let services = load(env.with(&[])).unwrap().services;
        let clients = services.iter().map(|c| c.oid4vci_client_id.as_deref());
        assert_eq!(clients.collect::<Vec<_>>(), [Some("wallet-1"), None]);
        let for_all = import(env.with(&[("OID4VCI_CLIENT_ID", "wallet")]));
        assert!(error(for_all).contains("IDENTITY_HUB_OID4VCI_CLIENT_ID"));
    }

    #[cfg(all(feature = "multi-did", not(feature = "oid4vci")))]
    #[test]
    fn an_oid4vci_client_needs_the_feature() {
        let env = Env::new();
        import(env.with(&[("DID_HOST", "p.example")])).unwrap();
        let matrix = fields(&["role=credential-service", "oid4vciClientId=wallet-1"]);
        let refused = set_identity(env.with(&[("STS_CLIENT_SECRET", "s")]), "matrix", &matrix);
        assert!(error(refused).contains("`oid4vci`"));
    }

    /// The registry replaces the list, so the hub would trust more than the identity says.
    #[cfg(all(feature = "multi-did", feature = "trusted-issuers-registry"))]
    #[test]
    fn an_identity_has_no_trusted_issuers_of_its_own_with_a_registry() {
        let registry = ("TRUSTED_ISSUERS_REGISTRY", "https://registry.example");
        let trusting = fields(&["role=credential-service", "trustedIssuerDids=did:web:a"]);
        let secret = ("STS_CLIENT_SECRET", "s");

        let env = Env::new();
        import(env.with(&[registry])).unwrap();
        let refused = error(set_identity(env.with(&[secret]), "matrix", &trusting));
        assert!(refused.contains("would be ignored"), "{refused}");
        set_identity(env.with(&[secret]), "matrix", &trusting[..1]).unwrap();

        let env = Env::new();
        import(env.with(&[("DID_HOST", "p.example")])).unwrap();
        set_identity(env.with(&[secret]), "matrix", &trusting).unwrap();
        assert!(error(import(env.with(&[registry]))).contains("would be ignored"));
    }

    #[cfg(not(feature = "multi-did"))]
    #[test]
    fn identities_need_a_build_that_hosts_them() {
        let declared = include_str!("../../identity-hub-identities/src/identities.ttl");
        let (kind, label) = ("ds-identity-hub-identity", Some("matrix"));
        let env = Env::new();
        import(env.with(&MINIMUM)).unwrap();
        {
            register_connector_kind(kind, "HostedIdentity", false).unwrap();
            let shapes = [shapes(), declared].concat();
            let validator = ConnectorValidator::new(&shapes, &all_connector_kinds()).unwrap();
            let var = env.with(&[]);
            let at = |name| std::path::PathBuf::from(var(name).unwrap());
            let store = ConfigStore::open_with_secrets(at(PATH), at(KEY_FILE), &shapes).unwrap();
            let graph = ConfigGraph::with_validator(&store, validator.declarations(), &validator);
            let fields = [
                ("role", "credential-service"),
                ("didPath", "/id/matrix"),
                ("endpointPath", "/dcp/matrix"),
                ("stsClientId", "matrix"),
                ("stsClientSecret", "s"),
            ];
            let patch = fields.map(|(field, value)| (field.to_string(), Some(value.to_string())));
            graph
                .set_declared_connector(Scope::Installation, kind, label, &patch.into(), &[], &[])
                .unwrap();
        }
        for refused in [
            error(load(env.with(&[]))),
            error(import(env.with(&[("DID_HOST", "a")]))),
            error(show(env.with(&[]))),
        ] {
            assert!(refused.contains("`multi-did`"), "{refused}");
        }
    }
}
