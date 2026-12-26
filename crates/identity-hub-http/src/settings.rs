//! The hub's settings and secrets, kept by `contreforts-config` in the directory
//! `CONFIG_STORE_PATH`, the secrets encrypted under the key in
//! `CONFIG_STORE_KEY_FILE`. Those two variables are the only ones read at the
//! start.
//!
//! A setting is named as the variable [`import`] reads it from. The identity
//! keys, the issuer's state and the credentials received are not settings: the
//! vault has them, and only where it is and its key file are set here.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::Context;
use contreforts_config::{
    ConfigGraph, ConfigGraphError, ConfigStore, Scope, all_connector_kinds, register_connector_kind,
};
use contreforts_declaration::ConnectorValidator;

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
const SECRETS: [&str; 3] = [
    "IDENTITY_HUB_STS_CLIENT_SECRET",
    "IDENTITY_HUB_OID4VCI_OFFER_TX_CODE",
    "IDENTITY_HUB_ADMIN_TOKEN",
];
// Their variables name files, whose content is what is kept.
const ISSUER_CONFIG: &str = "IDENTITY_HUB_ISSUER_CONFIG";
const ROOT_CERTS: &str = "IDENTITY_HUB_EXTRA_ROOT_CERTS";

const KIND: &str = "ds-identity-hub";
const CLASS: &str = "IdentityHubSettings";
const SHAPES: &str = include_str!("settings.ttl");

static VALIDATOR: LazyLock<Result<ConnectorValidator, String>> = LazyLock::new(|| {
    register_connector_kind(KIND, CLASS, true).map_err(|e| e.to_string())?;
    ConnectorValidator::new(SHAPES, &all_connector_kinds()).map_err(|e| e.to_string())
});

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
        ConfigStore::open_with_secrets(Path::new(&path), Path::new(&key), SHAPES)
            .map(Self)
            .map_err(|e| anyhow::anyhow!("{PATH} {path}: {e}"))
    }

    fn with_graph<R>(
        &self,
        f: impl FnOnce(&ConfigGraph) -> Result<R, ConfigGraphError>,
    ) -> anyhow::Result<R> {
        let validator = VALIDATOR
            .as_ref()
            .map_err(|e| anyhow::Error::msg(e.clone()))?;
        let graph = ConfigGraph::with_validator(&self.0, validator.declarations(), validator);
        f(&graph).map_err(|e| anyhow::anyhow!("{e}"))
    }

    fn read(&self) -> anyhow::Result<Values> {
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
        startup(&new)?;
        let patch = changes
            .iter()
            .map(|(name, v)| (field(name), Some(v.clone()).filter(|v| !v.is_empty())))
            .collect();
        // The validator logs the values it checks, secrets too.
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            self.with_graph(|graph| {
                graph.set_declared_connector(Scope::Installation, KIND, None, &patch, &[], &[])
            })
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
    // A setting this build would ignore must not look as if it applied.
    for name in kept.keys() {
        if let Some(feature) = missing_feature(name) {
            anyhow::bail!("{name} needs a build with the feature `{feature}`");
        }
    }
    Startup::from_lookup(|name| kept.get(name).cloned())
}

/// The Cargo feature `name` belongs to, if this build is without it.
fn missing_feature(name: &str) -> Option<&'static str> {
    let of = |prefix| name[PREFIX.len()..].starts_with(prefix);
    if of("OID4VCI_") && !cfg!(feature = "oid4vci") {
        Some("oid4vci")
    } else if of("VAULT_") && !cfg!(feature = "vault-oxnative") {
        Some("vault-oxnative")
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
        ISSUER_CONFIG => {
            let json = String::from_utf8(read(given)?)?;
            // As it is, since reading it as any JSON would hide a repeated field.
            IssuerConfig::parse(&json).map_err(|e| anyhow::anyhow!("{name}: {given}: {e}"))?;
            let json: serde_json::Value = serde_json::from_str(&json)?;
            Ok(json.to_string())
        }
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

/// What to start with.
///
/// A setting given as a variable is an error unless the store has the same: to
/// ignore it could mean to trust or expose what the operator meant not to.
pub fn load(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Startup> {
    let kept = Settings::from_env(&env)?.read()?;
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
    startup(&kept)
}

/// Keeps the settings given as variables, removes those given empty, and leaves
/// the others as they are. Returns the names of those kept and those removed.
pub fn import(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<[Vec<&'static str>; 2]> {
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

/// The settings kept, one `NAME=value` a line, without the secrets. In a value,
/// a line break is `\n`.
pub fn show(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<String> {
    let kept = Settings::from_env(&env)?.read()?;
    let line = |(name, value): (&'static str, String)| match SECRETS.contains(&name) {
        true => format!("{name} is set (secret)\n"),
        false => format!("{name}={}\n", value.replace('\n', "\\n")),
    };
    Ok(kept.into_iter().map(line).collect())
}

/// Whether the variable `name` is one that this module reads.
pub fn is_read(name: &str) -> bool {
    [PATH, KEY_FILE].contains(&name) || NAMES.contains(&name)
}

/// Whether the variable `name` looks like a setting but isn't one.
pub fn is_unknown(name: &str) -> bool {
    name.starts_with(PREFIX) && !NAMES.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HolderApproval, Mode};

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
        for name in NAMES {
            let start = format!("hub:{} ; sh:name \"{name}\" ;", field(name));
            let at = SHAPES.find(&start).unwrap_or_else(|| panic!("{name}"));
            let property = SHAPES[at..].split(']').next().unwrap();
            let secret = property.contains("contreforts:secret true");
            assert_eq!(secret, SECRETS.contains(&name), "{name}");
        }
        assert_eq!(SHAPES.matches("sh:path").count(), NAMES.len());
    }

    #[test]
    fn the_defaults() {
        let Startup { config, vault } = started(&[]).unwrap();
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
        let moved = started(&[("BIND", "127.0.0.1:81")]).unwrap().config;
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
        let Startup { config, vault } = load(env.with(&[])).unwrap();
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
        let expected = cfg!(feature = "vault-oxnative").then(|| ("/v".into(), "/k".into()));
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
            let config = started(&[("TRUSTED_ISSUERS_REGISTRY", url)])
                .unwrap()
                .config;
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
        let config = load(env.with(&[])).unwrap().config;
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
    #[cfg(feature = "vault-oxnative")]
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
}
