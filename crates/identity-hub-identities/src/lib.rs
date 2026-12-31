//! The identities that one hub process hosts, each with its own DID, key, token service and
//! credentials.
//!
//! `contreforts-config` keeps them, as instances of the kind [`KIND`]. An identity has two paths under
//! the hub's host:
//!
//! | Field | Default | What it gives |
//! |---|---|---|
//! | `didPath` | `/id/<name>` | the DID `did:web:<host>:id:<name>`, and its document at `/id/<name>/did.json`. `/` is `did:web:<host>` |
//! | `endpointPath` | `/dcp/<name>` | where its endpoints are, which its DID document says |
//!
//! `didPath` can't change, since it is the identity: whoever knows the DID would no longer find it.
//! Nor can the role and the `endpointPath` of an issuer: the credentials it issued say where its
//! revocation lists are, and are signed. The `endpointPath` of a holder can.

use std::collections::BTreeMap;

use contreforts_config::{ConfigGraph, ConfigGraphError, Scope, register_connector_kind};

pub const KIND: &str = "ds-identity-hub-identity";
const CLASS: &str = "HostedIdentity";
/// The declaration of [`KIND`], for the validator and the secrets of the store.
pub const SHAPES: &str = include_str!("identities.ttl");

/// The fields that [`Identity::changed`] takes, as they are kept. The secret is apart, since what is
/// given on a command line is seen by others.
pub const FIELDS: [&str; 7] = [
    "role",
    "didPath",
    "endpointPath",
    "stsClientId",
    "trustedIssuerDids",
    "knownHolderPids",
    "oid4vciClientId",
];
pub const SECRET: &str = "stsClientSecret";

/// To call before the validator of the store is made.
pub fn register() -> Result<(), ConfigGraphError> {
    register_connector_kind(KIND, CLASS, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Holds credentials and presents them.
    CredentialService,
    IssuerService,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CredentialService => "credential-service",
            Self::IssuerService => "issuer-service",
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{0}")]
pub struct Invalid(pub String);

fn invalid<T>(why: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(why.into()))
}

#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    fields: BTreeMap<String, String>,
}

/// Without the secret.
impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_string())
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "identity {}:", self.name)?;
        self.shown()
            .try_for_each(|(field, value)| write!(f, " {field}={value}"))
    }
}

/// `/` or `/a/b`, without what an HTTP client or a gateway would read as another path.
fn check_path(field: &str, path: &str) -> Result<(), Invalid> {
    let segment = |s: &str| {
        let known = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
        !s.is_empty() && !s.starts_with('.') && s.bytes().all(known)
    };
    match path.strip_prefix('/') {
        Some("") => Ok(()),
        Some(rest) if rest.split('/').all(segment) => Ok(()),
        _ => invalid(format!(
            "{field} {path:?} must be / or like /a/b, of letters, digits, '-', '_' and '.', and no \
             part can start with '.'"
        )),
    }
}

/// `path` without what `/` stands for: nothing.
fn unless_root(path: &str) -> &str {
    if path == "/" { "" } else { path }
}

impl Identity {
    /// A name that has no identity yet: its fields have their defaults, and it lacks a role and a secret.
    fn new(name: &str) -> Result<Self, Invalid> {
        let known = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if name.is_empty()
            || name.len() > 63
            || !name.bytes().all(known)
            || name.starts_with('-')
            || name.ends_with('-')
        {
            return invalid(format!(
                "{name:?} must be of lower-case letters, digits and '-', 63 at most"
            ));
        }
        let mut identity = Self {
            name: name.to_string(),
            fields: BTreeMap::new(),
        };
        for field in ["didPath", "endpointPath", "stsClientId"] {
            let default = identity.default_of(field).expect("it has a default");
            identity.fields.insert(field.to_string(), default);
        }
        Ok(identity)
    }

    fn default_of(&self, field: &str) -> Option<String> {
        match field {
            "didPath" => Some(format!("/id/{}", self.name)),
            "endpointPath" => Some(format!("/dcp/{}", self.name)),
            "stsClientId" => Some(self.name.clone()),
            _ => None,
        }
    }

    fn get(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(String::as_str)
    }

    /// Its fields, without the secret.
    pub fn shown(&self) -> impl Iterator<Item = (&'static str, &str)> {
        FIELDS
            .into_iter()
            .filter_map(|field| Some((field, self.get(field)?)))
    }

    fn expect(&self, field: &str) -> &str {
        self.get(field).expect("checked when it was made")
    }

    /// `name` with `changes`, over what `of` has of it. An empty value is the default, or none.
    pub fn changed(
        of: &[Self],
        name: &str,
        changes: &BTreeMap<String, String>,
    ) -> Result<Self, Invalid> {
        let before = of.iter().find(|i| i.name == name);
        let mut new = match before {
            Some(identity) => identity.clone(),
            None => Self::new(name)?,
        };
        for (field, value) in changes {
            if field != SECRET && !FIELDS.contains(&field.as_str()) {
                return invalid(format!("{field:?} is not a field: {}", FIELDS.join(", ")));
            }
            let value = Some(value.trim().to_string()).filter(|v| !v.is_empty());
            match value.or_else(|| new.default_of(field)) {
                Some(value) => new.fields.insert(field.clone(), value),
                None => new.fields.remove(field),
            };
        }
        let differs = |field| before.is_some_and(|b| b.get(field) != new.get(field));
        if differs("didPath") {
            return invalid(format!(
                "didPath of {name} can't change: it is the identity. Remove {name}, then set it again"
            ));
        }
        if before.is_some_and(|b| b.role() == Role::IssuerService) {
            for field in ["role", "endpointPath"] {
                if differs(field) {
                    return invalid(format!(
                        "{field} of {name} can't change: the credentials it issued say where its \
                         revocation lists are. If none is valid any more, remove {name}, then set it \
                         again"
                    ));
                }
            }
        }
        new.check()?;
        Ok(new)
    }

    fn check(&self) -> Result<(), Invalid> {
        let of = |why: String| Invalid(format!("identity {}: {why}", self.name));
        match self.get("role") {
            Some("credential-service" | "issuer-service") => {}
            _ => {
                return Err(of(
                    "role must be credential-service or issuer-service".into()
                ));
            }
        }
        for field in ["didPath", "endpointPath"] {
            let path = self.get(field).unwrap_or_default();
            check_path(field, path).map_err(|e| of(e.0))?;
        }
        for field in ["stsClientId", SECRET] {
            if self.get(field).is_none_or(str::is_empty) {
                return Err(of(format!("{field} is missing")));
            }
        }
        Ok(())
    }

    pub fn role(&self) -> Role {
        match self.expect("role") {
            "issuer-service" => Role::IssuerService,
            _ => Role::CredentialService,
        }
    }

    /// The path in the DID and before `did.json`, such as `id/issuer`. Empty for the DID of the host.
    pub fn did_path(&self) -> &str {
        self.expect("didPath").trim_start_matches('/')
    }

    /// What comes before `/credentials` and the others, such as `/dcp/issuer`. Empty for the root.
    pub fn endpoint_path(&self) -> &str {
        unless_root(self.expect("endpointPath"))
    }

    pub fn sts_client_id(&self) -> &str {
        self.expect("stsClientId")
    }

    /// Whoever has it can act as this identity.
    pub fn sts_client_secret(&self) -> &str {
        self.expect(SECRET)
    }

    pub fn trusted_issuer_dids(&self) -> Option<&str> {
        self.get("trustedIssuerDids")
    }

    pub fn known_holder_pids(&self) -> Option<&str> {
        self.get("knownHolderPids")
    }

    /// What its wallet authenticates as. An issuer knows a client by its key, and each identity has
    /// its own.
    pub fn oid4vci_client_id(&self) -> Option<&str> {
        self.get("oid4vciClientId")
    }
}

/// Whether one process can host them all.
pub fn check_together(identities: &[Identity]) -> Result<(), Invalid> {
    let issuers = identities
        .iter()
        .filter(|i| i.role() == Role::IssuerService);
    let issuers: Vec<_> = issuers.map(|i| i.name.as_str()).collect();
    if issuers.len() > 1 {
        // There is one Issuer Admin API, and one catalogue of credentials.
        return invalid(format!("one issuer at most, not {}", issuers.join(" and ")));
    }
    for (i, a) in identities.iter().enumerate() {
        for b in &identities[i + 1..] {
            let both = format!("{} and {}", a.name, b.name);
            if a.did_path() == b.did_path() {
                return invalid(format!("{both} have the same didPath"));
            }
            // A gateway routes by the start of the path.
            let (x, y) = (a.endpoint_path(), b.endpoint_path());
            let within = |a: &str, b: &str| format!("{b}/").starts_with(&format!("{a}/"));
            if within(x, y) || within(y, x) {
                return invalid(format!(
                    "{both} have the same endpointPath, or one is inside the other"
                ));
            }
            let did_within = |x: &str, b: &Identity| within(x, &format!("/{}", b.did_path()));
            if did_within(x, b) || did_within(y, a) {
                return invalid(format!(
                    "{both}: the didPath of one is inside the endpointPath of the other"
                ));
            }
            if a.sts_client_secret() == b.sts_client_secret() {
                return invalid(format!(
                    "{both} have the same secret, so each could act as the other"
                ));
            }
        }
    }
    Ok(())
}

/// The names of the identities that are kept, even of one that [`list`] refuses.
pub fn names(graph: &ConfigGraph) -> Result<Vec<String>, ConfigGraphError> {
    let mut names = graph.list_declared_connector_labels(Scope::Installation, KIND)?;
    names.sort();
    Ok(names)
}

/// The identities that are kept, by name.
pub fn list(graph: &ConfigGraph) -> Result<Vec<Identity>, ConfigGraphError> {
    let mut identities = Vec::new();
    for name in names(graph)? {
        let kept = graph.get_declared_connector(Scope::Installation, KIND, Some(&name))?;
        let mut fields = kept.unwrap_or_default();
        fields.remove("label");
        let identity = Identity { name, fields };
        // It could have been written by something else.
        identity
            .check()
            .map_err(|e| ConfigGraphError::ConnectorValidation(e.0))?;
        identities.push(identity);
    }
    Ok(identities)
}

/// Keeps `identity`, whole.
pub fn set(graph: &ConfigGraph, identity: &Identity) -> Result<(), ConfigGraphError> {
    let fields = FIELDS.iter().chain(&[SECRET]);
    let patch = fields.map(|f| (f.to_string(), identity.get(f).map(String::from)));
    graph.set_declared_connector(
        Scope::Installation,
        KIND,
        Some(&identity.name),
        &patch.collect(),
        &[],
        &[],
    )
}

pub fn remove(graph: &ConfigGraph, name: &str) -> Result<(), ConfigGraphError> {
    graph.remove_connector(Scope::Installation, KIND, Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contreforts_config::{ConfigStore, all_connector_kinds};
    use contreforts_declaration::ConnectorValidator;

    fn made(of: &[Identity], name: &str, fields: &[(&str, &str)]) -> Result<Identity, Invalid> {
        let own = [("role", "credential-service"), (SECRET, name)];
        let fields = own.iter().chain(fields);
        let fields = fields.map(|(k, v)| (k.to_string(), v.to_string()));
        Identity::changed(of, name, &fields.collect())
    }

    #[test]
    fn a_name_gives_the_paths_and_the_client() {
        let matrix = made(&[], "matrix", &[]).unwrap();
        assert_eq!(matrix.did_path(), "id/matrix");
        assert_eq!(matrix.endpoint_path(), "/dcp/matrix");
        assert_eq!(matrix.sts_client_id(), "matrix");
        assert_eq!(matrix.role(), Role::CredentialService);
        let root = made(
            &[],
            "participant",
            &[("didPath", "/"), ("endpointPath", "/")],
        )
        .unwrap();
        assert_eq!((root.did_path(), root.endpoint_path()), ("", ""));
    }

    #[test]
    fn what_a_gateway_could_read_otherwise_is_refused() {
        for path in [
            "id/x",
            "/id/",
            "//",
            "/id//x",
            "/id/../x",
            "/.well-known",
            "/id/%2e",
            "/id/x y",
            "/{x}",
            "/id/x:y",
            "/é",
        ] {
            assert!(made(&[], "x", &[("didPath", path)]).is_err(), "{path}");
            assert!(made(&[], "x", &[("endpointPath", path)]).is_err(), "{path}");
        }
        for name in ["", "X", "a b", "a/b", "-a", "a-", "é", &"a".repeat(64)] {
            assert!(made(&[], name, &[]).is_err(), "{name}");
        }
        assert!(made(&[], "x", &[("role", "")]).is_err());
        assert!(made(&[], "x", &[("role", "both")]).is_err());
        assert!(made(&[], "x", &[(SECRET, " ")]).is_err());
        assert!(made(&[], "x", &[("other", "1")]).is_err());
    }

    #[test]
    fn a_did_can_not_change_but_an_endpoint_can() {
        let before = [made(&[], "matrix", &[]).unwrap()];
        let changes = |field: &str, value: &str| [(field.to_string(), value.to_string())].into();
        assert!(Identity::changed(&before, "matrix", &changes("didPath", "/id/other")).is_err());
        let moved = Identity::changed(&before, "matrix", &changes("endpointPath", "/hub")).unwrap();
        assert_eq!(moved.endpoint_path(), "/hub");
        assert_eq!(moved.sts_client_secret(), "matrix");
        let back = Identity::changed(&[moved], "matrix", &changes("endpointPath", "")).unwrap();
        assert_eq!(back, before[0]);
    }

    /// They are in the credentials it issued, which are signed.
    #[test]
    fn where_the_revocation_lists_of_an_issuer_are_can_not_change() {
        let before = [made(&[], "issuer", &[("role", "issuer-service")]).unwrap()];
        let change = |field: &str, value: &str| {
            let changes = [(field.to_string(), value.to_string())].into();
            Identity::changed(&before, "issuer", &changes)
        };
        assert!(change("endpointPath", "/issuer").is_err());
        assert!(change("role", "credential-service").is_err());
        // The same is no change.
        change("endpointPath", "/dcp/issuer").unwrap();
        change("role", "issuer-service").unwrap();
        change("stsClientId", "console").unwrap();
    }

    #[test]
    fn identities_that_would_be_mixed_up_are_refused() {
        let a = made(&[], "a", &[]).unwrap();
        let issuer = |name| made(&[], name, &[("role", "issuer-service")]).unwrap();
        check_together(&[a.clone(), made(&[], "ab", &[]).unwrap(), issuer("issuer")]).unwrap();
        assert!(check_together(&[issuer("i"), issuer("j")]).is_err());
        for (field, value) in [
            ("didPath", "/id/a"),
            ("endpointPath", "/dcp/a"),
            ("endpointPath", "/dcp/a/b"),
            ("endpointPath", "/dcp"),
            ("endpointPath", "/"),
            ("endpointPath", "/id/a"),
            ("endpointPath", "/id"),
            ("didPath", "/dcp/a"),
            ("didPath", "/dcp/a/b"),
            (SECRET, "a"),
        ] {
            let b = made(&[], "b", &[(field, value)]).unwrap();
            assert!(
                check_together(&[a.clone(), b.clone()]).is_err(),
                "{field}={value}"
            );
            assert!(check_together(&[b, a.clone()]).is_err(), "{field}={value}");
        }
    }

    #[test]
    fn they_are_kept_and_the_secret_is_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, [7; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        register().unwrap();
        let store = ConfigStore::open_with_secrets(dir.path().join("s"), &key, SHAPES).unwrap();
        let validator = ConnectorValidator::new(SHAPES, &all_connector_kinds()).unwrap();
        let graph = ConfigGraph::with_validator(&store, validator.declarations(), &validator);
        assert_eq!(list(&graph).unwrap(), []);

        let pids = ("knownHolderPids", "p,q");
        let matrix = made(&[], "matrix", &[pids, (SECRET, "s3cret-of-matrix")]).unwrap();
        let agent = made(&[], "agent", &[]).unwrap();
        for identity in [&matrix, &agent] {
            set(&graph, identity).unwrap();
        }
        assert_eq!(list(&graph).unwrap(), [agent.clone(), matrix.clone()]);
        assert!(!format!("{matrix} {matrix:?}").contains("s3cret"));
        let mut turtle = Vec::new();
        store.export_turtle(&mut turtle).unwrap();
        assert!(
            !String::from_utf8(turtle)
                .unwrap()
                .contains("s3cret-of-matrix")
        );

        // What is taken away is not kept.
        let without = [("knownHolderPids".to_string(), String::new())].into();
        let without = Identity::changed(&[matrix], "matrix", &without).unwrap();
        set(&graph, &without).unwrap();
        remove(&graph, "agent").unwrap();
        assert_eq!(list(&graph).unwrap(), [without]);
    }
}
