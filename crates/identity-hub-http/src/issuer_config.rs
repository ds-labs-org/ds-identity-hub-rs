//! Which credentials this issuer issues, and what they say: the content of the file
//! `IDENTITY_HUB_ISSUER_CONFIG` names, or `default-issuer-config.json` without one.
//!
//! The model is Eclipse EDC IdentityHub's. An *attestation* is a source of
//! data about a holder. A *credential definition* names the attestations it
//! draws on, and its *mappings* say which of their values become which
//! claims of the credential's subject. Several definitions, so several
//! credential types, can share an attestation.
//!
//! Attestation types:
//!
//! - `holder` (EDC's): the `properties` an operator set on the holder's
//!   record. A holder never writes these itself.
//! - `static` (not in EDC): the `claims` of its configuration, the same for
//!   every holder.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::issuer::{
    CredentialDefinition, CredentialDefinitionInput, Holder, IssuerError,
    MAX_CREDENTIAL_DEFINITIONS,
};

const DEFAULT: &str = include_str!("default-issuer-config.json");
const SUBJECT: &str = "credentialSubject";

/// Copies the value at `input`, a dotted path in the attestations' data, to
/// `output`, a dotted path that starts with `credentialSubject`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MappingDefinition {
    pub input: String,
    pub output: String,
    /// Without the value, no credential is issued.
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(
    tag = "attestationType",
    content = "configuration",
    rename_all = "camelCase"
)]
enum AttestationSource {
    Holder,
    Static { claims: Map<String, Value> },
}

#[derive(Debug, Deserialize)]
struct AttestationDefinition {
    id: String,
    #[serde(flatten)]
    source: AttestationSource,
}

/// The configured attestations, by id.
#[derive(Debug, Clone, Default)]
pub struct Attestations(BTreeMap<String, AttestationSource>);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    attestations: Vec<AttestationDefinition>,
    credential_definitions: Vec<CredentialDefinitionInput>,
}

/// A checked issuer configuration.
#[derive(Debug, Clone)]
pub struct IssuerConfig {
    pub attestations: Attestations,
    definitions: Vec<CredentialDefinition>,
}

impl Default for IssuerConfig {
    fn default() -> Self {
        Self::parse(DEFAULT).expect("default-issuer-config.json is valid")
    }
}

impl IssuerConfig {
    /// Refuses whatever would only fail, or be ignored, once a holder asks
    /// for a credential.
    pub fn parse(json: &str) -> Result<Self, String> {
        let file: ConfigFile = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut attestations = Attestations::default();
        for AttestationDefinition { id, source } in file.attestations {
            if id.trim().is_empty() {
                return Err("an attestation's id must not be empty".into());
            }
            if attestations.0.insert(id.clone(), source).is_some() {
                return Err(format!("two attestations have the id '{id}'"));
            }
        }
        if file.credential_definitions.len() > MAX_CREDENTIAL_DEFINITIONS {
            return Err(format!(
                "at most {MAX_CREDENTIAL_DEFINITIONS} credential definitions"
            ));
        }
        let mut definitions: Vec<CredentialDefinition> = Vec::new();
        for input in file.credential_definitions {
            let id = input.id.clone();
            let refuse = |why: String| format!("credential definition '{id}': {why}");
            let definition = input
                .into_definition(&attestations, 0)
                .map_err(|e| refuse(e.to_string()))?;
            if definition.mappings.is_empty() {
                return Err(refuse(
                    "it needs mappings: a credential must have a claim".into(),
                ));
            }
            if !definition.rules.is_empty() {
                return Err(refuse("rules are not supported".into()));
            }
            if definitions.iter().any(|d| d.id == definition.id) {
                return Err(refuse("two definitions have this id".into()));
            }
            definitions.push(definition);
        }
        Ok(Self {
            attestations,
            definitions,
        })
    }

    /// The configured definitions, as created at `now`.
    pub fn definitions(&self, now: u64) -> Vec<CredentialDefinition> {
        let mut definitions = self.definitions.clone();
        for definition in &mut definitions {
            definition.created_at = now;
        }
        definitions
    }
}

impl Attestations {
    /// Checks the attestations and mappings of a definition.
    pub(crate) fn check(
        &self,
        attestations: &[String],
        mappings: &[MappingDefinition],
    ) -> Result<(), IssuerError> {
        if let Some(unknown) = attestations.iter().find(|id| !self.0.contains_key(*id)) {
            return Err(IssuerError::Invalid(format!(
                "unknown attestation '{unknown}'"
            )));
        }
        let mut outputs: Vec<Vec<&str>> = Vec::new();
        for MappingDefinition { input, output, .. } in mappings {
            if input.split('.').any(str::is_empty) {
                return Err(IssuerError::Invalid(format!(
                    "a mapping's input must be a dotted path, not '{input}'"
                )));
            }
            let path: Vec<&str> = output.split('.').collect();
            if path.len() < 2 || path[0] != SUBJECT || path.contains(&"") {
                return Err(IssuerError::Invalid(format!(
                    "a mapping's output must be a path under {SUBJECT}, not '{output}'"
                )));
            }
            if path[1] == "id" || path.iter().any(|segment| segment.starts_with('@')) {
                return Err(IssuerError::Invalid(format!(
                    "'{output}' is set by the issuer, not by a mapping"
                )));
            }
            if let Some(other) = outputs
                .iter()
                .find(|other| other.starts_with(&path) || path.starts_with(other))
            {
                return Err(IssuerError::Invalid(format!(
                    "the outputs '{output}' and '{}' overwrite each other",
                    other.join(".")
                )));
            }
            outputs.push(path);
        }
        Ok(())
    }

    /// What a credential of `definition` says about `holder`, besides its
    /// `id`. Never empty: a subject without claims says nothing, and EDC
    /// refuses such a credential.
    pub fn subject_claims(
        &self,
        definition: &CredentialDefinition,
        holder: &Holder,
    ) -> Result<Map<String, Value>, String> {
        let mut data = Map::new();
        for id in &definition.attestations {
            let claims = match self.0.get(id) {
                Some(AttestationSource::Holder) => &holder.properties,
                Some(AttestationSource::Static { claims }) => claims,
                None => return Err(format!("unknown attestation '{id}'")),
            };
            data.extend(claims.clone());
        }
        let data = Value::Object(data);
        let mut subject = Map::new();
        for mapping in &definition.mappings {
            let value = mapping
                .input
                .split('.')
                .try_fold(&data, |at, segment| at.get(segment))
                .filter(|value| !value.is_null());
            match value {
                Some(value) => write(&mut subject, &mapping.output, value.clone()),
                None if mapping.required => {
                    return Err(format!(
                        "credential definition '{}' needs '{}', which holder '{}' does not have",
                        definition.id, mapping.input, holder.holder_id
                    ));
                }
                None => {}
            }
        }
        if subject.is_empty() {
            return Err(format!(
                "a credential of definition '{}' would have no claims about holder '{}'",
                definition.id, holder.holder_id
            ));
        }
        Ok(subject)
    }
}

/// Writes `value` at `output`, whose `credentialSubject` is `subject`.
fn write(subject: &mut Map<String, Value>, output: &str, value: Value) {
    let mut path: Vec<&str> = output.split('.').skip(1).collect();
    let Some(last) = path.pop() else { return };
    let mut at = subject;
    for segment in path {
        let next = at
            .entry(segment)
            .or_insert_with(|| Value::Object(Map::new()));
        // `check` refuses an output under another one.
        let Value::Object(next) = next else { return };
        at = next;
    }
    at.insert(last.to_string(), value);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn config(definition: Value) -> Result<IssuerConfig, String> {
        let file = json!({
            "attestations": [
                {"id": "holder", "attestationType": "holder"},
                {"id": "space", "attestationType": "static",
                 "configuration": {"claims": {"name": "Acme Space"}}}
            ],
            "credentialDefinitions": [definition]
        });
        IssuerConfig::parse(&file.to_string())
    }

    fn refusal(definition: Value) -> String {
        config(definition).expect_err("refused")
    }

    fn mapped(mappings: Value) -> Value {
        json!({"id": "d", "credentialType": "T",
               "attestations": ["holder", "space"], "mappings": mappings})
    }

    fn holder(properties: Value) -> Holder {
        Holder {
            holder_id: "acme".into(),
            did: "did:web:acme.example".into(),
            name: None,
            properties: properties.as_object().unwrap().clone(),
            status: crate::issuer::HolderStatus::Approved,
            created_at: 0,
        }
    }

    fn claims(mappings: Value, properties: Value) -> Result<Value, String> {
        let config = config(mapped(mappings)).unwrap();
        config
            .attestations
            .subject_claims(&config.definitions(0)[0], &holder(properties))
            .map(Value::Object)
    }

    #[test]
    fn mappings_pick_and_place_values_of_the_attestations() {
        let mappings = json!([
            {"input": "name", "output": "credentialSubject.memberOf"},
            {"input": "address.country", "output": "credentialSubject.at.country"},
            {"input": "address.city", "output": "credentialSubject.at.city"},
            {"input": "phone", "output": "credentialSubject.phone"}
        ]);
        let properties = json!({"address": {"country": "FR", "city": "Lyon"}, "secret": 1});
        assert_eq!(
            claims(mappings, properties).unwrap(),
            json!({"memberOf": "Acme Space", "at": {"country": "FR", "city": "Lyon"}})
        );
    }

    #[test]
    fn a_missing_required_value_or_no_claim_at_all_is_an_error() {
        let required =
            json!([{"input": "lei", "output": "credentialSubject.lei", "required": true}]);
        for properties in [json!({}), json!({"lei": null})] {
            let err = claims(required.clone(), properties).unwrap_err();
            assert!(err.contains("'lei'") && err.contains("'acme'"), "{err}");
        }
        let optional = json!([{"input": "lei", "output": "credentialSubject.lei"}]);
        let err = claims(optional, json!({})).unwrap_err();
        assert!(err.contains("no claims"), "{err}");
    }

    #[test]
    fn a_file_that_could_not_work_is_refused() {
        let to = |output: &str| json!([{"input": "name", "output": output}]);
        for (definition, why) in [
            (mapped(json!([])), "needs mappings"),
            (mapped(to("name")), "under credentialSubject"),
            (mapped(to("credentialSubject")), "under credentialSubject"),
            (
                mapped(to("credentialSubject..a")),
                "under credentialSubject",
            ),
            (mapped(to("issuer.name")), "under credentialSubject"),
            (mapped(to("credentialSubject.id")), "set by the issuer"),
            (mapped(to("credentialSubject.@id")), "set by the issuer"),
            (
                mapped(json!([{"input": "", "output": "credentialSubject.a"}])),
                "input",
            ),
            (
                mapped(json!([
                    {"input": "name", "output": "credentialSubject.a"},
                    {"input": "name", "output": "credentialSubject.a.b"}
                ])),
                "overwrite",
            ),
            (
                json!({"id": "d", "credentialType": "T", "attestations": ["nope"],
                       "mappings": to("credentialSubject.a")}),
                "unknown attestation 'nope'",
            ),
        ] {
            let err = refusal(definition);
            assert!(err.contains("'d'") && err.contains(why), "{why}: {err}");
        }
        let mut with_rules = mapped(to("credentialSubject.a"));
        with_rules["rules"] = json!([{"type": "expression"}]);
        assert!(refusal(with_rules).contains("rules"));
        for file in [
            r#"{"credentialDefinitions": [], "attestation": []}"#,
            r#"{"attestations": [{"id": "a", "attestationType": "database"}], "credentialDefinitions": []}"#,
            r#"{"attestations": [{"id": "a", "attestationType": "holder"}, {"id": "a", "attestationType": "holder"}], "credentialDefinitions": []}"#,
        ] {
            assert!(IssuerConfig::parse(file).is_err(), "{file}");
        }
    }

    #[test]
    fn the_example_is_valid() {
        let example = include_str!("../../../examples/issuer-config.json");
        assert_eq!(
            IssuerConfig::parse(example).unwrap().definitions(0).len(),
            2
        );
    }

    #[test]
    fn the_default_issues_a_membership_credential_with_a_claim() {
        let config = IssuerConfig::default();
        let definitions = config.definitions(7);
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].id, "membership-credential");
        assert_eq!(definitions[0].created_at, 7);
        let claims = config
            .attestations
            .subject_claims(&definitions[0], &holder(json!({})))
            .unwrap();
        assert_eq!(
            Value::Object(claims),
            json!({"membership": {"status": "Active"}})
        );
    }
}
