//! The credential formats this hub handles, one per DCP profile, and what a
//! JWT credential of either says.
//!
//! `vc20-bssl/jwt` is VC Data Model 2.0 with JOSE (VC-JOSE-COSE): the JWT
//! payload is the credential. `vc11-sl2021/jwt` is VC Data Model 1.1, whose
//! credential is the JWT's `vc` claim; it needs the `vc11` Cargo feature.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// `@context` of VC Data Model 2.0, which also defines the Bitstring Status
/// List terms.
pub const VC2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
/// `@context` of VC Data Model 1.1.
#[cfg(feature = "vc11")]
pub const VC11_CONTEXT: &str = "https://www.w3.org/2018/credentials/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum CredentialFormat {
    #[cfg(feature = "vc11")]
    Vc11Jwt,
    #[default]
    Vc20Jose,
}

impl CredentialFormat {
    /// In the order presentations are returned in.
    pub const ALL: &[Self] = &[
        #[cfg(feature = "vc11")]
        Self::Vc11Jwt,
        Self::Vc20Jose,
    ];

    /// EDC's name for it.
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "vc11")]
            Self::Vc11Jwt => "VC1_0_JWT",
            Self::Vc20Jose => "VC2_0_JOSE",
        }
    }

    /// The alias of its DCP profile.
    pub fn profile(self) -> &'static str {
        match self {
            #[cfg(feature = "vc11")]
            Self::Vc11Jwt => "vc11-sl2021/jwt",
            Self::Vc20Jose => "vc20-bssl/jwt",
        }
    }

    /// Its OID4VCI Credential Format Identifier. OID4VCI 1.0 defines none for
    /// VC 2.0 with JOSE, and recommends the media type for a new one.
    #[cfg(feature = "oid4vci")]
    pub fn oid4vci(self) -> &'static str {
        match self {
            #[cfg(feature = "vc11")]
            Self::Vc11Jwt => "jwt_vc_json",
            Self::Vc20Jose => "vc+jwt",
        }
    }

    /// The format with this name or profile alias.
    pub fn parse(label: &str) -> Option<Self> {
        let label = label.trim();
        Self::ALL.iter().copied().find(|f| {
            label.eq_ignore_ascii_case(f.name()) || label.eq_ignore_ascii_case(f.profile())
        })
    }
}

impl Serialize for CredentialFormat {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for CredentialFormat {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let label = String::deserialize(deserializer)?;
        Self::parse(&label).ok_or_else(|| {
            serde::de::Error::custom(format!("this build does not support the format '{label}'"))
        })
    }
}

/// The payload of a JWT credential, whose format decides where its parts are.
#[derive(Debug, Clone, Copy)]
pub struct JwtCredential<'a> {
    pub format: CredentialFormat,
    payload: &'a Value,
    /// The credential itself: the payload, or its `vc` claim.
    vc: &'a Value,
}

impl<'a> JwtCredential<'a> {
    /// Fails unless `payload` is a credential of exactly one known format.
    pub fn read(payload: &'a Value) -> Result<Self, String> {
        let is_vc2 = match payload.get("@context") {
            Some(Value::Array(contexts)) => contexts.iter().any(|c| c == VC2_CONTEXT),
            context => context.is_some_and(|c| c == VC2_CONTEXT),
        };
        match (is_vc2, payload.get("vc")) {
            (true, None) if payload.get("vp").is_none() => Ok(Self {
                format: CredentialFormat::Vc20Jose,
                payload,
                vc: payload,
            }),
            #[cfg(feature = "vc11")]
            (false, Some(vc)) => Ok(Self {
                format: CredentialFormat::Vc11Jwt,
                payload,
                vc,
            }),
            _ => Err(format!(
                "not a credential of a supported data model ({})",
                CredentialFormat::ALL
                    .iter()
                    .map(|f| f.profile())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    fn claim(&self, name: &str) -> Option<&'a str> {
        self.payload.get(name).and_then(Value::as_str)
    }

    /// The issuer's DID. In VC 2.0, `issuer` names it (as a string or an
    /// object's `id`) and `iss` is optional, but must agree.
    pub fn issuer(&self) -> Result<&'a str, String> {
        let iss = self.claim("iss");
        match self.format {
            #[cfg(feature = "vc11")]
            CredentialFormat::Vc11Jwt => iss.ok_or("credential has no iss claim".to_string()),
            CredentialFormat::Vc20Jose => {
                let issuer = &self.vc["issuer"];
                let issuer = issuer
                    .as_str()
                    .or_else(|| issuer["id"].as_str())
                    .ok_or("credential has no issuer")?;
                if iss.is_some_and(|iss| iss != issuer) {
                    return Err("the credential's iss and issuer differ".to_string());
                }
                Ok(issuer)
            }
        }
    }

    pub fn types(&self) -> Vec<&'a str> {
        match self.vc.get("type") {
            Some(Value::String(only)) => vec![only],
            Some(Value::Array(types)) => types.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        }
    }

    /// Whom the credential is about, unless that is `did` alone.
    pub fn foreign_subject(&self, did: &str) -> Option<&'a str> {
        let sub = self.claim("sub");
        let id = |subject: &'a Value| subject.get("id").and_then(Value::as_str);
        let subject = self.vc.get("credentialSubject");
        let named: Vec<&str> = match self.format {
            #[cfg(feature = "vc11")]
            CredentialFormat::Vc11Jwt => sub.or(subject.and_then(id)).into_iter().collect(),
            CredentialFormat::Vc20Jose => {
                let subjects = match subject {
                    Some(Value::Array(all)) => all.as_slice(),
                    Some(one) => std::slice::from_ref(one),
                    None => &[],
                };
                // A subject without an id says nothing about the holder.
                let ids = subjects.iter().map(|s| id(s).unwrap_or("nobody"));
                sub.into_iter().chain(ids).collect()
            }
        };
        if named.is_empty() {
            return Some("nobody");
        }
        named.into_iter().find(|s| *s != did)
    }

    /// When it expires: `exp` or, in VC 2.0, `validUntil`, the first of them.
    /// `None` if it has no end that can be read.
    pub fn ends_at(&self) -> Option<u64> {
        let exp = self.payload.get("exp").and_then(Value::as_u64);
        let until = match self.format {
            #[cfg(feature = "vc11")]
            CredentialFormat::Vc11Jwt => None,
            CredentialFormat::Vc20Jose => date(self.vc, "validUntil").ok().flatten(),
        };
        exp.into_iter().chain(until).min()
    }

    /// Whether `now` is inside the validity period: the JWT's `nbf`..`exp`
    /// and, in VC 2.0, `validFrom`..`validUntil`, each bound only when
    /// present. A start may be `skew` seconds ahead. A malformed date fails.
    pub fn is_valid_at(&self, now: u64, skew: u64) -> bool {
        let bounds = |from: Option<u64>, until: Option<u64>| {
            from.is_none_or(|t| t <= now + skew) && until.is_none_or(|t| now < t)
        };
        let number = |name: &str| self.payload.get(name).and_then(Value::as_u64);
        if !bounds(number("nbf"), number("exp")) {
            return false;
        }
        match self.format {
            #[cfg(feature = "vc11")]
            CredentialFormat::Vc11Jwt => true,
            CredentialFormat::Vc20Jose => {
                match (date(self.vc, "validFrom"), date(self.vc, "validUntil")) {
                    (Ok(from), Ok(until)) => bounds(from, until),
                    _ => false,
                }
            }
        }
    }
}

/// The date-time `name` of `vc` in Unix time, when present.
fn date(vc: &Value, name: &str) -> Result<Option<u64>, ()> {
    let Some(value) = vc.get(name) else {
        return Ok(None);
    };
    let date = value.as_str().ok_or(())?;
    let date = chrono::DateTime::parse_from_rfc3339(date).map_err(|_| ())?;
    Ok(Some(date.timestamp().max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_credential_ends_at_the_first_of_its_ends() {
        const DATE: &str = "1970-01-01T00:01:40Z"; // 100
        let vc2 = |ends: Value| {
            let mut payload = ends;
            payload["@context"] = json!([VC2_CONTEXT]);
            payload
        };
        for (payload, end) in [
            (vc2(json!({})), None),
            (vc2(json!({"exp": 200})), Some(200)),
            (vc2(json!({"validUntil": DATE})), Some(100)),
            (vc2(json!({"exp": 200, "validUntil": DATE})), Some(100)),
            (vc2(json!({"exp": 50, "validUntil": DATE})), Some(50)),
            #[cfg(feature = "vc11")]
            (json!({"exp": 200, "vc": {}}), Some(200)),
        ] {
            let credential = JwtCredential::read(&payload).unwrap();
            assert_eq!(credential.ends_at(), end, "{payload}");
            if let Some(end) = end {
                assert!(credential.is_valid_at(end - 1, 0), "{payload}");
                assert!(!credential.is_valid_at(end, 0), "{payload}");
            }
        }
    }
}
