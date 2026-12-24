//! The DCP profile `vc20-bssl/jwt`: VC Data Model 2.0 credentials secured
//! with JOSE (the JWT payload is the credential), revoked through a
//! Bitstring Status List, and presented in enveloped presentations. The
//! shapes are EDC 1.0.0's (`JoseVcdm20CredentialGenerator`,
//! `JwtEnvelopedPresentationGenerator`, `StatusListType`).
//!
//! An Issuer Service and a Credential Service of this hub talk over real
//! HTTP on loopback.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dcp_core::{decode_jws_unverified, now_secs, sign_jws, verify_jws_signature};
use identity_hub_core::identity::ServiceIdentity;
use identity_hub_http::AppState;
use identity_hub_http::config::{Config, Mode};
use identity_hub_http::issuer_config::IssuerConfig;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const VC2: &str = "https://www.w3.org/ns/credentials/v2";
const EXTRA_CONTEXT: &str = "https://example.org/membership/v1";
const VC_ENVELOPE: &str = "data:application/vc+jwt,";
const VP_ENVELOPE: &str = "data:application/vp+jwt,";

fn issuer_config() -> IssuerConfig {
    let mappings =
        json!([{"input": "status", "output": "credentialSubject.status", "required": true}]);
    let mut definitions = vec![json!({
        "id": "v2", "credentialType": "MembershipCredential", "profile": "vc20-bssl/jwt",
        "additionalContext": [EXTRA_CONTEXT],
        "attestations": ["member"], "mappings": mappings,
    })];
    if cfg!(feature = "vc11") {
        definitions.push(json!({
            "id": "v1", "credentialType": "LegacyCredential", "profile": "vc11-sl2021/jwt",
            "attestations": ["member"], "mappings": mappings,
        }));
    }
    IssuerConfig::parse(
        &json!({
            "attestations": [{
                "id": "member", "attestationType": "static",
                "configuration": {"claims": {"status": "Active"}}
            }],
            "credentialDefinitions": definitions,
        })
        .to_string(),
    )
    .expect("valid issuer config")
}

struct Service {
    state: Arc<AppState>,
    base: String,
}

impl Service {
    async fn spawn(mode: Mode, configure: impl FnOnce(Config) -> Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Config::for_test(mode, addr, format!("127.0.0.1:{}", addr.port()));
        let (state, router) = identity_hub_http::build(configure(config));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            state,
            base: format!("http://{addr}"),
        }
    }

    async fn issuer() -> Self {
        Self::spawn(Mode::IssuerService, |mut c| {
            c.issuer = issuer_config();
            c
        })
        .await
    }

    async fn wallet(trusted: &str) -> Self {
        Self::spawn(Mode::CredentialService, |c| {
            c.with_trusted_issuer_dids(vec![trusted.to_string()])
        })
        .await
    }

    fn did(&self) -> &str {
        self.state.identity.own_did()
    }

    fn verify(&self, jws: &str) -> (Value, Value) {
        let key = self.state.identity.key_pair.signing_key();
        verify_jws_signature(jws, key.verifying_key()).expect("signed with the service's key");
        let (_, header, payload) = decode_jws_unverified(jws).unwrap();
        assert_eq!(header["kid"], json!(self.state.identity.own_key_id()));
        (header, payload)
    }
}

fn si_token(party: &ServiceIdentity, audience: &str) -> String {
    let now = now_secs();
    sign_jws(
        &json!({
            "iss": party.own_did(), "sub": party.own_did(), "aud": audience,
            "iat": now, "nbf": now, "exp": now + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
        &party.key_pair.signing_key(),
        party.own_key_id(),
    )
}

/// Has `issuer` deliver `definitions` to `wallet`'s Storage API over DCP.
async fn issue(issuer: &Service, wallet: &Service, definitions: &[&str]) {
    let response = reqwest::Client::new()
        .post(format!("{}/credentials", issuer.base))
        .bearer_auth(si_token(&wallet.state.identity, issuer.did()))
        .json(&json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "CredentialRequestMessage",
            "holderPid": "holder-pid",
            "credentials": definitions.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let status = response.headers()["location"].to_str().unwrap().to_string();
    for _ in 0..200 {
        let body: Value = get_json(&format!("{}{status}", issuer.base)).await;
        match body["status"].as_str() {
            Some("ISSUED") => return,
            Some("REJECTED") => panic!("the wallet refused the delivery: {body}"),
            _ => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    panic!("never delivered");
}

async fn get_json(url: &str) -> Value {
    reqwest::get(url).await.unwrap().json().await.unwrap()
}

/// The presentations `wallet` gives for `types`.
async fn present(wallet: &Service, types: &[&str]) -> Vec<String> {
    let scopes: Vec<String> = types
        .iter()
        .map(|t| format!("org.eclipse.dspace.dcp.vc.type:{t}"))
        .collect();
    let client = reqwest::Client::new();
    let sts: Value = client
        .post(format!("{}/sts/token", wallet.base))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", wallet.state.config.sts_client_id.as_str()),
            (
                "client_secret",
                wallet.state.config.sts_client_secret.as_str(),
            ),
            ("audience", wallet.did()),
            ("bearer_access_scope", scopes.join(" ").as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let body: Value = client
        .post(format!("{}/presentations/query", wallet.base))
        .bearer_auth(sts["access_token"].as_str().expect("STS token"))
        .json(&json!({
            "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
            "type": "PresentationQueryMessage",
            "scope": scopes,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    serde_json::from_value(body["presentation"].clone()).unwrap()
}

/// Checks an enveloped presentation of `wallet` and returns its credentials.
fn open_enveloped(wallet: &Service, presentation: &str) -> Vec<String> {
    let check = |jws: &str| {
        let (header, payload) = wallet.verify(jws);
        assert_eq!(header["typ"], json!("vp+jwt"));
        assert_eq!(payload["@context"], json!([VC2]));
        assert_eq!(payload["iss"], json!(wallet.did()));
        assert_eq!(payload["aud"], json!(wallet.did()), "the caller");
        assert!(payload["exp"].as_u64().unwrap() > now_secs());
        assert!(payload.get("vp").is_none(), "VC-JOSE-COSE forbids it");
        payload
    };
    let envelope = check(presentation);
    assert_eq!(envelope["type"], json!("EnvelopedVerifiablePresentation"));
    let inner = envelope["id"].as_str().unwrap();
    let vp = check(inner.strip_prefix(VP_ENVELOPE).expect("a vp+jwt data URL"));
    assert_eq!(vp["type"], json!("VerifiablePresentation"));
    assert_eq!(vp["holder"], json!(wallet.did()));
    vp["verifiableCredential"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vc| {
            assert_eq!(vc["@context"], json!(VC2));
            assert_eq!(vc["type"], json!("EnvelopedVerifiableCredential"));
            let id = vc["id"].as_str().unwrap();
            id.strip_prefix(VC_ENVELOPE)
                .expect("a vc+jwt data URL")
                .to_string()
        })
        .collect()
}

fn time(date: &Value) -> u64 {
    chrono::DateTime::parse_from_rfc3339(date.as_str().expect("a date"))
        .unwrap()
        .timestamp() as u64
}

#[tokio::test]
async fn a_vc_2_0_credential_is_issued_stored_and_presented() {
    let issuer = Service::issuer().await;
    let wallet = Service::wallet(issuer.did()).await;
    issue(&issuer, &wallet, &["v2"]).await;

    // EDC only takes the names of the DCP profiles as `format`.
    let stored = &wallet.state.store.all()[0].credentials[0];
    assert_eq!(stored.format, "vc20-bssl/jwt");

    let presentations = present(&wallet, &["MembershipCredential"]).await;
    assert_eq!(presentations.len(), 1);
    let credentials = open_enveloped(&wallet, &presentations[0]);
    assert_eq!(credentials.len(), 1);

    let (header, vc) = issuer.verify(&credentials[0]);
    assert_eq!(header["typ"], json!("vc+jwt"));
    assert!(vc.get("vc").is_none(), "VC-JOSE-COSE forbids it: {vc}");
    assert_eq!(vc["@context"], json!([VC2, EXTRA_CONTEXT]));
    assert_eq!(
        vc["type"],
        json!(["VerifiableCredential", "MembershipCredential"])
    );
    assert_eq!(vc["issuer"], json!(issuer.did()));
    assert_eq!(
        vc["credentialSubject"],
        json!({"id": wallet.did(), "status": "Active"})
    );
    assert!(vc["id"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(time(&vc["validFrom"]) + 3600, time(&vc["validUntil"]));
    assert_eq!(vc["exp"], json!(time(&vc["validUntil"])));
    for only_vc_1_1 in ["issuanceDate", "expirationDate"] {
        assert!(vc.get(only_vc_1_1).is_none(), "{only_vc_1_1}");
    }
    let list = format!("{}/statuslist/bitstring", issuer.base);
    assert_eq!(
        vc["credentialStatus"],
        json!({
            "id": format!("{list}#0"),
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": "0",
            "statusListCredential": list,
        })
    );
}

#[tokio::test]
async fn revoking_a_vc_2_0_credential_sets_its_bit_in_the_bitstring_status_list() {
    let issuer = Service::issuer().await;
    let wallet = Service::wallet(issuer.did()).await;
    let both = ["v2", "v1"];
    issue(
        &issuer,
        &wallet,
        &both[..if cfg!(feature = "vc11") { 2 } else { 1 }],
    )
    .await;
    let record = {
        let issued = issuer.state.issued.lock().unwrap();
        issued
            .all()
            .find(|r| r.credential_type == "MembershipCredential")
            .unwrap()
            .clone()
    };

    let url = format!("{}/statuslist/bitstring", issuer.base);
    let set_bits = || async {
        let response = reqwest::get(&url).await.unwrap();
        assert_eq!(response.headers()["content-type"], "application/vc+jwt");
        let (header, list) = issuer.verify(&response.text().await.unwrap());
        assert_eq!(header["typ"], json!("vc+jwt"));
        assert!(list.get("vc").is_none());
        assert_eq!(list["@context"], json!([VC2]));
        assert_eq!(list["id"], json!(url));
        assert_eq!(
            list["type"],
            json!(["VerifiableCredential", "BitstringStatusListCredential"])
        );
        assert_eq!(list["issuer"], json!(issuer.did()));
        // The profile says: ignore `ttl`, use `validUntil`.
        assert!(time(&list["validFrom"]) <= now_secs());
        assert!(time(&list["validUntil"]) > now_secs());
        let subject = &list["credentialSubject"];
        assert!(subject.get("ttl").is_none());
        assert_eq!(subject["type"], json!("BitstringStatusList"));
        assert_eq!(subject["statusPurpose"], json!("revocation"));
        let encoded = subject["encodedList"].as_str().unwrap();
        let gzipped = URL_SAFE_NO_PAD
            .decode(encoded.strip_prefix('u').expect("multibase base64url"))
            .unwrap();
        let mut bits = Vec::new();
        flate2::read::GzDecoder::new(&gzipped[..])
            .read_to_end(&mut bits)
            .unwrap();
        assert_eq!(bits.len(), 16 * 1024);
        (0..bits.len() * 8)
            .filter(|i| bits[i / 8] & (0x80 >> (i % 8)) != 0)
            .collect::<Vec<_>>()
    };
    assert_eq!(set_bits().await, Vec::<usize>::new());
    issuer.state.issued.lock().unwrap().revoke(&record.id);
    assert_eq!(set_bits().await, [record.status_list_index]);
}

/// DCP's homogeneity requirement: one presentation per data model.
#[cfg(feature = "vc11")]
#[tokio::test]
async fn credentials_of_both_data_models_are_presented_separately() {
    let issuer = Service::issuer().await;
    let wallet = Service::wallet(issuer.did()).await;
    issue(&issuer, &wallet, &["v2", "v1"]).await;

    let presentations = present(&wallet, &["MembershipCredential", "LegacyCredential"]).await;
    assert_eq!(presentations.len(), 2);
    let (_, vp) = wallet.verify(&presentations[0]);
    let legacy = vp["vp"]["verifiableCredential"].as_array().unwrap();
    assert_eq!(legacy.len(), 1);
    let (_, vc) = issuer.verify(legacy[0].as_str().unwrap());
    assert_eq!(vc["vc"]["type"][1], json!("LegacyCredential"));
    let current = open_enveloped(&wallet, &presentations[1]);
    assert_eq!(current.len(), 1);
    let (_, vc) = issuer.verify(&current[0]);
    assert_eq!(vc["type"][1], json!("MembershipCredential"));
}

/// A party with a `did:web` document on 127.0.0.1.
async fn spawn_party(segment: &str) -> ServiceIdentity {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let identity = ServiceIdentity::new(&format!("127.0.0.1:{port}"), segment);
    let doc = identity.did_document(&[]);
    let app = Router::new().route(
        &format!("/{segment}/did.json"),
        get(move || async move { Json(doc) }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    identity
}

#[tokio::test]
async fn the_storage_api_checks_vc_2_0_credentials() {
    let issuer = spawn_party("issuer").await;
    let rogue = spawn_party("rogue").await;
    let wallet = Service::wallet(issuer.own_did()).await;
    let date = |offset: i64| {
        chrono::DateTime::from_timestamp(now_secs() as i64 + offset, 0)
            .unwrap()
            .to_rfc3339()
    };
    // Only what VC Data Model 2.0 requires: no `iss`, `sub`, `nbf` or `exp`.
    let valid = json!({
        "@context": [VC2],
        "type": ["VerifiableCredential", "MembershipCredential"],
        "issuer": {"id": issuer.own_did(), "name": "The issuer"},
        "validFrom": date(-60),
        "validUntil": date(3600),
        "credentialSubject": [{"id": wallet.did(), "status": "Active"}],
    });
    let with = |change: fn(&mut Value, &str), value: &str| {
        let mut vc = valid.clone();
        change(&mut vc, value);
        vc
    };
    let deliver = async |signer: &ServiceIdentity, vc: &Value, format: &str| {
        let jws = sign_jws(vc, &signer.key_pair.signing_key(), signer.own_key_id());
        reqwest::Client::new()
            .post(format!("{}/credentials", wallet.base))
            .bearer_auth(si_token(&issuer, wallet.did()))
            .json(&json!({
                "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
                "type": "CredentialMessage",
                "issuerPid": "i", "holderPid": "h", "status": "ISSUED",
                "credentials": [{
                    "credentialType": "MembershipCredential", "payload": jws, "format": format,
                }],
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };

    let profile = "vc20-bssl/jwt";
    let refused = [
        ("signed by another party", &rogue, valid.clone(), profile),
        (
            "of an untrusted issuer",
            &rogue,
            with(|vc, v| vc["issuer"] = json!(v), rogue.own_did()),
            profile,
        ),
        (
            "whose iss and issuer differ",
            &issuer,
            with(|vc, v| vc["iss"] = json!(v), rogue.own_did()),
            profile,
        ),
        (
            "bound to another holder",
            &issuer,
            with(
                |vc, v| vc["credentialSubject"][0]["id"] = json!(v),
                "did:web:x",
            ),
            profile,
        ),
        (
            "whose sub is another holder",
            &issuer,
            with(|vc, v| vc["sub"] = json!(v), "did:web:x"),
            profile,
        ),
        (
            "past its validUntil",
            &issuer,
            with(|vc, v| vc["validUntil"] = json!(v), &date(-5)),
            profile,
        ),
        (
            "before its validFrom",
            &issuer,
            with(|vc, v| vc["validFrom"] = json!(v), &date(3000)),
            profile,
        ),
        (
            "with a malformed date",
            &issuer,
            with(|vc, v| vc["validUntil"] = json!(v), "tomorrow"),
            profile,
        ),
        (
            "of another type",
            &issuer,
            with(|vc, v| vc["type"][1] = json!(v), "OtherCredential"),
            profile,
        ),
        (
            "that is also a VC 1.1 one",
            &issuer,
            with(|vc, _| vc["vc"] = vc.clone(), ""),
            profile,
        ),
        (
            "without the VC 2.0 context",
            &issuer,
            with(|vc, v| vc["@context"] = json!([v]), EXTRA_CONTEXT),
            profile,
        ),
        ("labelled VC 1.1", &issuer, valid.clone(), "vc11-sl2021/jwt"),
    ];
    for (case, signer, vc, format) in &refused {
        assert_eq!(
            deliver(signer, vc, format).await,
            400,
            "a credential {case} was stored"
        );
    }
    assert!(wallet.state.store.all().is_empty());
    for format in [profile, "VC2_0_JOSE", "jwt"] {
        assert_eq!(deliver(&issuer, &valid, format).await, 200, "{format}");
    }
}

/// OID4VCI 1.0 defines no format for VC 2.0 with JOSE; it recommends the
/// media type as the identifier of a new one.
#[tokio::test]
async fn a_vc_2_0_credential_is_redeemed_over_oid4vci() {
    let issuer = Service::issuer().await;
    let wallet = Service::wallet(issuer.did()).await;
    let metadata = get_json(&format!(
        "{}/.well-known/openid-credential-issuer",
        issuer.base
    ))
    .await;
    let supported = &metadata["credential_configurations_supported"];
    assert_eq!(supported["v2"]["format"], json!("vc+jwt"));
    #[cfg(feature = "vc11")]
    assert_eq!(supported["v1"]["format"], json!("jwt_vc_json"));

    let call = async |service: &Service, path: &str, body: Value| -> Value {
        let config = &service.state.config;
        let response = reqwest::Client::new()
            .post(format!("{}{path}", service.base))
            .basic_auth(&config.sts_client_id, Some(&config.sts_client_secret))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {text}");
        serde_json::from_str(&text).unwrap()
    };
    let created = call(
        &issuer,
        "/oid4vci/offers",
        json!({"credential_configuration_ids": ["v2"]}),
    )
    .await;
    let redeemed = call(
        &wallet,
        "/oid4vci/wallet/offers",
        json!({"offer": created["offer_uri"]}),
    )
    .await;
    assert_eq!(
        redeemed["stored"],
        json!([{"credential_configuration_id": "v2", "credential_type": "MembershipCredential"}])
    );
    let presentations = present(&wallet, &["MembershipCredential"]).await;
    assert_eq!(open_enveloped(&wallet, &presentations[0]).len(), 1);
}

#[tokio::test]
async fn the_metadata_names_each_credentials_dcp_profile() {
    let issuer = Service::issuer().await;
    let metadata = get_json(&format!("{}/metadata", issuer.base)).await;
    let profiles: Vec<&Value> = metadata["credentialsSupported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["profile"])
        .collect();
    let all = ["vc20-bssl/jwt", "vc11-sl2021/jwt"];
    assert_eq!(profiles, all[..if cfg!(feature = "vc11") { 2 } else { 1 }]);
}

#[test]
fn a_definition_names_its_format_or_its_dcp_profile() {
    let parse = |extra: Value| {
        let mut definition = json!({
            "id": "m", "credentialType": "M", "attestations": ["a"],
            "mappings": [{"input": "x", "output": "credentialSubject.x"}],
        });
        definition
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        IssuerConfig::parse(
            &json!({
                "attestations": [{"id": "a", "attestationType": "static",
                                  "configuration": {"claims": {"x": 1}}}],
                "credentialDefinitions": [definition],
            })
            .to_string(),
        )
        .map(|config| {
            let definition = serde_json::to_value(&config.definitions(0)[0]).unwrap();
            (definition["format"].clone(), definition["profile"].clone())
        })
    };
    let vc11 = (json!("VC1_0_JWT"), json!("vc11-sl2021/jwt"));
    let vc20 = (json!("VC2_0_JOSE"), json!("vc20-bssl/jwt"));
    assert_eq!(parse(json!({})).unwrap(), vc20, "the default");
    let legacy = parse(json!({"format": "VC1_0_JWT"}));
    if cfg!(feature = "vc11") {
        assert_eq!(legacy.unwrap(), vc11);
    } else {
        let refusal = legacy.unwrap_err();
        assert!(
            refusal.contains("this build supports VC2_0_JOSE"),
            "{refusal}"
        );
    }
    assert_eq!(parse(json!({"format": "VC2_0_JOSE"})).unwrap(), vc20);
    assert_eq!(parse(json!({"profile": "vc20-bssl/jwt"})).unwrap(), vc20);
    for wrong in [
        json!({"format": "VC2_0_COSE"}),
        json!({"profile": "vc30/jwt"}),
        json!({"format": "VC1_0_JWT", "profile": "vc20-bssl/jwt"}),
        json!({"additionalContext": ["not a url"]}),
    ] {
        assert!(parse(wrong.clone()).is_err(), "{wrong}");
    }
}
