//! The commands of the program, on the command line and over the admin API. With the program itself, as
//! an operator has it.

mod common;

use common::program::{Place, Running, free_port, text};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const SECRET: &str = "q7Zk2VxPw9LrT4bNc8Hy1Mf6Js3Gd5Ae";
const TOKEN: &str = "Xe5Rt8Yu1Io4Pa7Sd2Fg9Hj6Kl3Zx0Cv";

struct Hub {
    place: Place,
    bind: String,
    admin: String,
    running: Option<Running>,
}

impl Hub {
    /// Not started, with `settings` and an admin API.
    async fn new(settings: &[(&str, &str)]) -> Self {
        let place = Place::new();
        let bind = format!("127.0.0.1:{}", free_port().await);
        let admin = format!("127.0.0.1:{}", free_port().await);
        let own = [
            ("IDENTITY_HUB_BIND", bind.as_str()),
            ("IDENTITY_HUB_DID_HOST", &bind),
            ("IDENTITY_HUB_ADMIN_BIND", &admin),
            ("IDENTITY_HUB_ADMIN_TOKEN", TOKEN),
        ];
        place.import(&[&own, settings].concat());
        Self {
            place,
            bind,
            admin,
            running: None,
        }
    }

    fn stop(&mut self) {
        self.running = None;
    }

    /// Starts it again if it runs, and waits until the DID document at `path` is there.
    async fn start(&mut self, path: &str) {
        self.stop();
        let url = format!("http://{}{path}/did.json", self.bind);
        self.running = Some(self.place.start(&url).await);
    }

    /// Asks the admin API. The answer is `null` if it is empty.
    async fn ask(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let url = format!("http://{}/v1alpha{path}", self.admin);
        let mut request = reqwest::Client::new()
            .request(method, url)
            .bearer_auth(TOKEN);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.expect("the admin API answers");
        let status = response.status();
        let answer = response.text().await.unwrap();
        assert!(
            !answer.contains(SECRET) && !answer.contains(TOKEN),
            "{answer}"
        );
        (status, serde_json::from_str(&answer).unwrap_or_default())
    }

    async fn refused(&self, status: StatusCode, method: Method, path: &str, body: Value) -> String {
        let (answered, answer) = self.ask(method.clone(), path, body.clone()).await;
        assert_eq!(answered, status, "{method} {path} {body}: {answer}");
        answer["error"].as_str().expect("an error").to_string()
    }

    /// Runs a command that must succeed, and returns what it prints.
    fn run(&self, args: &[&str], variables: &[(&str, &str)]) -> String {
        let output = self.place.run(args, variables);
        assert!(output.status.success(), "{}", text(&output.stderr));
        text(&output.stdout)
    }

    #[cfg(feature = "multi-did")]
    fn set(&self, name: &str, role: &str) {
        let secret = format!("{name}-{SECRET}");
        self.run(
            &["identity", "set", name, &format!("role={role}")],
            &[("IDENTITY_HUB_STS_CLIENT_SECRET", &secret)],
        );
    }

    /// To be done before it starts.
    #[cfg(feature = "vault-oxdb")]
    fn keep_a_vault(&self) {
        let at = |name: &str| self.place.0.path().join(name);
        common::program::write_key(&at("vault.key"));
        self.place.import(&[
            ("IDENTITY_HUB_VAULT_PATH", at("vault").to_str().unwrap()),
            (
                "IDENTITY_HUB_VAULT_KEY_FILE",
                at("vault.key").to_str().unwrap(),
            ),
        ]);
    }

    #[cfg(feature = "multi-did")]
    fn did(&self, name: &str) -> String {
        format!("did:web:{}:id:{name}", self.bind.replace(':', "%3A"))
    }
}

const SINGLE: [(&str, &str); 2] = [
    ("IDENTITY_HUB_MODE", "credential-service"),
    ("IDENTITY_HUB_STS_CLIENT_SECRET", SECRET),
];

/// `config show` and `config import`. A Credential Service has them too.
#[tokio::test]
async fn the_settings_are_shown_and_changed_over_the_admin_api() {
    let pattern = ("IDENTITY_HUB_SCOPE_PATTERN", "^(.*)$");
    let mut hub = Hub::new(&[SINGLE.as_slice(), &[pattern]].concat()).await;
    hub.start("/credential-service").await;

    let (status, shown) = hub.ask(Method::GET, "/settings", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["settings"]["IDENTITY_HUB_DID_HOST"], hub.bind);
    assert_eq!(
        shown["secrets"],
        json!(["IDENTITY_HUB_ADMIN_TOKEN", "IDENTITY_HUB_STS_CLIENT_SECRET"])
    );

    let change =
        json!({"IDENTITY_HUB_DID_HOST": " next.example ", "IDENTITY_HUB_SCOPE_PATTERN": null});
    let (status, changed) = hub.ask(Method::PATCH, "/settings", change).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(
        changed,
        json!({"kept": ["IDENTITY_HUB_DID_HOST"], "removed": ["IDENTITY_HUB_SCOPE_PATTERN"]})
    );
    // Both see the same settings, and the hub has them from its next start.
    let shown = hub.run(&["config", "show"], &[]);
    assert!(
        shown.contains("IDENTITY_HUB_DID_HOST=next.example\n"),
        "{shown}"
    );
    assert!(!shown.contains("IDENTITY_HUB_SCOPE_PATTERN"), "{shown}");
    let url = format!("http://{}/credential-service/did.json", hub.bind);
    let did: Value = reqwest::get(url).await.unwrap().json().await.unwrap();
    assert!(did["id"].as_str().unwrap().contains("127.0.0.1"), "{did}");

    let (_, before) = hub.ask(Method::GET, "/settings", Value::Null).await;
    for refused in [
        json!({"IDENTITY_HUB_BIND": "8080"}),
        // One that is wrong refuses all.
        json!({"IDENTITY_HUB_DID_HOST": "other.example", "IDENTITY_HUB_BIND": "8080"}),
        json!({"IDENTITY_HUB_STS_CLIENT_SECRET": null}),
        json!({"IDENTITY_HUB_TRUSTED_ISSUER_DID": "did:web:typo"}),
        json!({"CONFIG_STORE_PATH": "/elsewhere"}),
        json!({"IDENTITY_HUB_BIND": 8080}),
        json!({}),
        json!([]),
    ] {
        hub.refused(StatusCode::BAD_REQUEST, Method::PATCH, "/settings", refused)
            .await;
    }
    let (_, after) = hub.ask(Method::GET, "/settings", Value::Null).await;
    assert_eq!(after, before);
}

/// One program at a time can have the store: a request waits for another one, but not for a command.
#[tokio::test]
async fn the_store_of_the_settings_is_shared_with_the_command_line() {
    let mut hub = Hub::new(&SINGLE).await;
    hub.start("/credential-service").await;
    let ask = || hub.ask(Method::GET, "/settings", Value::Null);
    let at_once = futures::future::join_all((0..8).map(|_| ask())).await;
    for (status, answer) in at_once {
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    let at = |name: &str| hub.place.0.path().join(name);
    let open = contreforts_config::ConfigStore::open_with_secrets(at("config"), at("key"), "");
    let command = open.unwrap();
    let said = hub
        .refused(
            StatusCode::SERVICE_UNAVAILABLE,
            Method::GET,
            "/settings",
            Value::Null,
        )
        .await;
    assert!(said.contains("try again"), "{said}");
    drop(command);
    assert_eq!(ask().await.0, StatusCode::OK);
}

/// The files a command names are those of whoever runs it. Over the API they would be the hub's.
#[tokio::test]
async fn over_the_admin_api_a_setting_is_a_content_and_not_a_file() {
    let mut hub = Hub::new(&SINGLE).await;
    hub.start("/credential-service").await;
    let config = r#"{"attestations": [{"id": "a", "attestationType": "static", "configuration": {"claims": {"n": 1}}}],
        "credentialDefinitions": [{"id": "d", "credentialType": "OfTheFile", "attestations": ["a"],
            "mappings": [{"input": "n", "output": "credentialSubject.n"}]}]}"#;
    let pem = include_str!("test-root.pem");
    for (name, content) in [
        ("IDENTITY_HUB_ISSUER_CONFIG", config),
        ("IDENTITY_HUB_EXTRA_ROOT_CERTS", pem),
    ] {
        let file = hub.place.0.path().join("file");
        std::fs::write(&file, content).unwrap();
        let named = json!({name: file.to_str().unwrap()});
        hub.refused(StatusCode::BAD_REQUEST, Method::PATCH, "/settings", named)
            .await;
        let (status, answer) = hub
            .ask(Method::PATCH, "/settings", json!({name: content}))
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    let shown = hub.run(&["config", "show"], &[]);
    assert!(shown.contains("OfTheFile") && shown.contains("BEGIN CERTIFICATE"));
}

#[tokio::test]
async fn the_commands_need_the_admin_token() {
    let mut hub = Hub::new(&SINGLE).await;
    hub.start("/credential-service").await;
    let http = reqwest::Client::new();
    for (method, path) in [
        (Method::GET, "/settings"),
        (Method::PATCH, "/settings"),
        (Method::PATCH, "/identities/x"),
        (Method::DELETE, "/identities/x"),
        (Method::POST, "/vault/purge"),
        (Method::POST, "/vault/change-key"),
    ] {
        let url = format!("http://{}/v1alpha{path}", hub.admin);
        let ask = || http.request(method.clone(), &url).json(&json!({}));
        let without = ask().send().await.unwrap();
        assert_eq!(
            without.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        let wrong = ask().bearer_auth(&TOKEN[1..]).send().await.unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        // Nor are they where everybody can ask.
        let public = format!("http://{}/v1alpha{path}", hub.bind);
        let public = http.request(method, public).bearer_auth(TOKEN).send().await;
        assert_eq!(public.unwrap().status(), StatusCode::NOT_FOUND);
    }
    hub.refused(StatusCode::NOT_FOUND, Method::GET, "/other", Value::Null)
        .await;
    hub.refused(
        StatusCode::METHOD_NOT_ALLOWED,
        Method::POST,
        "/settings",
        json!({}),
    )
    .await;
}

/// `identity set` and `identity remove`.
#[cfg(feature = "multi-did")]
#[tokio::test]
async fn identities_are_set_and_removed_over_the_admin_api() {
    let mut hub = Hub::new(&[]).await;
    hub.set("issuer", "issuer-service");
    hub.start("/id/issuer").await;
    let matrix = "/identities/matrix";

    let new = json!({"role": "credential-service", "stsClientSecret": SECRET});
    let (status, set) = hub.ask(Method::PATCH, matrix, new).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let expected = json!({
        "name": "matrix",
        "did": hub.did("matrix"),
        "role": "credential-service",
        "didPath": "/id/matrix",
        "endpointPath": "/dcp/matrix",
        "stsClientId": "matrix",
    });
    assert_eq!(set, expected);
    // Only what is given changes, and `null` is the default.
    let (_, moved) = hub
        .ask(Method::PATCH, matrix, json!({"endpointPath": "/hub"}))
        .await;
    assert_eq!(moved["endpointPath"], "/hub");
    assert_eq!(moved["role"], "credential-service");
    let (_, back) = hub
        .ask(Method::PATCH, matrix, json!({"endpointPath": null}))
        .await;
    assert_eq!(back, expected);

    for (path, body) in [
        (matrix, json!({"didPath": "/x"})),
        (matrix, json!({"role": "both"})),
        (matrix, json!({"other": "1"})),
        (matrix, json!({"stsClientSecret": null})),
        (matrix, json!({"endpointPath": 1})),
        (
            "/identities/Upper",
            json!({"role": "credential-service", "stsClientSecret": "s"}),
        ),
        (
            "/identities/lacks-a-secret",
            json!({"role": "credential-service"}),
        ),
    ] {
        hub.refused(StatusCode::BAD_REQUEST, Method::PATCH, path, body)
            .await;
    }
    let (_, shown) = hub.ask(Method::GET, "/settings", Value::Null).await;
    assert_eq!(shown["identities"][0]["name"], "issuer");
    assert_eq!(shown["identities"][1], expected);
    assert_eq!(shown["identities"].as_array().unwrap().len(), 2);

    hub.start("/id/matrix").await;
    let (status, removed) = hub.ask(Method::DELETE, matrix, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(removed, json!({"name": "matrix", "did": hub.did("matrix")}));
    hub.refused(StatusCode::NOT_FOUND, Method::DELETE, matrix, Value::Null)
        .await;
    assert!(!hub.run(&["config", "show"], &[]).contains("matrix"));
}

#[cfg(feature = "multi-did")]
#[tokio::test]
async fn without_a_vault_there_is_nothing_to_erase() {
    let mut hub = Hub::new(&[]).await;
    hub.set("issuer", "issuer-service");
    let did = hub.did("other");
    let refused = hub.place.run(&["identity", "purge", &did], &[]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(said.contains("no vault"), "{said}");
    hub.start("/id/issuer").await;
    let body = json!({"did": did});
    let said = hub
        .refused(StatusCode::NOT_FOUND, Method::POST, "/vault/purge", body)
        .await;
    assert!(said.contains("no vault"), "{said}");
}

/// `identity purge`: what the vault has of a DID, and of no other.
#[cfg(all(feature = "multi-did", feature = "vault-oxdb"))]
mod purge {
    use identity_hub_core::keys::KeyStore;
    use identity_hub_core::records::{Change, Table, Vault};
    use identity_hub_vault_oxdb::OxdbVault;

    use super::*;

    /// With a vault, and the identities `issuer` and `matrix`.
    async fn hub() -> Hub {
        let hub = Hub::new(&[]).await;
        hub.keep_a_vault();
        hub.set("issuer", "issuer-service");
        hub.set("matrix", "credential-service");
        hub
    }

    fn vault(hub: &Hub) -> OxdbVault {
        let at = hub.place.0.path();
        OxdbVault::open(&at.join("vault"), &at.join("vault.key")).unwrap()
    }

    /// The key of `did`, made if there is none, and how many credentials it received.
    fn kept(vault: &OxdbVault, did: &str) -> ([u8; 32], usize) {
        let key = vault.load_or_create(did).unwrap().signing_key_bytes;
        let received = vault.records(did).unwrap().load(Table::Received).unwrap();
        (key, received.len())
    }

    /// [`kept`] for each of `dids`, with the hub stopped.
    fn all_kept(hub: &Hub, dids: [&str; 2]) -> [([u8; 32], usize); 2] {
        let vault = vault(hub);
        dids.map(|did| kept(&vault, did))
    }

    fn receive(vault: &OxdbVault, did: &str) {
        let put = Change::Put {
            table: Table::Received,
            id: "1".to_string(),
            record: b"a credential".to_vec(),
        };
        vault.records(did).unwrap().commit(&[put]).unwrap();
    }

    #[tokio::test]
    async fn the_command_erases_a_did_that_no_identity_has() {
        let mut hub = hub().await;
        let (issuer, matrix) = (hub.did("issuer"), hub.did("matrix"));
        let before = {
            let vault = vault(&hub);
            receive(&vault, &issuer);
            receive(&vault, &matrix);
            [kept(&vault, &issuer), kept(&vault, &matrix)]
        };
        let refused = |hub: &Hub, did: &str| {
            let output = hub.place.run(&["identity", "purge", did], &[]);
            assert!(!output.status.success(), "{}", text(&output.stdout));
            text(&output.stderr)
        };

        let said = refused(&hub, &matrix);
        assert!(said.contains("identity matrix"), "{said}");
        // What to do next, as nothing else has the DID any more.
        let removed = hub.run(&["identity", "remove", "matrix"], &[]);
        assert!(
            removed.contains(&format!("identity purge {matrix}")),
            "{removed}"
        );
        // The vault is the hub's while it runs.
        hub.start("/id/issuer").await;
        let said = refused(&hub, &matrix);
        assert!(said.contains("admin API"), "{said}");
        hub.stop();
        // A mistake must not look as if it was done.
        let said = refused(&hub, &hub.did("matrlx"));
        assert!(said.contains("nothing"), "{said}");
        assert_eq!(all_kept(&hub, [&issuer, &matrix]), before);

        let purged = hub.run(&["identity", "purge", &matrix], &[]);
        assert!(purged.contains(&matrix), "{purged}");
        assert!(refused(&hub, &matrix).contains("nothing"));
        let vault = vault(&hub);
        assert_eq!(kept(&vault, &issuer), before[0]);
        let (key, received) = kept(&vault, &matrix);
        assert_ne!(
            key, before[1].0,
            "the same DID set again is another identity"
        );
        assert_eq!(received, 0);
    }

    #[tokio::test]
    async fn the_admin_api_erases_a_did_that_the_hub_does_not_host() {
        let mut hub = hub().await;
        let (issuer, matrix) = (hub.did("issuer"), hub.did("matrix"));
        let before = all_kept(&hub, [&issuer, &matrix]);
        let purge = |did: &str| (Method::POST, "/vault/purge", json!({"did": did}));
        hub.start("/id/matrix").await;

        for body in [
            json!({}),
            json!({"did": 1}),
            json!({"did": ""}),
            Value::Null,
        ] {
            hub.refused(StatusCode::BAD_REQUEST, Method::POST, "/vault/purge", body)
                .await;
        }
        let (method, path, body) = purge(&matrix);
        hub.refused(StatusCode::CONFLICT, method, path, body).await;
        hub.ask(Method::DELETE, "/identities/matrix", Value::Null)
            .await;
        // It would write in what is erased, until it is started again.
        let (method, path, body) = purge(&matrix);
        let said = hub.refused(StatusCode::CONFLICT, method, path, body).await;
        assert!(said.contains("next start"), "{said}");

        hub.start("/id/issuer").await;
        // Kept for the next start, though not hosted yet.
        hub.set("matrix", "credential-service");
        let (method, path, body) = purge(&matrix);
        let said = hub.refused(StatusCode::CONFLICT, method, path, body).await;
        assert!(said.contains("identity matrix"), "{said}");
        hub.ask(Method::DELETE, "/identities/matrix", Value::Null)
            .await;

        let (method, path, body) = purge(&matrix);
        let (status, answer) = hub.ask(method, path, body).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
        let (method, path, body) = purge(&matrix);
        hub.refused(StatusCode::NOT_FOUND, method, path, body).await;
        let (method, path, body) = purge(&issuer);
        hub.refused(StatusCode::CONFLICT, method, path, body).await;

        hub.stop();
        let after = all_kept(&hub, [&issuer, &matrix]);
        assert_eq!(after[0], before[0]);
        assert_ne!(after[1].0, before[1].0);
    }
}

#[tokio::test]
async fn without_a_vault_there_is_no_key_to_change() {
    let mut hub = Hub::new(&SINGLE).await;
    let did = format!(
        "did:web:{}:credential-service",
        hub.bind.replace(':', "%3A")
    );
    let refused = hub.place.run(&["identity", "change-key", &did], &[]);
    assert!(!refused.status.success());
    let said = text(&refused.stderr);
    assert!(said.contains("no vault"), "{said}");
    hub.start("/credential-service").await;
    let body = json!({"did": did, "compromised": true});
    let path = "/vault/change-key";
    let said = hub
        .refused(StatusCode::NOT_FOUND, Method::POST, path, body)
        .await;
    assert!(said.contains("no vault"), "{said}");
}

/// `identity change-key`, both ways to ask: for one identity among others, and for a hub that has one only,
/// in any build.
#[cfg(feature = "vault-oxdb")]
mod change_key {
    use super::*;

    struct Identity {
        did: String,
        /// Where its DID document is.
        path: &'static str,
        /// Where its token service is.
        sts: &'static str,
        client: &'static str,
        secret: String,
    }

    impl Identity {
        /// The ids of the keys in its DID document, which may all do the same.
        async fn keys(&self, hub: &Hub) -> Vec<String> {
            let url = format!("http://{}{}/did.json", hub.bind, self.path);
            let document: Value = reqwest::get(url).await.unwrap().json().await.unwrap();
            assert_eq!(document["id"], self.did);
            let keys = document["verificationMethod"].as_array().unwrap().iter();
            let ids: Vec<_> = keys
                .map(|k| k["id"].as_str().unwrap().to_string())
                .collect();
            for use_of in ["authentication", "assertionMethod", "capabilityInvocation"] {
                assert_eq!(document[use_of], json!(ids), "{use_of}");
            }
            ids
        }

        /// The id of the key that signs for it.
        async fn signer(&self, hub: &Hub) -> String {
            let form = [
                ("grant_type", "client_credentials"),
                ("client_id", self.client),
                ("client_secret", &self.secret),
                ("audience", "did:web:x"),
            ];
            let url = format!("http://{}{}/sts/token", hub.bind, self.sts);
            let http = reqwest::Client::new();
            let answer = http.post(url).form(&form).send().await.unwrap();
            let answer: Value = answer.json().await.unwrap();
            let token = answer["access_token"].as_str().expect("a token");
            let (_, header, _) = dcp_core::decode_jws_unverified(token).unwrap();
            header["kid"].as_str().unwrap().to_string()
        }

        async fn changes_its_key(&self, mut hub: Hub) {
            let did = &self.did;
            let [first, second, third] = ["", "-2", "-3"].map(|n| format!("{did}#dsp-key{n}"));
            let path = "/vault/change-key";
            hub.start(self.path).await;
            assert_eq!(self.keys(&hub).await, std::slice::from_ref(&first));

            for body in [
                json!({}),
                json!({"did": did}),
                json!({"did": did, "compromised": "no"}),
                json!({"did": "matrix", "compromised": false}),
            ] {
                hub.refused(StatusCode::BAD_REQUEST, Method::POST, path, body)
                    .await;
            }
            let other = format!("{did}:other");
            let unknown = json!({"did": other, "compromised": false});
            hub.refused(StatusCode::NOT_FOUND, Method::POST, path, unknown)
                .await;

            let body = json!({"did": did, "compromised": false});
            let (status, answer) = hub.ask(Method::POST, path, body).await;
            assert_eq!(
                (status, &answer),
                (StatusCode::OK, &json!({"keyId": second}))
            );
            // It signs from the next start, but whoever reads the document until then knows it already: EDC
            // keeps one for 5 minutes, and would refuse what an unknown key signed.
            assert_eq!(self.keys(&hub).await, [first.clone(), second.clone()]);
            assert_eq!(self.signer(&hub).await, first);
            hub.start(self.path).await;
            assert_eq!(self.keys(&hub).await, [second.clone(), first]);
            assert_eq!(self.signer(&hub).await, second);

            // The vault is the hub's while it runs.
            let args = ["identity", "change-key", did, "--compromised"];
            let output = hub.place.run(&args, &[]);
            let said = text(&output.stderr);
            assert!(
                !output.status.success() && said.contains("admin API"),
                "{said}"
            );
            hub.stop();
            let said = hub.run(&args, &[]);
            assert!(said.contains(&third), "{said}");
            hub.start(self.path).await;
            assert_eq!(self.keys(&hub).await, std::slice::from_ref(&third));

            // Changed twice before the start, only the last one will sign.
            for compromised in [false, true] {
                let body = json!({"did": did, "compromised": compromised});
                let (status, answer) = hub.ask(Method::POST, path, body).await;
                assert_eq!(status, StatusCode::OK, "{answer}");
                let next = answer["keyId"].as_str().unwrap().to_string();
                assert_eq!(self.keys(&hub).await, [third.clone(), next]);
            }

            hub.stop();
            let output = hub.place.run(&["identity", "change-key", &other], &[]);
            assert!(!output.status.success());
            assert!(text(&output.stderr).contains("nothing"));
        }
    }

    #[cfg(feature = "multi-did")]
    #[tokio::test]
    async fn of_an_identity_among_others() {
        let hub = Hub::new(&[]).await;
        hub.keep_a_vault();
        hub.set("issuer", "issuer-service");
        hub.set("matrix", "credential-service");
        let matrix = Identity {
            did: hub.did("matrix"),
            path: "/id/matrix",
            sts: "/dcp/matrix",
            client: "matrix",
            secret: format!("matrix-{SECRET}"),
        };
        matrix.changes_its_key(hub).await;
    }

    #[tokio::test]
    async fn of_a_hub_with_one_identity() {
        for (mode, path) in [
            ("credential-service", "/credential-service"),
            ("issuer-service", "/issuer-service"),
        ] {
            let settings = [
                ("IDENTITY_HUB_MODE", mode),
                ("IDENTITY_HUB_STS_CLIENT_ID", "client"),
                ("IDENTITY_HUB_STS_CLIENT_SECRET", SECRET),
            ];
            let hub = Hub::new(&settings).await;
            hub.keep_a_vault();
            let help = hub.run(&["--help"], &[]);
            assert!(help.contains("identity change-key DID"), "{help}");
            let only = Identity {
                did: format!("did:web:{}:{mode}", hub.bind.replace(':', "%3A")),
                path,
                sts: "",
                client: "client",
                secret: SECRET.to_string(),
            };
            only.changes_its_key(hub).await;
        }
    }
}
