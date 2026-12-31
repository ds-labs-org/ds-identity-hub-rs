//! The program itself, with the settings `contreforts-config` keeps. What each
//! one does, and what is refused, is tested in `src/settings.rs`.

mod common;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use common::program::{Place, Running, free_port, text};

const SECRET: &str = "q7Zk2VxPw9LrT4bNc8Hy1Mf6Js3Gd5Ae";
const TOKEN: &str = "Xe5Rt8Yu1Io4Pa7Sd2Fg9Hj6Kl3Zx0Cv";
/// With the most specific directive there is for the logs that have the secrets.
const LOG_ALL: &str = "trace,shacl_rust::core::path=trace,shacl_rust::core::path[{message}]=trace";

fn on_disk(dir: &Path, secret: &str) -> bool {
    // Its middle: a compressed file can cut the ends off.
    let needle = &secret.as_bytes()[6..26];
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            return on_disk(&path, secret);
        }
        let bytes = std::fs::read(path).unwrap();
        bytes.windows(needle.len()).any(|w| w == needle)
    })
}

#[tokio::test]
async fn it_starts_with_the_settings_that_were_imported() {
    let place = Place::new();
    let at = |name: &str| place.0.path().join(name).to_str().unwrap().to_string();
    let file = at("issuer.json");
    let definitions = r#"{
        "attestations": [{"id": "a", "attestationType": "static", "configuration": {"claims": {"n": 1}}}],
        "credentialDefinitions": [{"id": "d", "credentialType": "OfTheFile", "attestations": ["a"],
            "mappings": [{"input": "n", "output": "credentialSubject.n"}]}]
    }"#;
    std::fs::write(&file, definitions).unwrap();
    let (bind, admin) = (free_port().await, free_port().await);
    let (bind, admin) = (format!("127.0.0.1:{bind}"), format!("127.0.0.1:{admin}"));
    let imported = place.run(
        &["config", "import"],
        &[
            ("IDENTITY_HUB_MODE", "issuer-service"),
            ("IDENTITY_HUB_BIND", &bind),
            ("IDENTITY_HUB_DID_HOST", "hub.example"),
            ("IDENTITY_HUB_STS_CLIENT_SECRET", SECRET),
            ("IDENTITY_HUB_ADMIN_BIND", &admin),
            ("IDENTITY_HUB_ADMIN_TOKEN", TOKEN),
            ("IDENTITY_HUB_ISSUER_CONFIG", &file),
            ("IDENTITY_HUB_TRUSTED_ISSUER_DID", "did:web:typo"),
            ("IDENTITY_HUB_HOLDER_APPROVAL", ""),
            ("RUST_LOG", LOG_ALL),
        ],
    );
    let (said, warned) = (text(&imported.stdout), text(&imported.stderr));
    assert!(imported.status.success(), "{warned}");
    assert!(warned.contains("not settings: IDENTITY_HUB_TRUSTED_ISSUER_DID\n"));
    assert!(said.contains("removed: IDENTITY_HUB_HOLDER_APPROVAL\n"));
    let shown = text(&place.run(&["config", "show"], &[]).stdout);
    assert!(shown.contains("IDENTITY_HUB_DID_HOST=hub.example"));
    let all = [shown, said, warned].concat();
    for secret in [SECRET, TOKEN] {
        assert!(!all.contains(secret), "{all}");
        assert!(!on_disk(&place.0.path().join("config"), secret));
    }

    // Its content is what was kept.
    std::fs::remove_file(&file).unwrap();
    let url = format!("http://{bind}/metadata");
    let _hub = place.start(&url).await;
    let metadata = reqwest::get(url).await.unwrap().text().await.unwrap();
    assert!(metadata.contains("did:web:hub.example:issuer-service"));
    assert!(metadata.contains("OfTheFile"), "{metadata}");
    let participant = format!("http://{admin}/v1alpha/participants/aXNzdWVy");
    let ask = |token| reqwest::Client::new().get(&participant).bearer_auth(token);
    assert_eq!(ask("other").send().await.unwrap().status(), 401);
    assert_eq!(ask(TOKEN).send().await.unwrap().status(), 200);

    // The settings can be changed while it runs, for its next start.
    place.import(&[("IDENTITY_HUB_DID_HOST", "next.example")]);
}

#[cfg(feature = "vault-oxdb")]
#[tokio::test]
async fn the_vault_it_was_told_of_keeps_its_keys() {
    let place = Place::new();
    let at = |name: &str| place.0.path().join(name).to_str().unwrap().to_string();
    common::program::write_key(Path::new(&at("vault.key")));
    let bind = format!("127.0.0.1:{}", free_port().await);
    place.import(&[
        ("IDENTITY_HUB_MODE", "credential-service"),
        ("IDENTITY_HUB_BIND", &bind),
        ("IDENTITY_HUB_STS_CLIENT_SECRET", SECRET),
        ("IDENTITY_HUB_VAULT_PATH", &at("vault")),
        ("IDENTITY_HUB_VAULT_KEY_FILE", &at("vault.key")),
    ]);
    let url = format!("http://{bind}/credential-service/did.json");
    let mut keys = Vec::new();
    for _ in 0..2 {
        let _hub = place.start(&url).await;
        let did: serde_json::Value = reqwest::get(&url).await.unwrap().json().await.unwrap();
        keys.push(did["verificationMethod"].clone());
    }
    assert!(keys[0][0]["publicKeyJwk"].is_object(), "{keys:?}");
    assert_eq!(keys[0], keys[1]);
}

#[cfg(unix)]
#[test]
fn a_secret_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let place = Place::new();
    let mut import = place.command(
        &["config", "import"],
        &[("IDENTITY_HUB_MODE", "issuer-service")],
    );
    let bytes = std::ffi::OsStr::from_bytes(b"\xff\xfe\xfd\xfc");
    let refused = import.env("IDENTITY_HUB_STS_CLIENT_SECRET", bytes).output();
    let refused = refused.unwrap();
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("IDENTITY_HUB_STS_CLIENT_SECRET is not"));
}

/// Neither what it was started with before, nor a variable, is ignored.
#[test]
fn it_does_not_start_on_settings_it_would_ignore() {
    let place = Place::new();
    place.import(&[
        ("IDENTITY_HUB_MODE", "credential-service"),
        ("IDENTITY_HUB_BIND", "127.0.0.1:0"),
        ("IDENTITY_HUB_STS_CLIENT_SECRET", SECRET),
    ]);
    let refused = |args: &[&str], variables: &[(&str, &str)]| {
        let mut command = place.command(args, variables);
        command.stdout(Stdio::null()).stderr(Stdio::piped());
        let mut started = Running(command.spawn().unwrap());
        let ended = (0..200).find_map(|_| {
            std::thread::sleep(Duration::from_millis(50));
            started.0.try_wait().unwrap()
        });
        assert!(!ended.expect("it started").success());
        std::io::read_to_string(started.0.stderr.take().unwrap()).unwrap()
    };
    let said = refused(&[], &[("IDENTITY_HUB_INSECURE_HTTP", "false")]);
    assert!(said.contains("IDENTITY_HUB_INSECURE_HTTP set"), "{said}");
    for args in [&["credential-service"][..], &["--bind", "127.0.0.1:0"]] {
        assert!(refused(args, &[]).contains("IDENTITY_HUB_MODE"));
    }
}

#[cfg(feature = "multi-did")]
#[tokio::test]
async fn it_hosts_the_identities_that_were_set() {
    let place = Place::new();
    let port = free_port().await;
    let bind = format!("127.0.0.1:{port}");
    place.import(&[
        ("IDENTITY_HUB_BIND", &bind),
        ("IDENTITY_HUB_DID_HOST", &bind),
    ]);
    for (name, role) in [
        ("issuer", "issuer-service"),
        ("matrix", "credential-service"),
    ] {
        let role = format!("role={role}");
        let secret = format!("{name}-{SECRET}");
        let set = place.run(
            &["identity", "set", name, &role],
            &[
                ("IDENTITY_HUB_STS_CLIENT_SECRET", &secret),
                ("RUST_LOG", LOG_ALL),
            ],
        );
        let said = [text(&set.stdout), text(&set.stderr)].concat();
        assert!(set.status.success(), "{said}");
        assert!(said.contains(&format!("didPath=/id/{name}")), "{said}");
        assert!(!said.contains(SECRET), "{said}");
    }
    assert!(!on_disk(&place.0.path().join("config"), SECRET));
    let _hub = place
        .start(&format!("http://{bind}/id/matrix/did.json"))
        .await;
    let did = reqwest::get(format!("http://{bind}/id/issuer/did.json")).await;
    let did: serde_json::Value = did.unwrap().json().await.unwrap();
    let expected = format!("did:web:127.0.0.1%3A{port}:id:issuer");
    assert_eq!(did["id"], expected);

    // What stays behind is said.
    let removed = place.run(&["identity", "remove", "matrix"], &[]);
    let said = text(&removed.stdout);
    assert!(said.contains("credentials"), "{said}");
}
