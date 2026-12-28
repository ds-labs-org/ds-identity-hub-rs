//! 2026-10-16 project audit, finding C1 (CRITICAL), pinned against the
//! **real binary**: the client secret of the STS used to default to the DCP
//! TCK's public `tck-secret`. On a hub started without it, anyone could mint STS
//! tokens (and read every stored credential through the Presentation API)
//! or create OID4VCI offers (and get credentials signed by this issuer).
//!
//! Now there are no settings, and so no hub, without an operator secret, and the
//! TCK pair opens nothing on a hub configured with its own.

mod common;

use common::program::{Place, free_port, text};
use serde_json::Value;

const SECRET: &str = "operator-secret-for-this-test";

#[test]
fn there_is_no_hub_without_an_operator_secret() {
    for mode in ["credential-service", "issuer-service"] {
        let place = Place::new();
        for secret in [&[][..], &[("IDENTITY_HUB_STS_CLIENT_SECRET", " ")]] {
            let given = [&[("IDENTITY_HUB_MODE", mode)], secret].concat();
            let refused = place.run(&["config", "import"], &given);
            assert!(!refused.status.success(), "{mode}: no secret needed");
            let said = text(&refused.stderr);
            assert!(said.contains("IDENTITY_HUB_STS_CLIENT_SECRET"), "{said}");
        }
        assert!(!place.run(&[], &[]).status.success(), "{mode} started");
    }
}

#[tokio::test]
async fn the_tck_credentials_open_nothing_on_a_configured_hub() {
    let place = Place::new();
    let bind = format!("127.0.0.1:{}", free_port().await);
    place.import(&[
        ("IDENTITY_HUB_MODE", "issuer-service"),
        ("IDENTITY_HUB_BIND", &bind),
        ("IDENTITY_HUB_STS_CLIENT_SECRET", SECRET),
    ]);
    let base = format!("http://{bind}");
    let _hub = place.start(&format!("{base}/metadata")).await;
    let client = reqwest::Client::new();
    let issuer_did = client
        .get(format!("{base}/metadata"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["issuer"]
        .as_str()
        .expect("issuer DID")
        .to_string();

    let sts = |secret: &'static str| {
        client
            .post(format!("{base}/sts/token"))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", "tck-client"),
                ("client_secret", secret),
                ("audience", issuer_did.as_str()),
            ])
            .send()
    };
    let refused = sts("tck-secret").await.unwrap();
    assert!(
        refused.status().is_client_error(),
        "STS minted a token for the TCK secret: {}",
        refused.status()
    );
    assert!(sts(SECRET).await.unwrap().status().is_success());

    #[cfg(feature = "oid4vci")]
    {
        let offer = |secret: &'static str| {
            client
                .post(format!("{base}/oid4vci/offers"))
                .basic_auth("tck-client", Some(secret))
                .json(&serde_json::json!({}))
                .send()
        };
        assert_eq!(
            offer("tck-secret").await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "an OID4VCI offer was created with the TCK secret"
        );
        assert_eq!(
            offer(SECRET).await.unwrap().status(),
            reqwest::StatusCode::CREATED
        );
    }
}
