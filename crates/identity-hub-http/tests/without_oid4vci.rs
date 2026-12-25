//! Built without the `oid4vci` feature, the hub speaks DCP only.
#![cfg(not(feature = "oid4vci"))]

use identity_hub_http::config::{Config, Mode};
use reqwest::StatusCode;

#[tokio::test]
async fn the_hub_has_no_oid4vci_endpoint() {
    for (mode, dcp) in [
        (Mode::IssuerService, "/metadata"),
        (Mode::CredentialService, "/presentations/query"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Config::for_test(mode, addr, addr.to_string());
        let (_, router) = identity_hub_http::build(config);
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let http = reqwest::Client::new();
        for path in [
            "/.well-known/openid-credential-issuer",
            "/.well-known/oauth-authorization-server",
            "/oid4vci/offers",
            "/oid4vci/offers/some-id",
            "/oid4vci/token",
            "/oid4vci/nonce",
            "/oid4vci/credential",
            "/oid4vci/wallet/offers",
            "/oid4vci/wallet/credential_offer",
        ] {
            let url = format!("http://{addr}{path}");
            for request in [http.get(&url), http.post(&url)] {
                let status = request.send().await.unwrap().status();
                assert_eq!(status, StatusCode::NOT_FOUND, "{mode:?} {path}");
            }
        }
        let dcp = http.get(format!("http://{addr}{dcp}")).send().await;
        assert_ne!(dcp.unwrap().status(), StatusCode::NOT_FOUND, "{mode:?}");
    }
}
