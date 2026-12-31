//! `identity-hub`: see `cli`, and `../../../README.md`.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    identity_hub_http::cli::run(identity_hub_http::cli::Program {
        name: "identity-hub",
        version: env!("CARGO_PKG_VERSION"),
        routes: axum::Router::new(),
    })
    .await
}
