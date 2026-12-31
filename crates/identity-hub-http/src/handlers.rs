use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Form;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use dcp_core::{now_secs, service_endpoint_url, sign_jws};
#[cfg(feature = "vc11")]
use identity_hub_core::credential::VC11_CONTEXT;
use identity_hub_core::credential::{CredentialFormat, JwtCredential, VC2_CONTEXT};
use identity_hub_core::jws::sign_jws_with_header;
use identity_hub_core::messages::{
    CredentialContainer, CredentialMessage, CredentialObject, CredentialOfferMessage,
    CredentialRequestMessage, CredentialStatus, IssuerMetadata, PresentationQueryMessage,
    PresentationResponseMessage,
};
use identity_hub_core::records::Table;
use identity_hub_core::store::StoredCredentialBatch;
use identity_hub_core::sts::{self, StsTokenRequest};

use crate::auth::{AuthError, verify_bearer_token, verify_nested_access_token};
use crate::config::{HolderApproval, Mode};
#[cfg(feature = "vc11")]
use crate::issuer::STATUS_LIST_CONTEXT;
use crate::issuer::{
    CredentialDefinition, CredentialRecordStatus, Holder, HolderRegistry, HolderStatus,
    IssuanceProcess, IssuedCredential, IssuerError, MAX_ACCESS_TOKEN_BYTES, MAX_HOLDER_PID_BYTES,
    MAX_PENDING_PROCESSES, MAX_PENDING_PROCESSES_PER_HOLDER, MAX_REQUEST_CREDENTIALS, ProcessState,
    status_list_path,
};
use crate::persistence::Changes;
use crate::registry_trust::{check_issuer, registry_configured};
use crate::state::AppState;
use crate::validation::{
    CLOCK_SKEW_SECS, ValidationError, check_credential_claims, check_known_holder_pid, is_disowned,
    validate_offer_credentials, validate_status, verify_credential_proofs,
};

/// The endpoints of one service, under `Config::endpoint_path`, and its DID document. The routers of
/// several can be merged.
pub fn router(state: Arc<AppState>) -> Router {
    let mut router = Router::new().route("/sts/token", post(sts_token));

    router = match state.mode() {
        Mode::CredentialService => router
            .route("/presentations/query", post(presentation_query))
            .route("/credentials", post(storage_write))
            .route("/offers", post(credential_offer)),
        Mode::IssuerService => {
            router = router
                .route("/credentials", post(credential_request))
                .route("/requests/{id}", get(request_status))
                .route("/metadata", get(issuer_metadata));
            for &format in CredentialFormat::ALL {
                router = router.route(
                    status_list_path(format),
                    get(move |State(state)| status_list(state, format)),
                );
            }
            router
        }
    };
    // OID4VCI runs side by side with DCP on the same process: the Issuer
    // Service is also an OID4VCI Credential Issuer, the Credential Service
    // also an OID4VCI Wallet - see `crate::oid4vci`.
    #[cfg(feature = "oid4vci")]
    {
        router = router.merge(crate::oid4vci::routes(&state.config));
    }

    if !state.config.endpoint_path.is_empty() {
        router = Router::new().nest(&state.config.endpoint_path, router);
    }
    #[cfg(feature = "oid4vci")]
    {
        router = router.merge(crate::oid4vci::well_known_routes(&state.config));
    }
    router
        .route(&state.identity.did_document_path(), get(did_document))
        .with_state(state)
}

fn bearer_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
}

/// The verified caller's DID (`iss` of its Self-Issued ID Token).
fn caller(claims: &serde_json::Value) -> &str {
    claims
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

/// The issuer a JWT-format credential container's payload claims (its
/// signature is checked by `verify_credential_proofs`).
fn credential_issuer(
    container: &identity_hub_core::messages::CredentialContainer,
) -> Option<String> {
    let jws = container.payload.as_str()?;
    let (_, _, payload) = dcp_core::decode_jws_unverified(jws).ok()?;
    let issuer = JwtCredential::read(&payload).ok()?.issuer().ok()?;
    Some(issuer.to_string())
}

fn auth_error_response(err: AuthError) -> Response {
    tracing::warn!(error = %err, "rejecting request: bearer token validation failed");
    (StatusCode::UNAUTHORIZED, err.to_string()).into_response()
}

fn validation_error_response(err: ValidationError) -> Response {
    tracing::warn!(error = %err, "rejecting request: message content validation failed");
    (StatusCode::BAD_REQUEST, err.to_string()).into_response()
}

// ---- DID hosting ----

/// `GET /<did path>/did.json` - resolvable per the `did:web` method for
/// this process's own identity (`did.holder`/`did.issuer`).
async fn did_document(State(state): State<Arc<AppState>>) -> Json<Value> {
    let service_type = match state.mode() {
        Mode::CredentialService => "CredentialService",
        Mode::IssuerService => "IssuerService",
    };
    let base_url = state.base_url();
    Json(
        state
            .identity
            .did_document(&[(service_type, base_url.as_str())]),
    )
}

// ---- Secure Token Service ----

#[derive(Debug, Deserialize)]
struct StsFormBody {
    grant_type: String,
    client_id: String,
    client_secret: String,
    audience: String,
    #[serde(default)]
    bearer_access_scope: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

/// `POST /sts/token` - a minimal OAuth2 `client_credentials`-grant-shaped
/// endpoint per `specifications/identity-trust-sts-api.yaml`. See
/// `identity_hub_core::sts` for what identity mints the returned token.
async fn sts_token(State(state): State<Arc<AppState>>, Form(body): Form<StsFormBody>) -> Response {
    let result = sts::issue_token(
        &state.sts_config,
        &state.identity,
        StsTokenRequest {
            grant_type: body.grant_type,
            client_id: body.client_id,
            client_secret: body.client_secret,
            audience: body.audience,
            bearer_access_scope: body.bearer_access_scope,
            token: body.token,
        },
    );
    match result {
        Ok(response) => Json(response).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_client", "error_description": err.to_string()})),
        )
            .into_response(),
    }
}

// ---- Verifiable Presentation Protocol: Resolution API ----

/// `POST /presentations/query`. See
/// `verifiable.presentation.protocol.md#resolution-api`.
async fn presentation_query(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(message): Json<PresentationQueryMessage>,
) -> Response {
    let claims = match verify_bearer_token(
        &state.http,
        bearer_header(&headers),
        state.identity.own_did(),
        state.config.insecure_http,
        &state.seen_jti,
        &state.outbound,
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => return auth_error_response(err),
    };
    // The querying party's own DID (`iss` == `sub` on a valid Self-Issued ID
    // Token, checked by `verify_bearer_token`'s signature/DID-resolution
    // step) - the returned Verifiable Presentation must be addressed back to
    // it (see `build_presentation`).
    let caller_did = claims
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let has_scope = !message.scope.is_empty();
    // A `presentationDefinition` must be a non-empty, valid object per the
    // spec ("OPTIONAL: presentationDefinition: a non-empty, valid
    // Presentation Definition") - `null` or `{}` is a malformed request
    // (400), not "a definition this bootstrap doesn't support" (501).
    let has_definition =
        matches!(&message.presentation_definition, Some(Value::Object(map)) if !map.is_empty());
    let has_malformed_definition = message.presentation_definition.is_some() && !has_definition;
    if has_malformed_definition {
        return (
            StatusCode::BAD_REQUEST,
            "presentationDefinition must be a non-empty object",
        )
            .into_response();
    }
    if has_scope && has_definition {
        return (
            StatusCode::BAD_REQUEST,
            "PresentationQueryMessage must not set both scope and presentationDefinition",
        )
            .into_response();
    }
    if has_definition {
        // Real per the spec: "An implementation MAY support the
        // presentationDefinition parameter. If it does not, it MUST return
        // 501 Not Implemented." - this bootstrap doesn't (see
        // ../../ARCHITECTURE.md).
        return StatusCode::NOT_IMPLEMENTED.into_response();
    }
    if !has_scope {
        return (
            StatusCode::BAD_REQUEST,
            "PresentationQueryMessage must set a non-empty scope or a presentationDefinition",
        )
            .into_response();
    }

    let requested_types = state.scope_matcher.credential_types(&message.scope);
    let allowed_types = match granted_credential_types(&state, &claims, caller_did).await {
        Ok(allowed) => allowed,
        // A nested `token` claim was present but failed authentication or
        // authorization (undecodable, unverifiable, expired, not bound back
        // to this caller, or not issued by a party authoritative over this
        // service's credentials) - reject the whole request outright,
        // closing `cs_04_03_03_idTokenInvalidIssuerSub`/
        // `cs_05_04_invalidTokenNotAuthorized`. See
        // `granted_credential_types`/`auth::verify_nested_access_token`'s
        // own doc comments.
        Err(err) => return auth_error_response(err),
    };
    // Deny by default (2026-09-20 security audit, Finding 1, CRITICAL):
    // `allowed_types` is exactly what the caller's own nested access token
    // proves it was granted - empty when there is no nested token at all,
    // or when the token carries no `scope` claim. A caller that requests
    // more than it was granted, or requests anything with no grant to show
    // for it, only ever receives the intersection - silently filtered, not
    // rejected outright, per the real TCK's own `verifyCredentials`
    // (asserts a 2xx response, not a 4xx). See `granted_credential_types`'s
    // doc comment for exactly what is and isn't checked about that token.
    // This closes `cs_05_04_01_02_invalidScopeEscalationRequest` as before,
    // and now also the read-authorization bypass a missing grant used to be
    // (a bare outer envelope used to fall through to `requested_types`
    // unfiltered - the weakest possible request outranking a real one).
    let effective_types: Vec<String> = requested_types
        .into_iter()
        .filter(|t| allowed_types.contains(t))
        .collect();
    let matched = presentable(state.store.credentials_of_types(&effective_types));
    let presentations = matched
        .iter()
        .map(|(format, credentials)| build_presentation(&state, caller_did, *format, credentials))
        .collect();

    Json(PresentationResponseMessage::new(presentations)).into_response()
}

/// The credential types the caller's own nested `token` claim actually
/// grants - see `presentation_query`'s own doc comment for how the result
/// is used.
///
/// A missing grant means *no* access, not unrestricted access (2026-09-20
/// security audit, Finding 1, CRITICAL - the previous `Option`-returning
/// contract's `None` meant "no restriction", which let a caller bypass
/// every scope check simply by omitting the `token` claim; deny-by-default
/// replaces it, and there is no longer a "no restriction" case to fall
/// into by mistake):
///
/// - `Ok(types)`, empty: either there is no nested `token` claim at all, or
///   one is present, genuinely authenticated *and* authoritative (see
///   below), but its `scope` claim is absent - either way, nothing is
///   granted.
/// - `Ok(types)`, non-empty: a nested token is present and was genuinely
///   authenticated and authorized by `auth::verify_nested_access_token`
///   (signature verified against its own resolved `did:web` issuer, issued
///   by this participant itself - the only issuer this bootstrap
///   recognizes as authoritative over its own credentials, not merely
///   self-consistent - not expired, and bound back to `outer_sub` via its
///   own `sub` claim) - `types` is whatever its `scope` claim actually
///   grants.
/// - `Err(_)`: a nested token is present but failed authentication or
///   authorization - `presentation_query` must reject the whole request
///   outright, closing `cs_04_03_03_idTokenInvalidIssuerSub` (a nested
///   token minted for/bound to a *different* party - a confused-deputy
///   forward), `cs_05_04_invalidTokenNotAuthorized` (a nested token that
///   isn't even a real JWS), and the 2026-09-20 audit's Finding 2
///   (CRITICAL - a token an arbitrary, non-authoritative `did:web` party
///   minted and self-signed for itself) - see
///   `auth::verify_nested_access_token`'s own doc comment.
async fn granted_credential_types(
    state: &AppState,
    claims: &Value,
    outer_sub: &str,
) -> Result<Vec<String>, AuthError> {
    let Some(nested_token) = claims.get("token").and_then(Value::as_str) else {
        return Ok(Vec::new());
    };
    let nested_payload = verify_nested_access_token(nested_token, outer_sub, &state.identity)?;
    let granted_scope = nested_payload
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("");
    let granted_scopes = identity_hub_core::scope::split_scope_string(granted_scope);
    Ok(state.scope_matcher.credential_types(&granted_scopes))
}

/// The JWT credentials to present, by format: DCP requires a presentation to
/// hold credentials of one data model only. Leaves out what a verifier must
/// refuse anyway (2026-10-16 project audit, E2): a credential outside its
/// validity period, one already included (stored twice), and one that is not
/// of a supported format.
fn presentable(credentials: Vec<CredentialContainer>) -> BTreeMap<CredentialFormat, Vec<String>> {
    let now = now_secs();
    let mut seen = std::collections::HashSet::new();
    let mut presentable = BTreeMap::<_, Vec<String>>::new();
    for container in credentials {
        let Some(jws) = container.payload.as_str() else {
            continue;
        };
        let Ok((_, _, payload)) = dcp_core::decode_jws_unverified(jws) else {
            continue;
        };
        let Ok(credential) = JwtCredential::read(&payload) else {
            continue;
        };
        if credential.is_valid_at(now, CLOCK_SKEW_SECS) && seen.insert(jws.to_string()) {
            presentable
                .entry(credential.format)
                .or_default()
                .push(jws.to_string());
        }
    }
    presentable
}

/// The presentation of `credentials`, all of them of `format`.
fn build_presentation(
    state: &AppState,
    audience: &str,
    format: CredentialFormat,
    credentials: &[String],
) -> String {
    let now = now_secs();
    let own_did = state.identity.own_did();
    let signed = |mut payload: Value| {
        payload["iss"] = json!(own_did);
        payload["sub"] = json!(own_did);
        payload["aud"] = json!(audience);
        payload["iat"] = json!(now);
        payload["exp"] = json!(now + 300);
        payload["jti"] = json!(Uuid::new_v4().to_string());
        sign_typed(state, format, "vp+jwt", &payload)
    };
    match format {
        #[cfg(feature = "vc11")]
        CredentialFormat::Vc11Jwt => signed(json!({
            "vp": {
                "@context": [VC11_CONTEXT],
                "type": ["VerifiablePresentation"],
                "holder": own_did,
                "verifiableCredential": credentials,
            },
        })),
        CredentialFormat::Vc20Jose => {
            let enveloped: Vec<Value> = credentials
                .iter()
                .map(|jws| {
                    json!({
                        "@context": VC2_CONTEXT,
                        "id": format!("data:application/vc+jwt,{jws}"),
                        "type": "EnvelopedVerifiableCredential",
                    })
                })
                .collect();
            // The JWT is the presentation, as VC-JOSE-COSE says and the DCP
            // TCK expects. EDC sends an `EnvelopedVerifiablePresentation`
            // around it by default, and accepts both since 1.0.
            signed(json!({
                "@context": [VC2_CONTEXT],
                "type": ["VerifiablePresentation"],
                "holder": own_did,
                "verifiableCredential": enveloped,
            }))
        }
    }
}

/// Signs `payload` with this service's key. VC-JOSE-COSE says a VC 2.0 JWT
/// has a `typ`, here `media_type`; VC 1.1 does not.
fn sign_typed(
    state: &AppState,
    format: CredentialFormat,
    media_type: &str,
    payload: &Value,
) -> String {
    let mut header = json!({"kid": state.identity.own_key_id()});
    match format {
        #[cfg(feature = "vc11")]
        CredentialFormat::Vc11Jwt => {}
        CredentialFormat::Vc20Jose => header["typ"] = json!(media_type),
    }
    sign_jws_with_header(header, payload, &state.identity.key_pair)
}

// ---- Credential Issuance Protocol: Storage API ----

/// `POST /credentials` on a Credential Service. See
/// `credential.issuance.protocol.md#storage-api`.
///
/// Requires a valid Self-Issued ID Token addressed to this service, exactly
/// like the Presentation API (`presentation_query`) and the Issuer
/// Service's Credential Request API (`credential_request`) already do -
/// see `crate::auth::verify_bearer_token`, which all three now share.
/// Confirmed empirically (not assumed) that the real `dcp-tck`'s own
/// Credential-Service setup phase carries exactly such a token on every one
/// of its legitimate Storage API calls - see `../../ARCHITECTURE.md`'s
/// "What's simplified or stubbed" for how this was checked. `iss == sub`,
/// `nbf`, `iat`, `capabilityInvocation`, and `jti` replay are all real
/// checks now too. On top of that envelope validation, the caller's `iss`
/// must also be on `state.config.trusted_issuer_dids`
/// (`crate::auth::check_trusted_issuer`), or, with a trusted issuers
/// registry configured, trusted by it for every delivered credential type
/// (`crate::registry_trust`) - a genuinely valid, correctly
/// self-signed token from an unrelated but otherwise-legitimate DID is
/// still not this service's issuer, and (2026-09-20 fix, HIGH) an *empty*
/// `trusted_issuer_dids` now denies every caller rather than none, so a
/// deployment must opt a real issuer in with `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` before
/// this endpoint accepts anything. The nested `token` claim's own
/// signature/binding is not checked here - see the same section for
/// exactly what remains and why.
///
/// Once the token envelope and issuer are both trusted, the message *body*
/// itself is validated too (`crate::validation`, added 2026-09-20): `status`
/// must be a recognized value, `holderPid` must be one this service was
/// configured to expect (`Config::known_holder_pids`), every JWT-format
/// embedded credential's own proof must genuinely verify, and (2026-10-16
/// audit, E2) each credential must come from a trusted issuer (the registry
/// for its type when one is configured, else the static list), be bound to
/// this service's own DID and be inside its validity window
/// (`validation::check_credential_claims`) - see `crate::validation`'s
/// module doc comment for exactly what each closes.
async fn storage_write(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(message): Json<CredentialMessage>,
) -> Response {
    let claims = match verify_bearer_token(
        &state.http,
        bearer_header(&headers),
        state.identity.own_did(),
        state.config.insecure_http,
        &state.seen_jti,
        &state.outbound,
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => return auth_error_response(err),
    };
    let delivered_types: Vec<String> = message
        .credentials
        .iter()
        .map(|c| c.credential_type.clone())
        .collect();
    if let Err(err) = check_issuer(&state, caller(&claims), &delivered_types).await {
        return auth_error_response(err);
    }
    if let Err(err) = validate_status(&message.status) {
        return validation_error_response(err);
    }
    if let Err(err) = check_known_holder_pid(&message.holder_pid, &state.config.known_holder_pids) {
        return validation_error_response(err);
    }
    let issuers = match verify_credential_proofs(
        &state.http,
        &message.credentials,
        state.config.insecure_http,
        &state.outbound,
    )
    .await
    {
        Ok(issuers) => issuers,
        Err(err) => return validation_error_response(err),
    };
    // With a registry, each credential's own issuer must be trusted for its
    // type too, not only the caller delivering it: the registry says who
    // may issue what. Without one, `check_credential_claims` holds each
    // credential's issuer to the static list.
    let registry = registry_configured(&state);
    if registry {
        for container in &message.credentials {
            let Some(vc_issuer) = credential_issuer(container) else {
                return auth_error_response(AuthError::UntrustedIssuer(String::new()));
            };
            let types = [container.credential_type.clone()];
            if let Err(err) = check_issuer(&state, &vc_issuer, &types).await {
                return auth_error_response(err);
            }
        }
    }
    if let Err(err) = check_credential_claims(
        &message.credentials,
        state.identity.own_did(),
        (!registry).then_some(state.config.trusted_issuer_dids.as_slice()),
        now_secs(),
    ) {
        return validation_error_response(err);
    }
    let batch = StoredCredentialBatch {
        issuer_pid: message.issuer_pid,
        holder_pid: Some(message.holder_pid),
        status: message.status,
        rejection_reason: message.rejection_reason,
        credentials: message.credentials,
    };
    let is_dead = |held: &CredentialContainer| is_disowned(held, &issuers);
    if let Err(err) = state.store.store_and_forget(batch, is_dead) {
        tracing::error!(error = %err, "a credential received could not be saved");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::OK.into_response()
}

// ---- Credential Issuance Protocol: Credential Offer API ----

/// `POST /offers` on a Credential Service. See
/// `credential.issuance.protocol.md#credential-offer-api`. This bootstrap
/// records the offer as a real, queryable RDF record in the same
/// Contreforts-backed graph the Storage API uses (see
/// `identity_hub_graph::CredentialGraph::add_offer` and
/// `../../ARCHITECTURE.md`, "Provenance: Contreforts") but does not yet
/// trigger a holder-driven follow-up request - see `../../ARCHITECTURE.md`.
/// Requires a valid Self-Issued ID Token addressed to this service, the
/// same way `storage_write` does now (see that handler's doc comment,
/// including the trusted-issuer allow-list check). The offer's own
/// `credentials` array is validated too (`crate::validation::validate_offer_credentials`,
/// added 2026-09-20): it must be non-empty, and any *sparse* (id-only)
/// entry must resolve against the offering issuer's own real Issuer
/// Metadata API catalog.
async fn credential_offer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(message): Json<CredentialOfferMessage>,
) -> Response {
    let claims = match verify_bearer_token(
        &state.http,
        bearer_header(&headers),
        state.identity.own_did(),
        state.config.insecure_http,
        &state.seen_jti,
        &state.outbound,
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => return auth_error_response(err),
    };
    let offered_types: Vec<String> = message
        .credentials
        .iter()
        .filter_map(|c| c.credential_type.clone())
        .collect();
    if let Err(err) = check_issuer(&state, caller(&claims), &offered_types).await {
        return auth_error_response(err);
    }
    if let Err(err) = validate_offer_credentials(
        &state.http,
        &message.issuer,
        &message.credentials,
        state.config.insecure_http,
        &state.outbound,
    )
    .await
    {
        return validation_error_response(err);
    }
    let offer_id = state
        .store
        .graph()
        .add_offer(identity_hub_graph::NewAcceptedOffer {
            issuer: message.issuer.clone(),
            credentials: message
                .credentials
                .iter()
                .map(|c| identity_hub_graph::OfferedCredential {
                    id: c.id.clone(),
                    credential_type: c.credential_type.clone(),
                })
                .collect(),
        })
        .expect("accepted-offer insert into RDF store");
    tracing::info!(issuer = %message.issuer, count = message.credentials.len(), offer_id = %offer_id, "received credential offer, recorded as RDF");
    StatusCode::OK.into_response()
}

// ---- Credential Issuance Protocol: Issuer Service ----

/// `POST /credentials` on an Issuer Service (the Credential Request API).
/// See `credential.issuance.protocol.md#credential-request-api`.
///
/// On top of the token checks, the request is governed by the Issuer Admin
/// API's state (`crate::issuer`, contract section 1):
/// - every `credentials[].id` must name a definition in the catalog (`400`);
/// - the caller's DID is looked up in the holder registry: a `rejected`
///   holder is refused `403` with no process created; an unknown DID gets a
///   holder record, `approved` or `pending` per `IDENTITY_HUB_HOLDER_APPROVAL`, or
///   `503` if the registry is full;
/// - the issuance process starts `APPROVED` (delivery spawned now) for an
///   approved holder, `SUBMITTED` (waits for the operator) otherwise.
///
/// With the default `IDENTITY_HUB_HOLDER_APPROVAL=auto` every first-time caller is
/// approved on the spot, which is exactly the pre-catalog behaviour the DCP
/// TCK was run against.
async fn credential_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(message): Json<CredentialRequestMessage>,
) -> Response {
    let claims = match verify_bearer_token(
        &state.http,
        bearer_header(&headers),
        state.identity.own_did(),
        state.config.insecure_http,
        &state.seen_jti,
        &state.outbound,
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => return auth_error_response(err),
    };
    let holder_did = match claims.get("sub").and_then(Value::as_str) {
        Some(did) => did.to_string(),
        None => return (StatusCode::BAD_REQUEST, "token has no sub claim").into_response(),
    };
    let delivery_bearer = claims
        .get("token")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    // Both are saved with the process.
    let too_long = |what: &str, max: usize| {
        let why = format!("{what} must be at most {max} bytes");
        (StatusCode::BAD_REQUEST, why).into_response()
    };
    if message.holder_pid.len() > MAX_HOLDER_PID_BYTES {
        return too_long("holderPid", MAX_HOLDER_PID_BYTES);
    }
    if delivery_bearer.as_ref().map_or(0, String::len) > MAX_ACCESS_TOKEN_BYTES {
        return too_long("the token claim", MAX_ACCESS_TOKEN_BYTES);
    }

    // Deduplicated, first occurrence first: asking twice for the same
    // definition in one request yields one credential, not two.
    let mut requested_ids: Vec<String> = Vec::new();
    for credential in &message.credentials {
        if !requested_ids.contains(&credential.id) {
            requested_ids.push(credential.id.clone());
            if requested_ids.len() > MAX_REQUEST_CREDENTIALS {
                break;
            }
        }
    }

    let now = now_secs();
    let process_id = Uuid::new_v4().to_string();
    // Lock order: definitions -> holders -> requests (see `crate::issuer`).
    // All three are held together so a concurrent definition delete or
    // holder approval can never miss this process.
    let deliver_now = {
        let definitions = state.definitions.lock().expect("definitions lock poisoned");
        if requested_ids.is_empty() {
            return (StatusCode::BAD_REQUEST, "credentials must not be empty").into_response();
        }
        if requested_ids.len() > MAX_REQUEST_CREDENTIALS {
            return (
                StatusCode::BAD_REQUEST,
                format!("at most {MAX_REQUEST_CREDENTIALS} distinct credential ids per request"),
            )
                .into_response();
        }
        if let Some(unknown) = requested_ids
            .iter()
            .find(|id| definitions.get(id).is_none())
        {
            return (
                StatusCode::BAD_REQUEST,
                format!("unknown credential id: '{unknown}'"),
            )
                .into_response();
        }
        let mut holders = state.holders.lock().expect("holders lock poisoned");
        let holder = match holders.by_did(&holder_did) {
            Some(holder) => holder.clone(),
            None => {
                let status = match state.config.holder_approval {
                    HolderApproval::Auto => HolderStatus::Approved,
                    HolderApproval::Manual => HolderStatus::Pending,
                };
                let new_holder = Holder {
                    holder_id: Uuid::new_v4().to_string(),
                    did: holder_did.clone(),
                    name: None,
                    properties: Default::default(),
                    status,
                    created_at: now,
                };
                match holders.insert(new_holder, &state.records) {
                    Ok(holder) => holder,
                    Err(err) => {
                        tracing::warn!(%err, "refusing credential request");
                        return refusal(&err, "holder registry is full").into_response();
                    }
                }
            }
        };
        let process_state = match holder.status {
            HolderStatus::Rejected => {
                return (
                    StatusCode::FORBIDDEN,
                    "holder has been rejected by this issuer",
                )
                    .into_response();
            }
            HolderStatus::Pending => ProcessState::Submitted,
            HolderStatus::Approved => ProcessState::Approved,
        };
        let mut requests = state.requests.lock().expect("requests lock poisoned");
        if process_state == ProcessState::Submitted {
            // SUBMITTED processes are never evicted, so they are capped on
            // their own: per holder, so one pending party cannot crowd out
            // the others, and in total.
            let (mine, all) = requests.pending_counts(&holder.holder_id);
            if mine >= MAX_PENDING_PROCESSES_PER_HOLDER || all >= MAX_PENDING_PROCESSES {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many credential requests awaiting approval",
                )
                    .into_response();
            }
        }
        let inserted = requests.insert(
            IssuanceProcess {
                id: process_id.clone(),
                state: process_state,
                holder_id: holder.holder_id,
                holder_did,
                holder_pid: message.holder_pid.clone(),
                credential_definitions: requested_ids,
                error_detail: None,
                created_at: now,
                state_timestamp: now,
                delivery_bearer,
                delivery_started: false,
            },
            &state.records,
        );
        if let Err(err) = inserted {
            return refusal(&err, "too many credential requests in flight").into_response();
        }
        process_state == ProcessState::Approved
    };

    if deliver_now {
        spawn_delivery(state.clone(), process_id.clone());
    }

    let mut response = StatusCode::CREATED.into_response();
    response.headers_mut().insert(
        header::LOCATION,
        format!("{}/requests/{process_id}", state.config.endpoint_path)
            .parse()
            .expect("request id is a valid header value"),
    );
    response
}

/// The answer to a request for a credential that the issuer's state has no
/// room for (`full` says where), or that can't be saved.
pub(crate) fn refusal(err: &IssuerError, full: &'static str) -> (StatusCode, &'static str) {
    match err {
        IssuerError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "the issuer can't save its state",
        ),
        _ => (StatusCode::SERVICE_UNAVAILABLE, full),
    }
}

/// Starts the deliveries that were approved before a restart and had not
/// begun.
pub(crate) fn resume_deliveries(state: &Arc<AppState>) {
    let approved: Vec<String> = {
        let requests = state.requests.lock().expect("requests lock poisoned");
        let approved = requests
            .iter()
            .filter(|p| p.state == ProcessState::Approved && !p.delivery_started);
        approved.map(|p| p.id.clone()).collect()
    };
    for process_id in approved {
        spawn_delivery(state.clone(), process_id);
    }
}

/// Starts the asynchronous delivery of an `APPROVED` issuance process - from
/// the Credential Request API for an already-approved holder, or from the
/// admin API's holder approval for every process that was waiting on it.
pub(crate) fn spawn_delivery(state: Arc<AppState>, process_id: String) {
    tokio::spawn(async move {
        deliver_issued_credential(state, process_id).await;
    });
}

/// What a delivery needs from its process record, copied out so no lock is
/// held across the network calls.
struct DeliveryJob {
    process_id: String,
    holder_id: String,
    holder_pid: String,
    holder_did: String,
    delivery_bearer: Option<String>,
    definitions: Vec<CredentialDefinition>,
}

/// Why a delivery is not known to have succeeded.
enum DeliveryError {
    /// The credentials were not sent.
    Failed(String),
    /// They may have been: the holder may have them, whatever it answered.
    Unconfirmed(String),
}

impl From<String> for DeliveryError {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

impl From<&str> for DeliveryError {
    fn from(why: &str) -> Self {
        Self::Failed(why.to_string())
    }
}

/// The holder to deliver to, unless it was rejected since its request was
/// approved.
fn approved_holder<'a>(holders: &'a HolderRegistry, id: &str) -> Result<&'a Holder, &'static str> {
    match holders.get(id) {
        Some(holder) if holder.status == HolderStatus::Approved => Ok(holder),
        Some(_) => Err("the holder is no longer approved"),
        None => Err("the holder's record no longer exists"),
    }
}

/// The asynchronous half of the Credential Request API: resolves the
/// holder's own `did:web` document to find its `CredentialService`
/// endpoint, mints a self-issued token addressed to it, signs one real VC
/// per requested credential definition, and delivers them via the Storage
/// API - see `credential.issuance.protocol.md`, step 7 of the Issuance
/// Flow. Each VC gets an issued-credential entry before it is sent, so that
/// it can be revoked whatever happens next. Success confirms them and moves the
/// process to `DELIVERED`; any failure moves it to `ERRORED` with the reason
/// in `errorDetail`, and deletes them if the VCs were not sent.
async fn deliver_issued_credential(state: Arc<AppState>, process_id: String) {
    // Caps how many delivery tasks are doing outbound network I/O at once
    // (`AppState::delivery_semaphore`, `state::MAX_IN_FLIGHT_DELIVERIES`) -
    // acquired here, inside the spawned task, never on the request path, so
    // the Credential Request API's own `201 Created` response (and the
    // admin API's approve response) is never delayed or refused by this.
    // See `../../ARCHITECTURE.md`, "What's simplified or stubbed"
    // (2026-09-20 independent security audit, MEDIUM).
    let _permit = state
        .delivery_semaphore
        .acquire()
        .await
        .expect("delivery_semaphore is never closed");

    // Claim the process: only one still APPROVED (not rejected while it
    // queued on the semaphore) is delivered. Once claimed a rejection no
    // longer touches it: the delivery itself checks the holder's status.
    let process = {
        let mut requests = state.requests.lock().expect("requests lock poisoned");
        match requests.get_mut(&process_id) {
            Some(process)
                if process.state == ProcessState::Approved && !process.delivery_started =>
            {
                process.delivery_started = true;
                process.clone()
            }
            _ => return,
        }
    };
    let definitions: Result<Vec<CredentialDefinition>, String> = {
        let catalog = state.definitions.lock().expect("definitions lock poisoned");
        process
            .credential_definitions
            .iter()
            .map(|id| {
                catalog
                    .get(id)
                    .cloned()
                    .ok_or_else(|| format!("credential definition '{id}' no longer exists"))
            })
            .collect()
    };
    let mut recorded = Vec::new();
    let outcome = match definitions {
        Ok(definitions) => {
            let job = DeliveryJob {
                process_id: process.id.clone(),
                holder_id: process.holder_id.clone(),
                holder_pid: process.holder_pid.clone(),
                holder_did: process.holder_did.clone(),
                delivery_bearer: process.delivery_bearer.clone(),
                definitions,
            };
            try_deliver_issued_credential(&state, &mut recorded, job).await
        }
        Err(err) => Err(err.into()),
    };
    if let Err(DeliveryError::Failed(err) | DeliveryError::Unconfirmed(err)) = &outcome {
        tracing::warn!(process_id, error = %err, "failed to deliver issued credential");
    }

    // Lock order: requests -> issued (see `crate::issuer`).
    let mut requests = state.requests.lock().expect("requests lock poisoned");
    let mut issued = state.issued.lock().expect("issued lock poisoned");
    let mut changes = Changes::default();
    let mut confirmed = Vec::new();
    let mut deleted = Vec::new();
    for record in recorded.iter().filter_map(|id| issued.get(id)) {
        match &outcome {
            Ok(()) => confirmed.push(IssuedCredential {
                delivery_confirmed: true,
                ..record.clone()
            }),
            // Revoked meanwhile: the operator's decision stays.
            Err(DeliveryError::Failed(_)) if record.status == CredentialRecordStatus::Active => {
                deleted.push(record.id.clone());
            }
            Err(_) => {}
        }
    }
    changes = confirmed.iter().fold(changes, Changes::credential);
    for id in &deleted {
        changes = changes.delete(Table::Credentials, id);
    }
    let (process_state, error_detail) = match outcome {
        Ok(()) => (ProcessState::Delivered, None),
        Err(DeliveryError::Failed(err)) => (ProcessState::Errored, Some(err)),
        Err(DeliveryError::Unconfirmed(err)) => (
            ProcessState::Errored,
            Some(format!(
                "{err}: the holder may have the credential, which can be revoked"
            )),
        ),
    };
    let process = requests.get(&process_id).cloned().map(|mut process| {
        process.transition(process_state, now_secs());
        process.error_detail = error_detail;
        process
    });
    changes = process.iter().fold(changes, Changes::process);
    // The delivery ended as it did, saved or not. If not, the next start finds
    // it interrupted, with the credentials still recorded.
    let _ = state.records.save(changes);
    for record in confirmed {
        issued.replace(record);
    }
    issued.remove(&deleted);
    if let Some(process) = process {
        requests.replace(process);
    }
}

/// `recorded` receives the ids of the credentials recorded, for the caller to
/// confirm or delete.
async fn try_deliver_issued_credential(
    state: &AppState,
    recorded: &mut Vec<String>,
    job: DeliveryJob,
) -> Result<(), DeliveryError> {
    let holder_did = job.holder_did.as_str();
    // What each credential will say, before anything is sent: a holder gets
    // all it asked for or nothing.
    let subjects: Vec<Map<String, Value>> = {
        let holders = state.holders.lock().expect("holders lock poisoned");
        let holder = approved_holder(&holders, &job.holder_id)?;
        job.definitions
            .iter()
            .map(|definition| {
                let attestations = &state.config.issuer.attestations;
                attestations.subject_claims(definition, holder)
            })
            .collect::<Result<_, String>>()?
    };
    // 2026-09-20 independent security audit, Finding 5 (HIGH): the holder's
    // own DID is a value this service was itself asked to resolve as part
    // of the Credential Request flow, but resolving it is still an
    // outbound request to a destination the caller ultimately named -
    // checked before `resolve_did`, mirroring `auth::verify_bearer_token`.
    state
        .outbound
        .check_did(holder_did, state.config.insecure_http)
        .map_err(|e| e.to_string())?;
    let holder_doc =
        dcp_core::resolve_did(&state.http, holder_did, state.config.insecure_http).await?;
    let endpoint = service_endpoint_url(&holder_doc, "CredentialService")?;
    // The delivery destination itself is a string lifted verbatim out of
    // the requester's own DID document - never validated before this fix
    // (2026-09-20 audit, Finding 5). Checked before the POST below.
    state
        .outbound
        .check_url(&endpoint)
        .map_err(|e| e.to_string())?;

    // Signed and recorded in one step. The index of a credential that can't be
    // recorded is freed: nobody has seen it. The holders stay locked (lock
    // order: holders -> issued) so that a rejection comes either before, and
    // nothing is sent, or after, and finds the credentials to revoke.
    let containers = {
        let holders = state.holders.lock().expect("holders lock poisoned");
        approved_holder(&holders, &job.holder_id)?;
        let mut issued = state.issued.lock().expect("issued lock poisoned");
        let mut containers = Vec::with_capacity(job.definitions.len());
        let mut records: Vec<IssuedCredential> = Vec::with_capacity(job.definitions.len());
        let mut error = None;
        for (definition, subject) in job.definitions.iter().zip(subjects) {
            let Some(index) = issued.status_list.allocate() else {
                error = Some(
                    "the revocation status list is exhausted; no further credentials can be issued"
                        .to_string(),
                );
                break;
            };
            let minted = mint_credential(state, definition, holder_did, subject, index);
            containers.push(CredentialContainer {
                credential_type: definition.credential_type.clone(),
                payload: json!(minted.jws),
                format: definition.profile.to_string(),
            });
            records.push(IssuedCredential {
                id: minted.id,
                credential_type: definition.credential_type.clone(),
                credential_definition_id: definition.id.clone(),
                holder_id: job.holder_id.clone(),
                holder_did: holder_did.to_string(),
                issuance_process_id: job.process_id.clone(),
                format: definition.format,
                issued_at: minted.issued_at,
                expires_at: minted.expires_at,
                key_id: state.identity.own_key_id().to_string(),
                status: CredentialRecordStatus::Active,
                status_list_index: index,
                delivery_confirmed: false,
            });
        }
        let changes = records.iter().fold(Changes::default(), Changes::credential);
        let error = error.or_else(|| state.records.save(changes).err().map(|e| e.to_string()));
        if let Some(error) = error {
            for record in records {
                issued.status_list.release(record.status_list_index);
            }
            return Err(error.into());
        }
        for record in records {
            recorded.push(record.id.clone());
            issued.insert(record);
        }
        containers
    };

    let message = CredentialMessage {
        context: vec![identity_hub_core::messages::DCP_CONTEXT.to_string()],
        message_type: "CredentialMessage".to_string(),
        issuer_pid: job.process_id.clone(),
        holder_pid: job.holder_pid.clone(),
        status: "ISSUED".to_string(),
        credentials: containers,
        rejection_reason: None,
    };

    // Per credential.issuance.protocol.md, step 7: "The Credential Issuer
    // authenticates by adding a Self-Issued ID Token of their own to the
    // CredentialMessage [request]. If present in the client's initial
    // Self-Issued ID Token, the access token MUST be contained in the
    // Credential Issuer's Self-Issued ID Token `token` claim."
    let now = now_secs();
    let mut si_payload = json!({
        "iss": state.identity.own_did(),
        "sub": state.identity.own_did(),
        "aud": holder_did,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": Uuid::new_v4().to_string(),
    });
    if let Some(token) = job.delivery_bearer {
        si_payload["token"] = json!(token);
    }
    let si_token = sign_jws(
        &si_payload,
        &state.identity.key_pair.signing_key(),
        state.identity.own_key_id(),
    );

    let response = state
        .http_no_redirects
        .post(format!("{endpoint}/credentials"))
        .bearer_auth(si_token)
        .json(&message)
        .send()
        .await
        .map_err(|e| {
            // Never sent. Otherwise the request may have arrived.
            if e.is_connect() || e.is_builder() {
                DeliveryError::Failed(e.to_string())
            } else {
                DeliveryError::Unconfirmed(e.to_string())
            }
        })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    // Even a refusal: it can come from a proxy, or after the credentials were
    // stored.
    Err(DeliveryError::Unconfirmed(format!(
        "Storage API returned HTTP {status}"
    )))
}

/// A freshly signed credential and the facts its record needs.
pub(crate) struct MintedCredential {
    pub id: String,
    pub jws: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// The public URL of this issuer's revocation list for `format`.
fn status_list_url(state: &AppState, format: CredentialFormat) -> String {
    format!("{}{}", state.base_url(), status_list_path(format))
}

/// Signs `definition` as a JWT credential of its format, bound to
/// `holder_did` and valid for the definition's `validity`. Shared by both
/// issuance protocols this hub speaks - DCP's asynchronous delivery
/// (`try_deliver_issued_credential`) and OID4VCI's Credential Endpoint
/// (`crate::oid4vci`) - so a holder gets the same credential whichever
/// protocol it asked through.
///
/// `subject` is what the credential says about the holder besides its `id`
/// (`crate::issuer_config::Attestations::subject_claims`).
///
/// `status_index` is its bit in the revocation list. Both protocols record an
/// issued-credential entry the admin API can revoke (OID4VCI since the
/// 2026-10-16 audit, E1: see `oid4vci::record_and_mint`).
pub(crate) fn mint_credential(
    state: &AppState,
    definition: &CredentialDefinition,
    holder_did: &str,
    mut subject: Map<String, Value>,
    status_index: usize,
) -> MintedCredential {
    let format = definition.format;
    let issuer = state.identity.own_did();
    let issued_at = now_secs();
    let expires_at = issued_at + definition.validity;
    let id = format!("urn:uuid:{}", Uuid::new_v4());
    subject.insert("id".to_string(), json!(holder_did));
    let (data_model, status_type) = match format {
        #[cfg(feature = "vc11")]
        CredentialFormat::Vc11Jwt => (
            vec![VC11_CONTEXT, STATUS_LIST_CONTEXT],
            "StatusList2021Entry",
        ),
        CredentialFormat::Vc20Jose => (vec![VC2_CONTEXT], "BitstringStatusListEntry"),
    };
    let mut context: Vec<&str> = data_model;
    context.extend(definition.additional_context.iter().map(String::as_str));
    let list_url = status_list_url(state, format);
    let mut vc = json!({
        "@context": context,
        "id": id,
        "type": ["VerifiableCredential", definition.credential_type],
        "issuer": issuer,
        "credentialSubject": subject,
        "credentialStatus": {
            "id": format!("{list_url}#{status_index}"),
            "type": status_type,
            "statusPurpose": "revocation",
            "statusListIndex": status_index.to_string(),
            "statusListCredential": list_url,
        },
    });
    let payload = match format {
        // The dates are `nbf` and `exp`, as VC 1.1's JWT encoding maps them,
        // and the `vc` object repeats both for verifiers that read it alone
        // (2026-11-01 audit, M3: VC 1.1 requires an `issuanceDate`).
        #[cfg(feature = "vc11")]
        CredentialFormat::Vc11Jwt => {
            vc["issuanceDate"] = json!(xsd_date_time(issued_at));
            vc["expirationDate"] = json!(xsd_date_time(expires_at));
            json!({
                "iss": issuer,
                "sub": holder_did,
                "vc": vc,
                "iat": issued_at,
                "nbf": issued_at,
                "exp": expires_at,
                "jti": id,
            })
        }
        CredentialFormat::Vc20Jose => {
            vc["validFrom"] = json!(xsd_date_time(issued_at));
            vc["validUntil"] = json!(xsd_date_time(expires_at));
            vc["iss"] = json!(issuer);
            vc["iat"] = json!(issued_at);
            vc["exp"] = json!(expires_at);
            vc
        }
    };
    MintedCredential {
        id,
        jws: sign_typed(state, format, "vc+jwt", &payload),
        issued_at,
        expires_at,
    }
}

/// `secs` (Unix time) as an RFC 3339 UTC date-time to the second, the
/// `xsd:dateTime` form of credential dates. A date past chrono's range (a
/// definition `validity` of more than 260,000 years) is clamped to its end.
fn xsd_date_time(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `GET /requests/<id>` (Credential Request Status API). See
/// `credential.issuance.protocol.md#credential-request-status-api`. The
/// issuance process state is mapped onto DCP's three statuses by
/// `ProcessState::dcp_status`.
async fn request_status(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match state
        .requests
        .lock()
        .expect("requests lock poisoned")
        .get(&id)
    {
        Some(record) => Json(CredentialStatus::new(
            record.id.clone(),
            record.holder_pid.clone(),
            record.state.dcp_status(),
        ))
        .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// One catalog entry as a DCP `CredentialObject`.
pub(crate) fn credential_object(definition: &CredentialDefinition) -> CredentialObject {
    CredentialObject {
        context: None,
        id: definition.id.clone(),
        object_type: "CredentialObject".to_string(),
        credential_type: Some(definition.credential_type.clone()),
        binding_methods: Some(vec!["did:web".to_string()]),
        credential_schema: None,
        profile: Some(definition.profile.to_string()),
        issuance_policy: None,
        offer_reason: None,
    }
}

/// `GET /metadata` (Issuer Metadata API). See
/// `credential.issuance.protocol.md#issuer-metadata-api`. Lists the whole
/// credential catalog, in catalog order.
async fn issuer_metadata(State(state): State<Arc<AppState>>) -> Json<IssuerMetadata> {
    let supported = state
        .definitions
        .lock()
        .expect("definitions lock poisoned")
        .all()
        .iter()
        .map(credential_object)
        .collect();
    Json(IssuerMetadata::new(
        state.identity.own_did().to_string(),
        supported,
    ))
}

/// How long a VC 2.0 status list is valid; signed anew after half of it.
const STATUS_LIST_VALIDITY_SECS: u64 = 24 * 3600;

/// This issuer's revocation list for credentials of `format`, as a JWT signed
/// with the issuer's own key (`application/vc+jwt`): a
/// `BitstringStatusListCredential` or, for VC 1.1, a
/// `StatusList2021Credential`. Public and unauthenticated by design -
/// verifiers dereference `statusListCredential` - so the signed JWT is cached
/// until the next revocation changes a bit.
async fn status_list(state: Arc<AppState>, format: CredentialFormat) -> Response {
    let now = now_secs();
    let mut issued = state.issued.lock().expect("issued lock poisoned");
    let cached = issued.status_list.cached.get(&format);
    let jwt = match cached.filter(|(_, until)| now < *until) {
        Some((jwt, _)) => jwt.clone(),
        None => {
            let list_url = status_list_url(&state, format);
            let issuer = state.identity.own_did();
            let list = |context: Value, list_type: &str| {
                json!({
                    "@context": context,
                    "id": list_url,
                    "type": ["VerifiableCredential", format!("{list_type}Credential")],
                    "issuer": issuer,
                    "credentialSubject": {
                        "id": format!("{list_url}#list"),
                        "type": list_type,
                        "statusPurpose": "revocation",
                        "encodedList": issued.status_list.encoded(format),
                    },
                })
            };
            let (payload, serve_until) = match format {
                #[cfg(feature = "vc11")]
                CredentialFormat::Vc11Jwt => (
                    json!({
                        "iss": issuer,
                        "sub": list_url,
                        "iat": now,
                        "nbf": now,
                        "vc": list(json!([VC11_CONTEXT, STATUS_LIST_CONTEXT]), "StatusList2021"),
                    }),
                    u64::MAX,
                ),
                CredentialFormat::Vc20Jose => {
                    let expires_at = now + STATUS_LIST_VALIDITY_SECS;
                    let mut list = list(json!([VC2_CONTEXT]), "BitstringStatusList");
                    list["validFrom"] = json!(xsd_date_time(now));
                    list["validUntil"] = json!(xsd_date_time(expires_at));
                    list["iss"] = json!(issuer);
                    list["iat"] = json!(now);
                    list["exp"] = json!(expires_at);
                    (list, now + STATUS_LIST_VALIDITY_SECS / 2)
                }
            };
            let jwt = sign_typed(&state, format, "vc+jwt", &payload);
            issued
                .status_list
                .cached
                .insert(format, (jwt.clone(), serve_until));
            jwt
        }
    };
    ([(header::CONTENT_TYPE, "application/vc+jwt")], jwt).into_response()
}
