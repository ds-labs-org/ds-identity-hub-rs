# Architecture

**Status:** Bootstrap, working end to end against the real TCK, now at full
measured conformance on the Credential Service scope this project targets
(see "DCP TCK conformance snapshot" below). Not yet integrated with a live
dataspace control plane, a real key-management/HSM backend, or a persistent
store.
**Date:** 2026-09-20 (thirteen changes today: real per-request authorization
added to the Storage API and Credential Offer API; then `verify_bearer_token`
gained `iss == sub`, `nbf`, `capabilityInvocation`, and `jti`-replay checks;
then the Presentation API gained scope-escalation enforcement against the
caller's own nested access-token grant; then, separately from TCK
conformance, the Storage API's credential store and the Credential Offer
API's accepted-offer record were rebuilt on a Contreforts-backed semantic
RDF graph — see "Provenance: Contreforts"; then `verify_bearer_token`
additionally rejects an `iat` (issued-at) claim in the future; then the
Storage API and Credential Offer API gained a trusted-issuer allow-list
check (`Config::trusted_issuer_dids`); then the Storage API and Credential
Offer API gained real message-content/business-logic validation (required
`CredentialMessage` fields, a `status` allow-list, a known-`holderPid`
allow-list, genuine embedded-credential proof verification, and offer
`credentials`-array/catalog checks — see `identity_hub_http::validation`);
then the Presentation API's nested `token` claim (the actual
Verifiable-Presentation access token a caller forwards) gained genuine
authentication — signature verification against its own resolved `did:web`
issuer plus a binding check back to the outer envelope's own caller — closing
the DCP TCK's own last two documented gaps and reaching full, real 54/54
conformance; then, later the same day, an independent security audit of the
now-54/54 codebase found three real, TCK-invisible gaps in the model behind
that same nested-token check — a missing grant read as "no restriction"
rather than "no access" (CRITICAL), an authenticity check with no
accompanying authority check (CRITICAL), and this hub's own STS minting
nested tokens its own verifier could never accept (MEDIUM) — all three
fixed the same day; then, a tenth change, the same audit's remaining
outbound-request findings were fixed too: every outbound HTTP request this
process makes (DID resolution, issued-credential delivery, offer-catalog
metadata fetches) is now confined to an explicit, deny-by-default host
allow-list derived from this service's own configuration
(`identity_hub_http::outbound::OutboundPolicy`), and the shared `reqwest`
client now carries a connect and total request timeout where before it had
neither; then, an eleventh change the same day, the same audit's remaining
HIGH finding on the Storage API was fixed: `Config::trusted_issuer_dids`
shipping empty meant "no restriction" rather than "trust nobody", so a bare
`cargo run -- credential-service` accepted a `CredentialMessage` from any
party that could host a `did:web` document, and separately,
`validation::verify_credential_proofs` skipped proof verification entirely
for any credential `format` not containing `"jwt"` (including an empty
string), storing it unverified — combined, an open-write Storage API plus a
format-bypass signing oracle, since `handlers::build_presentation` later
copies a stored credential's payload verbatim into a Verifiable
Presentation signed with this service's own key. Both halves are now fixed:
`auth::check_trusted_issuer` denies every issuer when the allow-list is
empty (the TCK's own `dataspacetck.did.issuer` opt-in is unaffected — it
was never empty), and `verify_credential_proofs` rejects any format it
cannot verify outright instead of skipping it, while keeping both of the
real TCK's own JWT format labels (`VC1_0_JWT`, `vc11-sl2021/jwt`, read out
of `/app/tck-runtime.jar`, not guessed) accepted; then, a twelfth change the
same day, the same audit's remaining MEDIUM finding was fixed: three
attacker-reachable structures — `AppState::seen_jti`, `AppState::requests`,
and the credential graph's accepted batches/offers
(`CredentialGraph::add_batch`/`add_offer`) — grew for the lifetime of the
process with nothing capping, expiring, or evicting them, so one
counterparty allowed to call at all (even one refused on every single
request, for `seen_jti`) could grow this process's memory without limit.
All three now have a fixed, generous ceiling
(`identity_hub_http::state::MAX_SEEN_JTI` = 4096,
`MAX_TRACKED_REQUESTS` = 2048, `identity_hub_graph::MAX_CREDENTIAL_BATCHES`
= 2048, `MAX_ACCEPTED_OFFERS` = 2048) with oldest-first eviction, orders of
magnitude above anything a real DCP exchange or the full TCK run produces;
then, a thirteenth change the same day, the same audit's remaining MEDIUM
finding was fixed: `CommonArgs::insecure_http` was a bare `bool` clap field
(`ArgAction::SetTrue`), so no command line could ever reach
`insecure_http == false` — the binary had no way to do HTTPS `did:web`
resolution at all, regardless of operator intent. Now
`#[arg(long, action = clap::ArgAction::Set, default_value_t = true)]`, so
`--insecure-http false` (or `--insecure-http=false`) works identically for
both subcommands, while a bare invocation with no scheme flag still
defaults to `insecure_http == true` unchanged; see "What's simplified or
stubbed" and "DCP TCK conformance snapshot" below
— 36 -> 22 -> 12 -> 11 -> 9 -> 8 -> 2 -> **0** real TCK failures across the
first eight changes, each TDD'd and re-measured, not assumed, and 54/54
reconfirmed unchanged after the ninth, tenth, eleventh, twelfth, and
thirteenth)

This file records the scope and design decisions behind this project's
bootstrap, why each was made, and an honest accounting of what actually
works versus what's stubbed or out of scope — a submodule-local
architecture record, following the same pattern
`ds-sql-dps-rs/ARCHITECTURE.md` and `ds-catalog-broker-rs`'s own docs use
across the `ds42.org` study's sibling product repos.

## What this project is

`ds-identity-hub-rs` is a from-scratch Rust implementation of a **DCP
Identity Hub** for the ds42.org dataspace study's "authority" membership
role: a **Credential Service** implementing the
[Decentralized Claims Protocol (DCP)](https://eclipse-dataspace-dcp.github.io/decentralized-claims-protocol/)'s
two sub-protocols — the **Verifiable Presentation Protocol (VPP)**, which
defines how a party stores and presents Verifiable Credentials, and the
**Credential Issuance Protocol (CIP)**, which defines how Verifiable
Credentials are requested, offered, and delivered — plus a minimal
**Issuer Service** implementing CIP only. It is the Rust-native counterpart
to `vendor/identity-hub` (the vendored Eclipse EDC IdentityHub Java
reference tracked in the `dataspace` repo per ADR-0008), the same way
`ds-catalog-broker-rs` is a from-scratch Rust counterpart to Eclipse EDC's
Federated Catalog module.

DCP's own specification defines four roles relevant here:

- **Credential Service** — stores a holder's Verifiable Credentials and
  answers Presentation API (VPP) queries from a Verifier; also the target
  of the Storage API (CIP) and Credential Offer API (CIP).
- **Issuer Service** — issues Verifiable Credentials on request (Credential
  Request API, CIP) and delivers them asynchronously via the target
  Credential Service's Storage API.
- **Verifier** — queries a Credential Service's Presentation API to obtain
  Verifiable Presentations. Not implemented by this project (out of scope —
  see "What's out of scope").
- **Secure Token Service (STS)** — mints Self-Issued ID Tokens. This
  bootstrap implements one minimal, in-memory STS per process, alongside
  whichever of the two roles above that process is playing.

The conformance suite this project is checked against is the real, official
[Eclipse Dataspace TCK for DCP](https://github.com/eclipse-dataspacetck/dcp-tck)
(`eclipsedataspacetck/dcp-tck-runtime` Docker image), which tests three
possible systems under test with different obligations:

| SUT | VPP | CIP |
|---|---|---|
| Credential Service | yes | yes |
| Issuer Service | no | yes |
| Verifier | yes | no |

This project's Credential Service mode is tested against the TCK's
`*.presentation.cs` and `*.issuance.cs` packages (both VPP and CIP
obligations); its Issuer Service mode is implemented but **not yet run
against the TCK's own `*.issuance.issuer` package** — see "What's out of
scope".

## Provenance: `ds-dcp-core-rs`

`identity-hub-core` depends on
[`ds-dcp-core-rs`](https://github.com/ds-labs-org/ds-dcp-core-rs) (pinned
by `rev`, not a floating branch — see `Cargo.toml`'s
`[workspace.dependencies]`) for role-agnostic DCP primitives: compact JWS
(ES256) signing/verification, `did:web` resolution, and the base
`PresentationQueryMessage`/`PresentationResponseMessage` shapes. That crate
was itself extracted from `ds-catalog-broker-rs`'s own `dcp-core` crate
(history preserved via `git subtree split`), where it served a DSP
crawler's **holder** role presenting credentials to a gated Catalog
Service. This project is `ds-dcp-core-rs`'s second real consumer, using the
exact same primitives from the **Credential Service/Issuer Service** side
of the same protocol instead of the holder side — the reason the crate was
made role-agnostic and pulled out of `ds-catalog-broker-rs` in the first
place.

**Why this project defines its own message types instead of relying on
`ds-dcp-core-rs` for everything** (`identity-hub-core/src/messages.rs`):
that crate's own `PresentationQueryMessage` is serialize-only (built for a
*client* to send, not a server to receive) and its
`PresentationResponseMessage` omits the DCP-spec-required `@context`/`type`
envelope fields — acceptable for `ds-catalog-broker-rs`'s own use (a
crawler that only ever sends the former and loosely parses the latter) but
not spec-conformant for a server whose output the real TCK schema-validates
byte-for-byte. `identity-hub-core::messages` defines the full VPP/CIP
message vocabulary field-for-field against the DCP specification's own
JSON schemas and examples (cross-checked against
`eclipse-dataspace-dcp/decentralized-claims-protocol`'s
`artifacts/src/main/resources/{presentation,issuance}/`, not guessed).

Similarly, `identity-hub-core::identity::ServiceIdentity` builds its own DID
documents rather than reusing `ds-dcp-core-rs::DcpKeyPair::did_document`,
because the latter omitted the `authentication`/`assertionMethod`/
`capabilityInvocation` verification-relationship arrays the DCP spec (and
the real TCK's `TestFixtures.assertVerificationRelationship`) requires — see
that module's doc comment for the full argument.

**2026-09-20 update:** `ds-dcp-core-rs` was bumped to commit `931c6719`
(from `d55b62d7`), which fixes exactly that gap — `DcpKeyPair::did_document`
now emits real `authentication`/`assertionMethod`/`capabilityInvocation`
arrays, backed by a genuine test
(`did_document_carries_verification_relationships`). This was re-evaluated
as a candidate to delete `ServiceIdentity`'s own hand-rolled
`did_document` and delegate to the upstream one, but it is **not** a clean,
equivalent swap, so the duplication stays:

- `DcpKeyPair::did_document`'s `@context` is just
  `["https://www.w3.org/ns/did/v1"]` — it never picked up the DCP JSON-LD
  context (`https://w3id.org/dspace-dcp/v1.0/dcp.jsonld`) that
  `ServiceIdentity::did_document` includes (`DID_CONTEXT`), which the DCP
  spec's own examples carry for a document with a
  `CredentialService`/`IssuerService` entry.
- `DcpKeyPair::did_document`'s `service` entries omit the `id` field
  (`ServiceIdentity::did_document` emits `"id": "<did>#<type>"` per entry);
  upstream's own consumer (`HolderIdentity` in `ds-catalog-broker-rs`'s
  lineage) never needed one, but this project's shape does.
- The signature also differs (`&[(String, String)]` vs. this crate's
  `&[(&str, &str)]`), a minor friction on top of the two shape gaps above.

Swapping in the upstream function as-is would silently drop the DCP
JSON-LD context and the per-service `id` from every DID document this
project serves — exactly the kind of TCK-scoped shape this bootstrap has
been careful to get byte-for-byte right (see "Why this project defines its
own message types" above for the same reasoning applied to messages
instead of DID documents). Since nothing here indicates the TCK's own
18-passing baseline currently depends on either field, this was not
re-verified against a live TCK run purely to prove a negative; the
existing `dcp_tck` conformance run (unchanged by this dependency bump —
see the snapshot below) is the standing evidence this hand-rolled path
still works. `ServiceIdentity::did_document` therefore stays as its own,
DCP-shape-complete implementation; only the verification-relationship
*values* it computes now agree with what upstream independently computes,
which is what made the fix worth pulling in at all — the two
implementations converging on the same `authentication`/`assertionMethod`/
`capabilityInvocation` values is itself evidence upstream's fix is
correct, cross-checked from a second, independent implementation.

**2026-09-20, second update (same day):** `ds-dcp-core-rs` was bumped again,
to commit `78ef8d0e` (from `931c6719`), to close a gap the *first* bump left
half-finished: `DcpKeyPair::did_document` had started emitting a real
`capabilityInvocation` array, but the `DidDocument` struct a *resolver*
deserializes an HTTP-fetched document into had no field for it at all — the
array was write-only, produced by every DID document this crate (and
`ServiceIdentity::did_document`, which independently emits the same shape)
builds, but never read back by anything resolving one. This is exactly what
this repo's own `verify_bearer_token` needed to implement the
`capabilityInvocation` check below (`base.protocol.md`'s "Validating
Self-Issued ID Tokens", step 3): given a caller's resolved DID document,
check that the key named by the JWS `kid` header is actually listed under
that document's `capabilityInvocation`, not merely present in
`verificationMethod`. Backfilled with a real, TDD'd fix upstream (RED:
confirmed a compile error referencing an unknown field before adding it) —
see `ds-dcp-core-rs`'s own commit for the three new tests. `#[serde(default)]`
on the new field keeps it backward compatible with any DID document that
omits it (DID Core treats the array as optional).

**2027-01-02:** `ds-dcp-core-rs` was bumped to `5a6cf32`, and
`trusted-issuers-core` to the commit that uses it, for `p256` 0.14: 0.13 uses
`crypto-bigint` 0.5, whose operations on secret numbers do not always take the
same time (RUSTSEC-2026-0387). The keys already stored and the signatures are
the same as before.

## Provenance: Contreforts

**2026-09-20:** the Storage API's credential store and the Credential
Offer API's accepted-offer record were rebuilt on
[Contreforts](https://github.com/contreforts-ai) — the same
SHACL-declared, SPARQL-addressable semantic configuration graph
`ds-sql-dps-rs` already vendors and wires up (see that project's own
`ARCHITECTURE.md`, "Contreforts coupling"), following its precedent
closely rather than inventing a new pattern for this project.

**What was reused, and what was minted fresh — same split
`ds-sql-dps-rs` made, for the same reason:** Contreforts' public org
(github.com/contreforts-ai) is an ERP/business-data-sync and RAG toolkit —
there is no DCP, VC, or Dataspace Protocol vocabulary anywhere in its
public code, and `ContrefortsConnector` (`pull`/`push`/`get`/
`fetch_content`, plus a Turtle `declaration_ttl()` self-description
validated by SHACL) is a generic adapter trait designed for wrapping a
business SaaS system, not a dataspace participant. What genuinely
transfers is the *pattern*: a physically separate, SHACL-declared,
SPARQL-addressable graph, reachable through a uniform connector interface,
isolated from anything else the process holds. This project reuses only
that interface/declaration *mechanism* — it mints its own entity kinds
(`ds-identity-hub-rs:stored-credential-batch`,
`ds-identity-hub-rs:accepted-offer`, in `crates/identity-hub-contreforts`)
and its own namespace (`https://ds42.org/ontologies/ds-identity-hub-rs#`,
`crates/identity-hub-contreforts/src/declaration.ttl`) rather than forcing
itself into Contreforts' business vocabulary, exactly as
`ds-sql-dps-rs/contreforts-connector` does for its own `data-offer` kind.

**Vendoring:** `vendor/contreforts-core` is a git submodule pinned to
commit `95a4940` (`95a49404a60024a5b432b17f7a7c299a3dac9c3f`, `develop`
branch HEAD at the time of vendoring) — no tag is published upstream, the
same situation `ds-sql-dps-rs` documented for the same submodule, and
(not a coincidence) the exact same commit that project already pinned:
both projects vendor the identical upstream snapshot, which is what makes
the two connectors directly comparable. It is a workspace member (root
`Cargo.toml`'s `members`) alongside this project's own crates, inheriting
`version`/`edition` via `.workspace = true` — that crate's own manifest
expects a superproject to supply these, per its own comment.

**RDF schema: what maps to real Verifiable Credentials vocabulary, and
what stays project-specific, and why:**

- `crates/identity-hub-graph` decomposes each accepted `CredentialMessage`
  batch into a `ds:CredentialBatch` node carrying the correlation/status
  fields that are wire fields of the Credential Issuance Protocol itself
  (`issuerPid`, `holderPid`, `status`, `rejectionReason`) — there is no
  W3C Verifiable Credentials term for "the DCP-level status of a delivery
  attempt", so these stay in this project's own `ds:` namespace
  (`https://ds42.org/ontologies/ds-identity-hub-rs#`), the same way
  `ds-sql-dps-rs/config-graph` keeps its own `ds:filePath`/`ds:order`
  alongside real DCAT/ODRL terms.
- Each stored `CredentialContainer` becomes a real
  `vc:VerifiableCredential` node (`https://www.w3.org/2018/credentials#`)
  — a genuine, correct use of the real vocabulary term, since that is
  exactly what the container holds. `credentialType`/`format`/`payload`
  stay in `ds:`, deliberately: this store never decodes or verifies the
  credential payload itself (an opaque JWS string for `format: "jwt"`, a
  JSON-LD document for others), so there is no decomposed `vc:issuer`/
  `vc:credentialSubject` to extract without parsing (and likely
  half-verifying) claims a storage layer has no business interpreting — see
  "Message-content/business-logic validation..." above: proof verification
  happens one layer up, in `identity_hub_http::validation`, *before* a
  batch ever reaches this store, so the store itself stays exactly this
  unopinionated. `payload` is stored as the literal
  JSON serialization of the original `serde_json::Value`, so it round-trips
  losslessly regardless of shape.
- An accepted `CredentialOfferMessage` becomes a
  `ds:AcceptedCredentialOffer` node. Its `issuer` field, unlike a
  container's un-decomposed payload, *is* a plain, already-decomposed
  string identifying the offering party — a genuine fit for the real
  `vc:issuer` term, used here instead of a `ds:` predicate. Each offered
  `CredentialObject` reference becomes a small child node recording its
  catalog id (`ds:credentialId`) and, when present, its credential type
  (`ds:credentialType`).
- `ds:order` (an explicit integer on every batch/offer node and every
  child credential/offered-credential node) exists for the same reason
  `ds-sql-dps-rs/config-graph`'s own `ds:order` does: a `credentials`
  array is an *ordered* JSON array, but plain RDF triples for a
  multi-valued property carry no order at all — see
  `crates/identity-hub-graph/src/vocab.rs`'s doc comment.
- Every batch/credential/offer *attribute* is stored as a plain RDF
  literal, never a minted IRI, because (unlike `config-graph`'s
  operator-configured `dataset_id`) the credential-type strings flowing
  through this store can be attacker-influenced — see
  `crates/identity-hub-graph/src/store.rs`'s module doc comment for the
  full reasoning and how `credentials_of_types` avoids building a SPARQL
  query from untrusted input.

**Not a durability upgrade** (since 2026-12-25 the vault saves the credentials,
see "Persistent received credentials"): `CredentialGraph::open_in_memory()` opens a
store with no on-disk backing, exactly mirroring
`ds-sql-dps-rs/config-graph::ConfigGraph::open_in_memory`'s own doc
comment ("there is no on-disk persistence requirement this small a config
warrants yet"). See "No durable storage, but real semantic structure now"
above for the full accounting of what changed and what didn't.

**What's unverified**, same caveat `ds-sql-dps-rs` recorded for its own
connector: how a connector actually gets wired into a *running*
Contreforts product is handled by `contreforts-product`, which is
private. `crates/identity-hub-http/src/main.rs` calls
`CredentialGraphConnector::pull(STORED_CREDENTIAL_KIND, ...)` once at
startup (Credential Service mode only) to prove the round trip compiles
and returns real data over the exact graph the Storage API writes into,
but nothing here has been run against an actual Contreforts deployment.

**Tests:** `crates/identity-hub-graph/src/store.rs`'s unit tests exercise
the SPARQL round trip directly (store a batch, query it back by type,
confirm a `REJECTED`-status batch's credential is excluded — mirroring
the original `CredentialStore` unit test's own scenario byte for
byte), plus batch/offer field round-tripping, ordering, and arbitrary JSON
payload shapes. `crates/identity-hub-contreforts/tests/declaration_validates.rs`
checks `declaration.ttl` against Contreforts' own real SHACL meta-shapes,
identically to `ds-sql-dps-rs/contreforts-connector`'s own test. The
pre-existing `identity-hub-core::store` unit test and every
`identity-hub-http` HTTP-layer test
(`storage_offer_auth.rs`/`si_token_validation.rs`/
`presentation_scope_enforcement.rs`) and the real DCP TCK conformance test
(`dcp_tck.rs`) all pass unmodified against the new graph-backed store —
see "DCP TCK conformance snapshot" below, which is unchanged by this work
(same 43/54, same 11 failing test names).

## What's implemented (real, not stubbed)

- **`did:web` hosting**, for both a process's own Credential-Service/
  Issuer-Service identity and a second, synthetic identity used only by
  the embedded STS (see "The STS-party identity" below) — real ES256
  P-256 keys, real DID documents with correct verification-relationship
  arrays, genuinely resolvable over HTTP (`GET /<segment>/did.json`).
- **The Storage API** (`POST /credentials` on a Credential Service) — a
  real accept-and-store path: parses a `CredentialMessage`, stores every
  credential container as real RDF triples in `CredentialStore`
  (in memory, Contreforts-backed as of 2026-09-20 - see "Provenance:
  Contreforts" - and saved in the vault if there is one, see "Persistent
  received credentials"). **Requires a valid Self-Issued ID Token**
  addressed to this service (`identity_hub_http::auth::verify_bearer_token`
  — the same function the Presentation API and the Issuer Service's
  Credential Request API already used), as of 2026-09-20 — see "What's
  simplified or stubbed" for exactly what that check does and does not
  cover.
- **The Presentation API's scope-based flow** (`POST
  /presentations/query`) — genuinely validates the incoming Self-Issued ID
  Token (JWS signature verified against the caller's resolved `did:web`
  document, audience checked against this service's own DID, expiry
  checked), rejects a request with both `scope` and `presentationDefinition`
  set or neither, returns `501 Not Implemented` for a well-formed
  `presentationDefinition` (unsupported, not silently ignored) and `400`
  for a malformed one, extracts the requested credential type(s) from
  `scope` via the DCP `org.eclipse.dspace.dcp.vc.type` scope alias (the
  same default regex the real TCK itself uses), **narrows that down to
  what the caller's own nested access token actually grants, with the
  nested token itself now genuinely authenticated** (scope-narrowing added
  2026-09-20; signature verification and confused-deputy binding added
  later the same day — see "What's simplified or stubbed" for the full
  history of both changes), looks up matching stored credentials, and
  returns a real, correctly-audienced, ES256-signed Verifiable Presentation
  wrapping them. Verified genuinely working against the real TCK — see
  "DCP TCK conformance snapshot".
- **The Credential Offer API** (`POST /offers` on a Credential Service) —
  accepts a `CredentialOfferMessage` and records it as a real, queryable
  RDF record (`identity_hub_graph::CredentialGraph::add_offer`, as of
  2026-09-20 - see "Provenance: Contreforts"); does not yet trigger a
  holder-driven follow-up credential request (see "What's out of scope").
  **Requires a valid Self-Issued ID Token** addressed to this service, the
  same way the Storage API now does (see above and "What's simplified or
  stubbed").
- **The Credential Request API and asynchronous delivery** (`POST
  /credentials` on an Issuer Service) — validates the incoming Self-Issued
  ID Token, checks the requested credential id(s) against the credential
  catalog (see "Issuer Admin API" below), applies the holder approval
  policy, responds `201
  Created` with a `Location` header, and — asynchronously, matching the
  spec's own described flow — resolves the requesting holder's `did:web`
  document, mints a real signed Verifiable Credential, and delivers it via
  a real HTTP `POST` to that holder's Storage API, authenticating with a
  fresh Self-Issued ID Token of its own (forwarding the client's original
  `token` claim per the spec, when present).
- **The Credential Request Status API** (`GET /requests/<id>`) and
  **Issuer Metadata API** (`GET /metadata`) on an Issuer Service — real,
  reflecting the in-memory issuance-process state and credential catalog.
- **The Issuer Admin API and StatusList2021 revocation** (2026-10-14) — see
  "Issuer Admin API" below.
- **The embedded STS** (`POST /sts/token`) — a real OAuth2
  `client_credentials`-grant-shaped endpoint (one hardcoded client
  id/secret pair) that mints a genuinely ES256-signed Self-Issued ID Token,
  including the nested `token` (access-token) claim when
  `bearer_access_scope` is requested, per `base.protocol.md`.

### Whose tokens the STS issues

**2026-12-24.** The participant's own: the STS signs with the same DID and
key as the Credential Service. Its client is another component of that
participant, typically its control plane, which then needs no key. Until this
date it signed as a second, synthetic `sts-party` identity, whose tokens no
verifier could match with the credentials; sections below that mention it are
the record of that time.

This is what EDC 1.0.0 does, read at the `v1.0.0` tags:

| | EDC |
|---|---|
| A verifier refuses a token whose issuer is not the holder of the presentation | Connector, `DcpIdentityService.java:176`, `215-226` |
| The control plane has a token URL, a client id and a secret, no key | Connector, `StsRemoteClientExtension.java:37-42` |
| The Identity Hub writes the participant's DID as `iss` and `sub` | IdentityHub, `StsClientTokenGeneratorServiceImpl.java:56-59` |
| Access token: `iss` = `aud` = the participant, `sub` = who may present it | IdentityHub, `EmbeddedSecureTokenService.java:113-128`, checked in `SelfIssuedTokenVerifierImpl.java:116-139` |
| `token` parameter: another participant's access token, passed on | IdentityHub, `StsClientTokenGeneratorServiceImpl.java:42-43` |

**Whoever holds the client secret can act as the participant.** The secret
goes in the request's body: use `https`, or a network only the two share.

**A real networking gotcha, found and fixed by actually running the TCK**:
the TCK's own embedded callback server (hosting its self-generated
`verifier`/`issuer`/`thirdparty` DIDs) always binds container port 8083,
and it resolves *its own* hosted DIDs from inside the container over a real
HTTP round trip — including when checking a stored credential's issuer
proof. Since this crate's server runs natively (not containerized) and
must resolve those same DIDs to validate incoming Self-Issued ID Tokens,
`tests/dcp.tck.properties` uses `host.docker.internal` (not `localhost`)
for `dataspacetck.callback.address`, and `AppState::new` (`src/state.rs`)
configures its `reqwest::Client` with a static `host.docker.internal ->
127.0.0.1` DNS override so this process's own outbound resolution takes the
same hairpin path back through the TCK container's docker-published port.
Without this, every Self-Issued ID Token validation this service performs
fails with a DID-resolution error — not a subtle bug, but one only visible
by actually running the real container and reading the resulting
`ConnectException`/`error sending request` traces, which is exactly how it
was found (see `tests/dcp_tck.rs`'s module doc for the full account,
including the first (wrong) fixes tried along the way).

## What's simplified or stubbed

(The dated entries name the command-line options, and tests of them, of their time. Since 2026-12-26
they are settings: see "Where the settings are".)

- **Real per-request authorization on the Storage API and Credential Offer
  API, added 2026-09-20.** `storage_write` and `credential_offer`
  (`identity-hub-http/src/handlers.rs`) used to accept every well-formed
  message unconditionally, regardless of the `Authorization` header — a
  deliberate bootstrap trade-off, because the real TCK's own
  Credential-Service setup phase depends on the Storage API accepting its
  dynamically generated test credentials, and getting that wrong fails
  *every* Credential-Service test at setup before exercising anything else.
  Before changing this, that assumption was checked empirically rather than
  guessed: `storage_write` was temporarily instrumented to log every
  incoming `Authorization` header, the real TCK was run once, and the log
  showed every one of the TCK's own legitimate setup calls already carries
  a well-formed, correctly-audienced, resolvable-`did:web`-signed
  Self-Issued ID Token (only the two calls belonging to the
  `noAuthHeader`/`missingBearerPrefix` negative tests themselves lack one).
  So both endpoints now call `identity_hub_http::auth::verify_bearer_token`
  — the same function the Presentation API and Issuer Service's Credential
  Request API already used — and reject with `401` on failure, with no
  change needed to keep the TCK's own setup phase working. TDD'd:
  `tests/storage_offer_auth.rs` asserts each rejection case (missing
  header, no `"Bearer "` prefix, malformed token, expired, wrong audience,
  wrong signing key) red-then-green against both endpoints, independent of
  the TCK/Docker. Real, measured effect on TCK conformance: 14 of the 36
  previously-failing tests moved to passing in this change — see "DCP TCK
  conformance snapshot".
- **Self-Issued ID Token validation, second reinforcement pass, also
  2026-09-20.** `verify_bearer_token` (`identity-hub-http/src/auth.rs`) now
  additionally checks, on top of the signature/audience/expiry it already
  verified: **`iss == sub` equality** (a Self-Issued ID Token must be about
  its own issuer); **`nbf`** (not-before), with a 30-second clock-skew
  leeway, rejecting a token that isn't valid yet when `nbf` is present;
  **the `capabilityInvocation` verification-relationship restriction** on
  the signing key — the resolved caller's `kid` must actually be listed
  under that DID document's own `capabilityInvocation` array, not merely
  present in `verificationMethod` (made implementable by the `ds-dcp-core-rs`
  bump described under "Provenance" above, which is the only reason this
  check wasn't already here); and **`jti` replay protection**, an in-memory
  `HashSet<String>` (`AppState::seen_jti`) scoped to this process's
  lifetime — sufficient for this bootstrap, not a claim of durable replay
  protection across restarts. TDD'd: `tests/si_token_validation.rs` asserts
  each of the four gaps red-then-green (a token with `sub != iss`, one with
  `nbf` an hour in the future, one signed with a key resolvable but absent
  from `capabilityInvocation`, and a jti reused across two calls — plus
  regression guards that a genuinely valid, capability-listed key and two
  calls with distinct jtis both still succeed), against the real HTTP layer
  with no TCK/Docker dependency, the same pattern `storage_offer_auth.rs`
  established. Real, measured effect: 10 more of the 22 tests failing after
  the first pass now pass — see "DCP TCK conformance snapshot".
- **Scope-escalation enforcement against the caller's own granted scope,
  added 2026-09-20 (third change today).** `presentation_query`
  (`identity-hub-http/src/handlers.rs`) used to look up stored credentials
  purely by the *requested* `scope` — any caller with a valid outer
  Self-Issued ID Token could read any credential type in the store just by
  naming it, regardless of what it was actually granted to read. It now
  also decodes the caller's nested `token` claim (the Verifiable-Presentation
  access token, per `base.protocol.md`) purely to read its own `scope`
  claim (`identity_hub_core::scope::split_scope_string` +
  `ScopeMatcher::credential_types` — the exact same matcher the requested
  `scope` already goes through) and intersects the two before looking
  anything up: a caller may request more than it was granted, but only
  ever receives what it was actually granted. At the time of this change, a
  missing *or unparseable* nested token both fell back to this bootstrap's
  pre-existing, unrestricted behavior — the unparseable case was a real,
  separate gap this change didn't fix (see "Nested-access-token
  authentication (confused-deputy fix)" below, which closed it later the
  same day: only a genuinely *absent* nested token keeps that permissive
  default now). TDD'd:
  `tests/presentation_scope_enforcement.rs` asserts the escalation case
  red-then-green (a token granted only `MembershipCredential` requesting
  both `MembershipCredential` and `SensitiveDataCredential` back must
  receive only the former, on an otherwise-successful response — the real
  TCK's own `verifyCredentials` asserts `2xx`, not a rejection), plus
  regression guards that a broad grant still returns everything requested
  and that a caller with no nested token at all keeps working exactly as
  before. Real, measured effect: closed exactly
  `cs_05_04_01_02_invalidScopeEscalationRequest`, the last test that gap's
  own name suggested but that the other two checks below don't touch (12
  -> 11) — see "DCP TCK conformance snapshot".
- **Nested-access-token authentication (confused-deputy fix), added
  2026-09-20 (eighth and final change today).** `verify_bearer_token` only
  ever validated the *outer* Self-Issued ID Token envelope; the nested
  `token` claim it carries (the actual Verifiable-Presentation access
  token, per `base.protocol.md`) had, since the third change today, its own
  `scope` claim read and enforced (see the scope-escalation bullet above)
  but its **signature was never verified**, and nothing bound it back to
  the outer envelope's own caller. Reading the real TCK's own source
  (`PresentationFlowSection4Test`/`PresentationFlowSection5Test` in
  `eclipse-dataspacetck/dcp-tck`) confirmed this was **one** gap with two
  remaining severities, both now closed by a new
  `auth::verify_nested_access_token` (`identity-hub-http/src/auth.rs`),
  called from `handlers::granted_credential_types`: it resolves the nested
  token's own `iss` DID document, verifies its JWS signature against the
  key named by its `kid` (the exact same `resolve_did`/`find_verifying_key`/
  `verify_jws_signature` primitives `verify_bearer_token` already uses for
  the outer envelope), checks it has not expired, and — the confused-deputy
  fix itself — checks its `aud` claim equals the outer envelope's own
  `iss`/`sub` (confirmed by decompiling `SecureTokenServerImpl.obtainReadToken`/
  `requestRemoteAccessToken`: the real TCK always mints a nested access
  token bound, via `aud`, to whichever party will actually present it).
  Any failure — undecodable, unverifiable, expired, or wrongly bound — now
  rejects the whole request outright (`401`), replacing the old
  best-effort scope read that silently fell back to unrestricted access on
  a decode failure. This closed both `cs_05_04_invalidTokenNotAuthorized`
  (a nested token that isn't even a real JWS — the literal `"faketoken"` —
  inside an otherwise-valid outer envelope) and
  `cs_04_03_03_idTokenInvalidIssuerSub` (a nested token genuinely valid and
  correctly signed, but minted for/bound to the *verifier*, forwarded by a
  different party — `thirdPartyDid` — presenting a perfectly valid outer
  envelope of its own; a scope-only check can't catch this, since the
  forwarded token's `scope` claim is itself completely genuine). TDD'd:
  `tests/nested_access_token_authentication.rs` asserts both cases
  red-then-green, plus regression guards that a nested token correctly
  bound to its own presenter still succeeds and an expired-but-otherwise-valid
  nested token is also rejected. At the time of this change, a bare outer
  envelope with no nested token at all kept this bootstrap's pre-existing,
  deliberately permissive default — **that default was itself a critical
  read-authorization bypass, closed the same day by an independent security
  audit; see the "Deny-by-default read authorization" bullet below, which
  supersedes this paragraph's own regression guard.** Fixing this also
  surfaced (and fixed) a latent gap in this crate's own *test* fixtures, not
  production code: `presentation_scope_enforcement.rs`'s nested-token helper
  had been minting tokens bound (`aud`) to the Credential Service's own DID
  rather than to the caller presenting them — harmless before this change
  (nothing checked `aud` on the nested token at all) but a false regression
  the moment the binding check went in; fixed by binding it to the caller's
  own DID, matching what the real TCK actually does. Real, measured effect
  on TCK conformance: closed exactly `cs_04_03_03_idTokenInvalidIssuerSub`
  and `cs_05_04_invalidTokenNotAuthorized` (2 -> **0**), confirmed against
  the real TCK, reproduced identically three times (54/54 `SUCCESSFUL` every
  run), with zero regressions on the other 52 previously-passing tests —
  see "DCP TCK conformance snapshot".
- **Deny-by-default read authorization plus issuer authority, added
  2026-09-20 (ninth change, later the same day, closing an independent
  security audit's Findings 1, 2, and 9).** The bullet above closed the DCP
  TCK's own two nested-token gaps, but a separate, same-day independent
  security audit found the model behind it still had two CRITICAL holes and
  one MEDIUM one, none of them TCK-visible (no TCK case exercises them):
  - **Finding 1 (CRITICAL) — a missing grant was more powerful than a real
    one.** `handlers::granted_credential_types` returned `Ok(None)` for a
    bare outer envelope with no nested `token` claim at all, and
    `presentation_query` read `None` as "no restriction", handing back
    every stored credential of the requested type. This was the
    "deliberately permissive default" the bullet above (and this file's
    earlier revisions) documented as intentional — it was not; it was the
    bypass. Fixed by dropping the `Option` entirely:
    `granted_credential_types` now returns `Result<Vec<String>, AuthError>`,
    empty when there is no grant, and `presentation_query` always
    intersects the requested types against it rather than special-casing
    "no grant" as "no restriction". A missing grant now returns a normal
    `200` carrying a Verifiable Presentation with an empty
    `verifiableCredential` array — disclosing nothing, not refusing the
    request outright — matching the model the pre-existing
    scope-escalation path already used.
  - **Finding 2 (CRITICAL) — authenticity was checked, authority never
    was.** `auth::verify_nested_access_token` proved a nested token was
    genuinely signed by whoever its own `iss` claimed to be, but never asked
    whether that `iss` had any standing to grant reads of *this* service's
    credentials. An attacker hosting their own well-formed `did:web`
    document could mint `{iss: sub: aud: <own did>, scope: <anything>}`,
    sign it with their own key, and be handed back whatever they typed.
    Fixed by a new `authoritative_issuer` parameter: the nested token's
    `iss` must equal it or the request is rejected
    (`AuthError::NestedTokenIssuerNotAuthoritative`, mapped to `401` like
    every other `AuthError`), checked *before* `resolve_did` so an
    attacker-named DID is never fetched at all for a token that could never
    have been authoritative. The call site
    (`handlers::granted_credential_types`) passes `state.sts_party.own_did()`
    — the one identity this process's own STS ever signs access tokens
    with, and in this bootstrap the only party with any standing to grant
    reads from its own store. The pre-existing `aud`-binding check against
    the outer envelope's own `sub` stays, unchanged and un-subsumed: it
    catches a token our own STS genuinely minted (so the issuer check
    passes) but bound to the verifier and forwarded by a third party —
    exactly `cs_04_03_03_idTokenInvalidIssuerSub` above, which the issuer
    check alone would not catch.
  - **Finding 9 (MEDIUM) — this hub's own STS minted tokens its own
    verifier always rejected.** `sts::issue_token` bound the nested access
    token's `aud` to `req.audience` unconditionally — correct for the DCP
    hand-off the TCK exercises (the audience is the verifier that will
    receive and re-present the nested grant), but wrong for the direct case
    (a caller asking for a token to present straight back to this
    Credential Service): there, the outer envelope's own `sub` is always
    `signer.own_did()` (the STS's own party), so the nested `aud`
    (`req.audience`, forced by `verify_bearer_token` to be this service's
    own DID) could never match it. The one legitimate, direct-use path was
    a guaranteed `401` — which is exactly why Finding 1's bypass was
    load-bearing rather than theoretical: presenting no grant at all was
    the only way to get a presentation back. Fixed by deriving the nested
    `aud` from whether `req.audience` equals the service's own DID
    (`StsTokenRequest::own_service_did`, newly threaded through from
    `handlers::sts_token`): if so, the presenter is the STS party itself
    (`aud = signer.own_did()`); otherwise, unchanged
    (`aud = req.audience`). The outer envelope's own `aud` stays
    `req.audience` in both cases.

  TDD'd: `tests/nested_token_authorization.rs` (new) asserts all three
  findings red-then-green against the real HTTP layer — a bare envelope
  discloses nothing, an untrusted self-signed nested token is rejected, and
  a token genuinely obtained from this hub's own `/sts/token` is accepted
  end-to-end by its own `/presentations/query` and correctly scoped to what
  it was granted — plus inverted regression assertions in
  `nested_access_token_authentication.rs` and
  `presentation_scope_enforcement.rs` (both previously asserted the
  bypass itself as a "keeps working" guard) and three new/updated unit
  tests in `identity-hub-core/src/sts.rs` covering both the direct and
  hand-off `aud`-derivation branches. TCK-safety was confirmed, not
  assumed, by decompiling `dcp-tck-runtime`:
  `SecureTokenServerImpl.obtainReadToken` sources every nested access token
  from this hub's own `/sts/token`, so every TCK nested token's `iss` is
  `sts_party` (the issuer check cannot regress it), and no TCK presentation
  test presents a bare envelope expecting a successful, non-empty
  disclosure (deny-by-default cannot regress it either). Real, measured
  effect on TCK conformance: **54/54, unchanged**, confirmed against the
  real TCK, reproduced identically three times — see "DCP TCK conformance
  snapshot"; this fix closed three audit findings the TCK itself never
  exercised, not TCK regressions.
  Explicitly out of scope for this change (a separate audit finding, not
  widened into this one): the STS still authenticates every caller with one
  hardcoded `client_id`/`client_secret` pair
  (`Config::sts_client_id`/`sts_client_secret`), so anyone holding those
  credentials can still mint a grant for any scope.
- **Outbound request confinement plus timeouts, added 2026-09-20 (tenth
  change, closing the same independent security audit's Findings 4, 5, and
  6).** Every outbound HTTP request this process makes is a `did:web`
  resolution or a delivery whose *destination* is, at least in part, chosen
  by the party being served rather than this service's own configuration:
  `auth::verify_bearer_token` must resolve a caller's own `iss` before it
  can check anything about it; `handlers::try_deliver_issued_credential`
  reads its delivery destination straight out of the requester's own DID
  document; `validation::verify_credential_proofs` resolves a credential's
  own embedded `iss`; `validation::validate_offer_credentials` resolves an
  offering issuer's DID and then its catalog endpoint. Before this change
  none of the five were checked against anything at all, so any caller
  could turn this process into an open proxy against a host of its choosing
  (Findings 4 and 5, both HIGH), and none of them had a timeout, so a
  destination that accepted a connection and then said nothing pinned the
  handling task open indefinitely (Finding 6, MEDIUM).
  - **The mechanism.** A new `identity_hub_http::outbound::OutboundPolicy`
    (`crates/identity-hub-http/src/outbound.rs`) is a deny-by-default host
    allow-list: `check_url` parses a destination, rejects any scheme but
    `http`/`https`, and requires a **case-insensitive exact match on the
    URL's host component — the port is ignored, and there is no wildcard,
    suffix, or CIDR matching**; `check_did` runs the same check against
    whatever URL `dcp_core::did_web_to_url` says a `did:web` DID resolves
    to, without an extra parse path that could disagree with it.
    Host-granularity (not host:port) is deliberate, not a looser fallback:
    this crate's own test suite spawns stand-in DID servers on ephemeral
    loopback ports, and the real TCK's own published port varies between
    runs — host:port matching would reject those legitimate destinations
    right along with a real one.
  - **Redirects.** The shared `reqwest::Client` follows redirects only
    when each hop passes the same `check_url`
    (`state::redirect_policy`, at most 10 hops); `reqwest`'s default
    policy would follow a `302` from an allow-listed host to any host
    (2026-11-01 audit, M1). The delivery of a credential follows none.
  - **Where the allow-list comes from — a single source of truth.**
    `AppState::new` (`src/state.rs`) builds the one `OutboundPolicy` this
    process ever consults, from exactly: the host part of `config.did_host`
    (this service must resolve, and be resolved as, itself); `127.0.0.1`
    (the exact host `AppState::new` itself hosts `sts_party` at — see "The
    STS-party identity" above — so this process can resolve its own
    STS-party DID); `host.docker.internal`, pulled from the very same
    `HOST_DOCKER_INTERNAL` constant the pre-existing static `reqwest` DNS
    override already uses, so the two can never drift apart (see "A real
    networking gotcha" below); and any operator-supplied extras from the
    new `Config::allowed_outbound_hosts` (empty by default), wired to a new
    repeatable `--allow-resolve-host` CLI flag.
  - **Every enforcement point, checked before the network call.** All five
    call sites above now take a `&OutboundPolicy` parameter and check it
    immediately before their own `resolve_did`/`GET`/`POST` — mirroring
    where Finding 2's authoritative-issuer check already sat relative to
    its own `resolve_did`. `try_deliver_issued_credential` checks *twice*:
    the holder's own DID before resolving it, and the resolved
    `CredentialService` `serviceEndpoint` URL before the delivery `POST`.
    `verify_bearer_token` and `verify_nested_access_token` map a rejection
    through a new `AuthError::OutboundDestinationNotAllowed`, handled by
    the same generic `auth_error_response` (`401`) every other `AuthError`
    already uses — no new response path. `verify_credential_proofs` and
    `validate_offer_credentials` map theirs to their existing
    `ValidationError::UnverifiableProof`/`CatalogUnavailable` variants,
    likewise with no new response path.
  - **Timeouts.** `AppState::new`'s `reqwest::Client::builder()` now sets
    `.connect_timeout(2s)` and `.timeout(5s total)` (named consts in
    `src/state.rs`) — the one shared client every outbound call in this
    process uses, so this covers DID resolution, the offer-catalog metadata
    fetch, and credential delivery all at once. 5 seconds is far above
    anything the real TCK actually needs (all of its traffic is loopback,
    sub-millisecond); if a legitimate destination ever needs more, the fix
    is to raise this value, not to remove the timeout.
  - **The residual limitation, stated plainly.** `127.0.0.1` stays
    allow-listed for local set-ups (it used to host the `sts_party` identity,
    gone since 2026-12-24) — so, in this bootstrap, an attacker-chosen
    `iss` pointing at some *other* loopback service on the same host is
    still technically reachable if one happens to be listening. This is not
    fixed by this change, and isn't being claimed as fixed: a real
    deployment gives `sts_party` a routable, non-loopback `did_host` (see
    "The STS-party identity" above) and drops `127.0.0.1` from the
    allow-list entirely — this bootstrap's own STS-party placement is the
    thing keeping it there, exactly the same shape of trade-off "A real
    networking gotcha" above documents for `host.docker.internal`.
    The Presentation API no longer resolves `sts_party` itself: a nested
    access token is verified against the STS party's key in memory
    (2026-10-16 audit, E5; resolving it with `--insecure-http false`
    went to an `https://127.0.0.1` nothing serves).
  - **TCK-safety was verified by running the real TCK repeatedly while
    building this, not just once at the end** — the actual regression risk
    this change carries is disagreeing with the TCK's own real resolution
    pattern (`host.docker.internal` pinned to `127.0.0.1` by the
    pre-existing DNS override) or with this crate's own test suite's
    ephemeral-port DID servers, and both are exactly why host-only (not
    host:port) matching was load-bearing rather than a simplification.

  TDD'd: `tests/outbound_request_confinement.rs` (new) asserts all three
  findings red-then-green against the real HTTP layer — an unauthenticated
  caller's own attacker-chosen `iss` never reaches a probe listener on an
  unconfigured host even though the request is still correctly rejected; a
  requester's own DID document naming an unconfigured `CredentialService`
  endpoint never receives the delivery POST, and the request still reaches
  `REJECTED`; and a black hole on an *allow-listed* host (so the host check
  alone can't pass this one vacuously) is given up on well within the
  test's 20-second budget. `cargo test --workspace` stayed fully green
  throughout, including every test file that spawns a stand-in DID server
  on an ephemeral loopback port
  (`nested_token_authorization`/`nested_access_token_authentication`/
  `si_token_validation`/`storage_offer_auth`/`trusted_issuer_allowlist`/
  `presentation_scope_enforcement`/`message_content_validation`). Real,
  measured effect on TCK conformance: **54/54, unchanged**, confirmed
  against the real TCK, reproduced identically three times — see "DCP TCK
  conformance snapshot"; like the ninth change, this fix closed real,
  TCK-invisible gaps, not TCK regressions.
- **Storage API deny-by-default posture plus a closed credential-format
  set, added 2026-09-20 (eleventh change, closing the same independent
  security audit's remaining HIGH finding).** Two independent halves of one
  signing-oracle gap, both on the Storage API (`POST /credentials`), each
  TCK-invisible because the TCK's own SUT configuration never exercised the
  unconfigured/unsupported-format case in the first place.
  - **Half (a): the shipped default trusted nobody by mistake in the other
    direction.** `auth::check_trusted_issuer` (see "Trusted-issuer
    allow-list check" above) read an *empty* `Config::trusted_issuer_dids`
    as "no restriction is configured" rather than "no issuer is trusted" —
    so a bare `cargo run -- credential-service`, with no
    `--trusted-issuer-did` at all, accepted a `CredentialMessage` from any
    party that could host a `did:web` document and self-sign a genuine
    Self-Issued ID Token: no configuration, no relationship, no prior
    request. Fixed by collapsing the whole function to "`iss` must be an
    element of `trusted_issuer_dids`", with an empty list trivially
    matching nothing (`AuthError::NoTrustedIssuerConfigured`, mapped to the
    same `401` every `AuthError` already gets). The opt-in mechanism this
    replaces a permissive default with is **unchanged**:
    `Config::trusted_issuer_dids` / `Config::with_trusted_issuer_dids` /
    the repeatable `--trusted-issuer-did` CLI flag — the real TCK's own SUT
    configuration (`dataspacetck.did.issuer`, wired in
    `tests/dcp.tck.properties`/`tests/dcp_tck.rs`) was never empty, so this
    fix tightens only the *unconfigured* default, not the TCK's own
    correctly-scoped configuration. A new `tracing::warn!` at startup
    (`main.rs`) tells an operator who forgot the flag entirely that every
    Storage/Offer write will be rejected, without refusing to boot.
    `Config::known_holder_pids` is explicitly **out of scope** for this fix
    and keeps its own permissive empty-means-unrestricted default (see
    `validation::check_known_holder_pid`'s doc comment) — this bootstrap
    still has no Credential-Request-tracking state to populate it from (see
    "A holder-driven response to a Credential Offer" below), and widening
    this fix to cover it too would have been a different, undiscussed
    change, not a surgical one.
  - **Half (b): a `format` this service cannot verify was stored anyway.**
    `validation::verify_credential_proofs` verified a container's own
    embedded proof only when its `format` contained the substring `"jwt"`;
    every other value (`"ldp_vc"`, an empty string, anything) skipped the
    check entirely and was stored unverified. Combined with
    `handlers::build_presentation`, which copies a stored credential's
    `payload` verbatim into a Verifiable Presentation signed with *this
    service's own key*, that turned the Storage API into a signing oracle
    for arbitrary attacker-supplied JSON — no different in effect from
    Finding 2's missing-authority gap fixed earlier the same day, just on
    the write path instead of the read path. Fixed by replacing the skip
    with a closed set: a `format` (trimmed, lowercased) containing `"jwt"`
    takes the existing verification path unchanged; anything else is
    rejected outright with a new `ValidationError::UnsupportedCredentialFormat`
    (`400`, via the existing `validation_error_response` — a message-content
    defect, not an auth one), carrying the format as received, *before* its
    `payload` is inspected at all. The whole `CredentialMessage` is still
    rejected on the first failing container (no partial acceptance,
    unchanged from before). The substring match is deliberate, not a
    loosening: the real `eclipsedataspacetck/dcp-tck-runtime:latest`'s own
    `CredentialFormat` enum (read out of `/app/tck-runtime.jar`, not
    guessed) has exactly `VC1_0_JWT` (`vc11-sl2021/jwt`) and `VC2_0_JOSE`
    (`vc20-bssl/jwt`), and only `VC1_0_JWT` is used by the two
    Credential-Service test packages this bootstrap runs — so both
    `"VC1_0_JWT"` and `"vc11-sl2021/jwt"` stay on the accepted path
    alongside this bootstrap's own Issuer Service's `"jwt"` label
    (`handlers::try_deliver_issued_credential`); narrowing to the literal
    string `"jwt"` would have silently regressed the TCK. *(2026-12-25: the
    match is exact now, on a list of labels. The substring let a hub built
    without VC 1.1 take a VC 2.0 credential labelled `vc11-sl2021/jwt`.)*
    `identity_hub_graph`'s store itself stays format-agnostic (its own
    `"ldp_vc"` unit test is untouched) — this is an HTTP-layer intake rule
    only, and nothing can reach the store through the Storage API with an
    unverifiable format any more.

  TDD'd: `tests/storage_write_default_posture.rs` (new) asserts both halves
  red-then-green, independently of each other (the format tests configure
  an explicit trusted issuer, so they stay red for the format bug alone,
  not carried by fix (a)) — including one test that spawns the **real
  `identity-hub` binary** with no flags beyond `--bind`, so the shipped CLI
  default is pinned, not a library-level stand-in for it — plus two
  compatibility guards (an explicitly configured trusted issuer is still
  accepted; both of the TCK's own JWT format labels are still accepted).
  Fallout in three existing fixture files that booted `Config::for_test`
  with an empty trusted-issuer allow-list and expected `200` on
  `/credentials`/`/offers` (`storage_offer_auth.rs`, `si_token_validation.rs`,
  `message_content_validation.rs`) was updated to opt in explicitly,
  spawning the caller identity first and booting the service trusting that
  identity's own DID — `trusted_issuer_allowlist.rs`/`dcp_tck.rs`/
  `outbound_request_confinement.rs`/the nested-token and
  presentation-scope files needed no change (verified, not assumed — see
  each file's own module doc comment for why). `cargo test --workspace`
  stayed fully green throughout. Real, measured effect on TCK conformance:
  **54/54, unchanged**, confirmed against the real TCK, reproduced
  identically three times — see "DCP TCK conformance snapshot"; like the
  ninth and tenth changes, this fix closed real, TCK-invisible gaps, not
  TCK regressions.
- **What a stored credential says, checked since the 2026-10-16 project
  audit (E2).** The Storage API used to check the deliverer and each
  credential's signature, but not its claims, so a trusted deliverer could
  store a credential signed by an untrusted DID, already expired, or bound
  to another holder. `validation::check_credential_claims` now requires
  each credential's `iss` to be on `--trusted-issuer-did`, its subject
  (`sub`, else `vc.credentialSubject.id`) to be this service's own DID, and
  `now` to be inside its `nbf`/`exp` window (60 s skew on `nbf`); the
  Presentation API leaves out expired credentials and repeats
  (`handlers::presentable`). Revocation is still the verifier's check: the
  hub does not fetch issuers' status lists. Tests:
  `tests/stored_credential_claims.rs`. TCK: 54/54, unchanged, run locally.
- **Trusted-issuer allow-list check, added 2026-09-20 (sixth change
  today).** `verify_bearer_token` accepting any `iss` whose `did:web`
  document resolves and whose key verifies the token's signature (and is
  capability-listed) is signature verification, not trust — the DCP spec's
  own separate "Verify Trust" step needs a check that the issuing party is
  actually a *known* issuer, which was missing until now. Investigated by
  decompiling the real TCK's own `CredentialIssuanceTest`/
  `AbstractCredentialIssuanceTest`/`BaseAssembly`
  (`eclipsedataspacetck/dcp-tck-runtime:latest`), not guessed from the test
  name: `cs_06_05_01_credentialMessage_untrustedIssuer` signs a genuinely
  valid outer envelope (`iss == sub == thirdPartyDid`, a real, resolvable
  `did:web` with its own real `capabilityInvocation`) and still expects a
  `4xx`, purely because `thirdPartyDid` isn't the DID the TCK's own SUT
  configuration convention already names as "the issuer"
  (`dataspacetck.did.issuer`, `BaseAssembly::parseDid`/`getIssuerDid`). Fixed
  by adding `Config::trusted_issuer_dids` (an explicit allow-list of caller
  DIDs; empty means no restriction, this bootstrap's permissive default —
  **superseded 2026-09-20, eleventh change: an empty allow-list now denies
  every issuer instead, see that entry below; the opt-in mechanism
  described in the rest of this bullet is unchanged**) and
  a new `auth::check_trusted_issuer`, called by `storage_write` and
  `credential_offer` right after `verify_bearer_token`'s envelope checks
  pass — deliberately *not* folded into `verify_bearer_token` itself, since
  that function is shared by the Presentation API and the Issuer Service's
  Credential Request API too, whose legitimate callers are holders/verifiers
  rather than "the issuer", so one allow-list can't apply to all of them.
  `tests/dcp.tck.properties` now pins `dataspacetck.did.issuer` explicitly
  (matching the value `BaseAssembly` would derive anyway, for a documented,
  predictable pin rather than an implicit default) and `tests/dcp_tck.rs`
  wires the identical value into `Config::trusted_issuer_dids`. TDD'd:
  `tests/trusted_issuer_allowlist.rs` asserts an untrusted-but-otherwise-
  valid caller is rejected and a trusted one is accepted, for both
  endpoints, red-then-green, against the real HTTP layer with no TCK/Docker
  dependency. Real, measured effect: closed exactly
  `cs_06_05_01_credentialMessage_untrustedIssuer` (9 -> 8), confirmed
  against the real TCK, reproduced identically twice, with zero regressions
  on the other 45 tests.
- **`iat` (issued-at) in the future check, added 2026-09-20 (fourth change
  today).** `verify_bearer_token` (`identity-hub-http/src/auth.rs`) now
  also rejects a token whose `iat` claim is in the future, using the same
  clock-skew leeway (`NBF_LEEWAY_SECS`) the existing `nbf` check already
  used — a real, distinct gap from the four checks the second change added
  (which were `iss == sub`, `nbf`, `capabilityInvocation`, and `jti` replay
  specifically, per that change's own scope; `iat` was never one of them).
  The TCK probes `iat` only on the Storage/Offer APIs, not the Presentation
  API, so this was visible only there. TDD'd:
  `tests/si_token_validation.rs` asserts the rejection red-then-green
  (`storage_write_rejects_token_with_iat_in_the_future`), plus a regression
  guard that an `iat` a few seconds ahead of this process's own clock (well
  within the leeway) is still accepted
  (`storage_write_accepts_a_token_with_iat_within_clock_skew_leeway`).
  Real, measured effect on TCK conformance: closed exactly
  `cs_06_05_01_credentialMessage_iatInFuture` and
  `cs_06_06_01_credentialOfferMessage_iatInFuture` (11 -> 9), confirmed
  against the real TCK, reproduced identically twice, with zero regressions
  on the other 45 tests (the 43 previously passing plus these 2).
- **Message-content/business-logic validation on the Storage API and
  Credential Offer API, added 2026-09-20 (seventh change today).** Before
  this, `storage_write`/`credential_offer` validated only the wrapping
  Self-Issued ID Token envelope and issuer — the message *body* itself was
  accepted unconditionally once those passed: any `status` string, any
  `holderPid`, an unverified embedded credential proof, an empty or
  catalog-mismatched offer. Investigated by decompiling the real TCK's own
  `CredentialIssuanceTest`/`CredentialOfferTest` and their shared
  `org.eclipse.dataspacetck.dcp.system.cs` model classes
  (`eclipsedataspacetck/dcp-tck-runtime:latest`), not guessed from test
  names alone — see `identity_hub_http::validation`'s own module doc
  comment for the full per-check reasoning. Four independent fixes, all in
  the new `identity-hub-http/src/validation.rs`:
  - `CredentialMessage`'s `@context`/`type`/`issuerPid`/`holderPid`/`status`
    are now all required fields (`identity-hub-core/src/messages.rs`: no
    permissive `#[serde(default)]`, `holder_pid` no longer
    `Option<String>`) — a message missing any of them now fails to
    deserialize, which axum's `Json` extractor already turns into a `400`;
    no separate validation code needed for this specific gap. Closes
    `cs_06_05_01_credentialMessage_invalidBody`.
  - `validation::validate_status` rejects a `status` outside `{"ISSUED",
    "REJECTED"}` — the same two values the real TCK's own, decompiled
    `org.eclipse.dataspacetck.dcp.system.cs.CredentialMessage.validate()`
    checks against. Closes `cs_06_05_01_credentialMessage_invalidStatus`.
  - `validation::check_known_holder_pid`, checked against the new
    `Config::known_holder_pids` (empty means no restriction, this
    bootstrap's permissive default — deliberately unchanged by the
    eleventh change below, which is scoped to `trusted_issuer_dids` and
    credential format only; see that entry's note on `known_holder_pids`),
    rejects a `holderPid` this service wasn't configured to expect. Wired in
    `tests/dcp.tck.properties`/`tests/dcp_tck.rs` to the TCK's own fixed
    `dataspacetck.credentials.correlation.id` (`BaseAssembly::getHolderPid`,
    decompiled to confirm). This bootstrap's Credential Service mode
    doesn't yet track outstanding Credential Requests of its own (see "A
    holder-driven response to a Credential Offer" below) — a real
    deployment would populate this allow-list from that state as requests
    come in, not from a fixed config value. Closes
    `cs_06_05_credentialMessage_unknownHolderPid`.
  - `validation::verify_credential_proofs` genuinely verifies every
    JWT-format embedded credential's own JWS proof: resolves the
    credential's own `iss` claim's `did:web` document, finds the
    verification method named by the JWS `kid` header, and checks the
    signature — reusing `crate::auth::verify_bearer_token`'s own
    primitives (`dcp_core::{resolve_did, find_verifying_key,
    verify_jws_signature}`), not a reimplementation. A non-JWT-format
    container is left opaque and unverified, matching
    `identity_hub_graph::store`'s own stance on non-JWT payloads. Closes
    `cs_06_05_02_credentialMessage_unverifiableProof`. **Superseded
    2026-09-20, eleventh change: leaving a non-JWT-format container
    "opaque and unverified" turned out to mean *stored and later
    resigned* by `handlers::build_presentation` — a signing oracle, not a
    scope boundary. See that entry below; a format this service cannot
    verify is now rejected outright instead of skipped.**
  - `validation::validate_offer_credentials` rejects an empty
    `CredentialOfferMessage.credentials` array outright, and — for a
    *sparse* (id-only, no `credentialType`) entry specifically — resolves
    the offering issuer's own `IssuerService` DID-document entry and
    fetches its real Issuer Metadata API (`GET <endpoint>/metadata`,
    `identity_hub_core::messages::IssuerMetadata` now also `Deserialize`)
    to check the id against that issuer's own catalog; a *full* entry
    (`credentialType` present) is self-describing and needs no catalog
    lookup at all — confirmed, not guessed, by the TCK's own
    always-passing default offer using an unregistered random id but
    always carrying a `credentialType`, while only the id-only "sparse"
    variants are checked against a catalog (one with real, known ids,
    expecting `2xx`; one with random ids, expecting `4xx`). Closes
    `cs_06_06_01_credentialOfferMessage_emptyCredentials` and
    `cs_06_06_01_credentialOfferMessage_sparse_randomIds_expect400`.

  TDD'd: `tests/message_content_validation.rs` asserts all six red-then-green
  (plus regression guards for each: recognized statuses, a known
  `holderPid`, a genuinely verifiable proof, a full offer entry needing no
  catalog, and a sparse offer whose ids the catalog does recognize) against
  the real HTTP layer, no TCK/Docker dependency. Real, measured effect:
  closed exactly the six tests named above (8 -> 2), confirmed against the
  real TCK, reproduced identically twice, with zero regressions on the
  other 46 previously-passing tests. (Scope-based authorization against a
  caller's own granted scope is covered by "Scope-escalation enforcement"
  above, and nested-access-token signature/authority verification by
  "Nested-access-token authentication (confused-deputy fix)" below; that
  gap is unrelated to, and unchanged by, this one.)
- **No revocation status checking** (`StatusList2021`/
  `BitstringStatusList`) on presented or stored credentials.
- **No durable storage, but real semantic structure now (2026-09-20).**
  Superseded on 2026-12-25 for credentials, which the vault saves (see
  "Persistent received credentials"); still true of accepted offers.
  `CredentialStore` (Storage API) and the accepted-offer record
  (Credential Offer API) are no longer a bare `Vec`/no-structure blob: a
  stored credential batch and an accepted offer are now real RDF triples in
  an embedded contreforts-oxdb store (`identity-hub-graph`), addressed by blank
  node, queryable via SPARQL, and reachable through Contreforts' generic
  connector interface (`identity-hub-contreforts`) - see "Provenance:
  Contreforts" below for the full design. This is **not** a durability
  upgrade, and is not meant to be read as one: the graph is opened with
  `Store::new()` (in memory), never persisted to disk,
  and still lives and dies with the process - exactly like the Issuer
  Service's own request-tracking table, which this change does not touch
  (correction, 2026-09-20: that table was a bare `HashMap` when this bullet
  was written; a later change the same day gave it, `seen_jti`, and this
  graph's own batches/offers a fixed capacity instead - see "Bounded,
  evicting growth for the three process-lifetime structures a remote caller
  can grow" below. Still none of it is durable storage; the correction is
  about size, not persistence). The value added is a native semantic
  runtime layer (real triples,
  IRI addressing, SPARQL queryability, a genuine connector-interface
  round trip), not persistence across restarts. This mirrors
  `ds-sql-dps-rs/config-graph`'s own precedent and its own doc comment's
  reasoning almost verbatim: "there is no on-disk persistence requirement
  this small a config warrants yet" - the same call, made for the same
  reason, on a second project in this study.
- **Bounded, evicting growth for the three process-lifetime structures a
  remote caller can grow (2026-09-20, independent security audit, MEDIUM).**
  Three attacker-reachable structures grew for the lifetime of the process
  with nothing ever capping, expiring, or evicting them, so one counterparty
  allowed to call at all could grow this process's memory without limit —
  even one refused on every single request, for the first of the three,
  since the write happens before the refusal:
  - `AppState::seen_jti` (`identity-hub-http/src/auth.rs`, replay
    protection) recorded every `jti` it ever saw, forever. Now a
    fixed-capacity `SeenJtiCache` (`identity-hub-http/src/state.rs`) — a
    `HashSet` paired with a `VecDeque` for insertion order — capped at
    `MAX_SEEN_JTI` = 4096, oldest evicted first once exceeded. Replay
    detection is unchanged for anything still remembered; a `jti` that has
    aged out of the cache is (correctly) treated as unseen, since this was
    never meant to be a durable revocation list — see `verify_bearer_token`'s
    own doc comment for why that's still sufficient for this bootstrap's
    process-lifetime scope.
  - `AppState::requests` (`identity-hub-http/src/handlers.rs`, Credential
    Request Status API) recorded one `RequestRecord` per accepted Credential
    Request, forever, plus spawned one untracked `tokio::task` per request
    with no limit on how many could be doing outbound delivery I/O at once.
    Now a fixed-capacity `RequestTable` (same `HashMap` + `VecDeque` shape),
    capped at `MAX_TRACKED_REQUESTS` = 2048; `GET /requests/<id>` for an
    evicted id answers `404`, identically to an id that never existed. A new
    `AppState::delivery_semaphore` (`tokio::sync::Semaphore`,
    `MAX_IN_FLIGHT_DELIVERIES` = 32) separately bounds how many delivery
    tasks may be doing outbound network I/O at once — acquired inside the
    spawned task itself, never on the request path, so `POST
    /requests`'s own `201 Created` response is never delayed or refused by
    it; this is a concurrency bound, not a stored-structure cap, and changes
    no protocol-visible behavior.
  - The credential graph (`identity-hub-graph/src/store.rs`,
    `CredentialGraph::add_batch`/`add_offer`) was append-only with no cap
    and no dedupe, driven by the Storage API and the Credential Offer API.
    Now each independently capped — `MAX_CREDENTIAL_BATCHES` = 2048,
    `MAX_ACCEPTED_OFFERS` = 2048 — by a `trim_oldest` helper that deletes,
    via a single SPARQL 1.1 `DELETE WHERE`, every quad of the oldest-by-
    `ds:order` nodes past the cap *and* of each `ds:hasCredential`/
    `ds:offersCredential` child blank node they point at, so no orphan
    triples leak. `identity_hub_core::store::CredentialStore` (the
    Storage API's own backing store) needed no cap of its own: it reads and
    writes through this same graph, so it inherits the bound for free —
    confirmed by `identity-hub-core/tests/bounded_credential_store.rs`, not
    assumed.

  All four caps are deliberately generous — orders of magnitude above
  anything a real DCP exchange, or a full `eclipsedataspacetck/dcp-tck-runtime`
  run (a few hundred tokens, a few dozen batches/requests), ever produces —
  so this is a fixed ceiling an attacker cannot push past, not a behavior
  change for real traffic; confirmed, not assumed, by re-running the real
  TCK after landing this fix (see "DCP TCK conformance snapshot"). TDD'd:
  `identity-hub-http/tests/bounded_state_growth.rs`,
  `identity-hub-graph/tests/bounded_graph_growth.rs`, and
  `identity-hub-core/tests/bounded_credential_store.rs` each assert the
  red-then-green bound plus a low-volume guard (16-32 operations evict
  nothing, keep insertion order, and keep every id individually
  addressable) and an oldest-first-eviction guard (the most recent entry of
  each structure always survives; what's kept is always the newest
  contiguous run).
- **`--insecure-http` can now actually be turned off (2026-09-20,
  independent security audit, MEDIUM).** `CommonArgs::insecure_http`
  (`crates/identity-hub-http/src/main.rs`) was a bare `bool` field, for
  which clap derives `ArgAction::SetTrue`: the flag takes no value, and
  combined with `default_value_t = true` the parsed value was `true`
  whether the flag was given or not — clap generates no
  `--no-insecure-http` counterpart for a `SetTrue` field (only for
  `SetFalse`), so `--insecure-http false`, `--insecure-http=false`, and
  `--no-insecure-http` were all rejected outright. Concretely, this meant
  the binary had no command line, ever, to make `Config::scheme()` resolve
  to `"https"` — every `did:web` resolution it performs
  (`auth::verify_bearer_token`, `validation`'s issuer checks,
  `outbound::check_did`) and its own advertised `serviceEndpoint` were
  stuck on plain, unauthenticated HTTP, contrary to what "Running it"
  below used to imply by only ever documenting the default. Now
  `#[arg(long, action = clap::ArgAction::Set, default_value_t = true)]`:
  `--insecure-http false` (and `--insecure-http=false`) parse successfully
  and reach `insecure_http == false` / `scheme() == "https"` for both
  `credential-service` and `issuer-service`, since the field lives on the
  shared `CommonArgs`. The permissive default is unchanged and stays out
  of scope — a bare invocation with no scheme flag at all still parses to
  `insecure_http == true`, matching this bootstrap's local/test-only
  posture, `Config::for_test` (untouched), and every existing invocation
  in `ARCHITECTURE.md`, the TCK harness, and `bench/`. TDD'd:
  `crates/identity-hub-http/src/main.rs`'s `#[cfg(test)] mod
  cli_scheme_switch_tests` (in-binary, not a separate `tests/` file)
  asserts the off-switch reaches `insecure_http == false` /
  `scheme() == "https"` / an `https://`-prefixed `base_url()` for both
  subcommands, and that the bare-invocation default is unchanged for both.
- **The Issuer Service's credential catalog is only partly
  evaluated** (2026-10-14; previously one hardcoded `CredentialObject`).
  Definitions come from `--issuer-config` and are editable on the Issuer
  Admin API. Since 2026-12-24 `attestations` and `mappings` fill the
  credential's subject (`src/issuer_config.rs`), as in EDC; until then it was
  just `{"id": <holder DID>}`, which EDC 1.0.0 refuses. `format` is
  `VC2_0_JOSE` or `VC1_0_JWT` (see "Credential formats"), and `jsonSchema`/`jsonSchemaUrl`/`rules` are stored and
  echoed, never evaluated. Differences with EDC: attestations are in the file
  only, not on the admin API; `static` is this hub's own; they are evaluated
  when the credential is made, not when it is requested, so that an operator
  can fill in a pending holder's properties before approving it. See "Issuer
  Admin API".
- **Keys are generated fresh on every process start** unless the hub runs
  with a vault (`--vault-path`, see "Persistent identity
  keys"). Without one, nothing signed before a restart verifies after it.

## Where the settings are

**2026-12-26.** The settings and secrets are kept by `contreforts-config`, as in
`ds-control-plane-rs`: one entry of kind `ds-identity-hub`, declared in
`crates/identity-hub-http/src/settings.ttl`, that `src/settings.rs` reads and
writes. The README, "Settings", says how to use it. Decisions:

- **All of them, and only there.** The options and variables of before are gone:
  with two places, one is ignored. Only where the store and its key are is still
  given from outside. A variable that differs from the kept setting, and an
  option, stop the start.
- **No defaults without a store**, unlike the control plane: the STS secret has
  none, so there is nothing to start with.
- **Files by content.** The issuer's definitions and the certificate authorities
  are settings, so their content is kept, not their path. A file with a private
  key is refused as certificates: they are kept in clear.
- **The vault stays apart.** Keys, holders, records and credentials are what the
  hub makes, not how it is set up. Only the vault's path and key file are
  settings, so that a backup of the settings doesn't have the identities. The
  definitions changed with the admin API are in the vault too, and win over those
  of the settings.
- **The store is closed once read**, so settings can be changed while the hub
  runs, for its next start.
- **contreforts-oxdb always.** `contreforts-config` stores in it, so a build
  without the `vault-oxdb` feature has it as well.

## Several identities in one process

With the `multi-did` feature, `identity_hub_http::build_together` makes one
`AppState` per identity, as `build_with_vault` does for one, and merges their
routers. Nothing is shared but the listener and the vault, which already has a
graph and a key per DID: no handler looks for the identity a request is for,
so none can take the wrong one.

- `Config::did_path` and `Config::endpoint_path` are the paths. Without the
  feature they are what they always were: the segment of the mode, and none.
- `identity-hub-identities` declares an identity as a kind of
  `contreforts-config`, and refuses paths that overlap. `src/settings.rs` makes
  each a `Config`, from the settings for all and what the identity has itself.
- The role and `endpointPath` of an issuer can't be changed: the URLs of its
  revocation lists are in the credentials it signed.
- A build without the feature refuses a store that has identities.
- `identity remove` keeps what the vault has, and `identity purge` erases it
  (`Vault::forget`): the key with the records, never the records alone. An issuer
  that kept its key would start a new revocation list, so what it had revoked would
  be valid again.
- The program is `identity_hub_http::cli::run`, so another program can be the
  hub too, with routes of its own.

`tests/multi_did.rs` has an issuer and two holders on a real listener.

## The commands over the admin API

Each command of the program has an endpoint on the admin listener, in either mode:
`src/commands.rs`. The README, "Admin API", has the table. Decisions:

- **The same code.** A handler calls the function of `src/settings.rs` that the
  command calls, so both refuse the same. As with the command, a change is for the
  next start: a running service never sees its settings change.
- **The store is opened for each request**, and closed after it, since only one
  program at a time can have it. Requests wait for each other; while a command has
  it the answer is `503`.
- **The vault is the hub's while it runs**, so `identity purge` then only works
  over the API, with the open vault, and only for a DID that the process does not
  host: a service would go on with the key it read, and write among nothing.
- **Contents, not paths.** The commands read the files their user names. Over the
  API the files would be the hub's, and an error could tell what is in them.

`tests/admin_commands.rs` has the program itself, with both ways to ask.

## Persistent identity keys

**2026-12-24.** Every identity gets its key from an
`identity_hub_core::keys::KeyStore`, asked by DID at startup:
`load_or_create(did)`. Two implementations:

- `EphemeralKeys` (default): a new key each time, never stored.
- `identity-hub-vault-oxdb`, behind the `vault-oxdb` feature (on by default):
  a [contreforts-oxdb](https://github.com/contreforts-ai/contreforts-oxdb)
  store, encrypted as a whole, with one graph per DID.

Decisions:

- **Fail closed.** A missing or wrong vault key, an unreadable record or a
  vault opened by another process stops the hub. It never falls back to a
  new key, which would silently change a published identity. The engine
  refuses a damaged file, except at the end of its log: it can't tell a damaged
  last change from one that a crash interrupted. It puts it aside, and the hub
  warns at startup. If a key is missing then, the hub stops.
- **Durable before use.** A new key is synced to disk before it signs
  anything or appears in a DID document.
- **The same engine as the settings** (2026-12-28), before
  [oxnative](https://github.com/ds-labs-org/oxnative). A key store is key-value,
  so a graph store does more than needed, but one engine is less to audit
  and to keep up to date than two. The vault of contreforts-oxdb itself has not
  been audited yet.
- **Vaults on oxnative are refused**, and converted once by
  `contreforts-oxdb-convert`, so that the hub doesn't contain both engines. The
  settings are converted the same way: see the README, "Upgrading".
- **The vault key comes from a file** of 32 bytes, refused if "others" have
  any access to it. Group access is allowed.
- **The key is in this process's memory** while it runs. Signing outside the
  process (OpenBao Transit, an HSM) would need a signing interface instead
  of `load_or_create`; it is not implemented.

### Changing a key

**2026-12-31.** `Vault::change_key` replaces the key of a DID, and the service signs with the new one from its next
start. The ids are `#dsp-key`, `#dsp-key-2` and so on. None is used twice, except after a backup of the vault is
restored, or `identity purge`: the vault no longer knows then which were. Unlike the other `identity` commands, this
one doesn't need `multi-did`: a hub with one identity can have its key stolen too.

- **The end of an old key is computed, not chosen.** Each issued credential is recorded with the id of the key that
  signed it. At startup the hub takes the last expiry for each old key: nobody has to know a date, and a
  credential issued between the change and the restart counts too. Records of earlier versions have no id: they are the
  first key's.
- **An old key proves less and less.** For an hour after the restart it is also in `authentication` and
  `capabilityInvocation`, for the tokens on their way. Then it is in `assertionMethod` only, for the
  credentials and, for a day, the lists of revocations.
- **Only its public part is kept**, so an old key can't be stolen later, except from a backup of the vault.
- **After a theft, all the old keys go**, not only the last one: a thief who had one may have had the others.
- **A change needs a restart**, like the settings. The hub reads its keys once.
- **The new key is published before it signs**, if the hub runs: `ServiceIdentity::announce` puts it in the DID document
  until the restart. EDC 1.0.0 keeps a document for 5 minutes (`edc.did.resolver.cache.expiry`), and doesn't read it
  again for a key that it doesn't know. The hub doesn't wait by itself: only the operator knows who reads the document.
- **A wallet forgets what a withdrawn key signed**, when it receives a new credential of the same issuer: it has just
  read its DID document (`validation::is_disowned`). EDC refuses a presentation if it refuses one of its credentials, so
  the dead ones would make the new ones useless. Nothing looks for them before: that would be a request to each issuer
  at each presentation.
- **Erased, then compacted.** The change is done once it is committed. If the files can't be written again without the
  old key, on a full disk, the hub says so in its logs and tries again within a day: an error would mean that nothing was
  done. The same goes for `identity purge`.
- **An earlier version refuses the vault** after a change. A key that is not the first is kept with its number in front,
  40 bytes in place of 32: an unknown format, where a separate number would be ignored, and the new key published under
  the name of the first.

What the TCK and EDC see is the usual `kid` of a DID document. The specification describes the
planned change only, non-normatively (`credential.issuance.protocol.md`, "Key Rotation and Revocation").

## Persistent issuer state

**2026-12-25.** With a vault, an Issuer Service also keeps its state: changes
to the credential definitions, holders, issuance processes and
issued-credential records. The revocation list isn't saved, it follows from
the records. Before, a restart made revoked credentials valid again, left
earlier ones impossible to revoke, and gave their list indexes to others.

`identity_hub_core::records` has the interface: a `Vault` is a `KeyStore` that
also gives the `RecordStore` of a DID. All records are read once, at startup,
before anything is served; the hub then works in memory (`identity-hub-http`'s
`persistence.rs`). So starting takes longer the more records there are.

Decisions:

- **Saved before it counts.** A change is on disk (`fsync`) before it is made
  in memory, answered, or sent. One that can't be saved is refused with a `500`
  and not made. It is saved under the lock of what it changes, so writers
  wait for each other's disk writes.
- **After one failed write, every later one is refused until a restart**: what
  reached the disk is then unknown, and only reading it again tells. Reading,
  and serving the revocation list, go on.
- **Fail closed.** A record that can't be read stops the hub at startup, as
  does one in a format this build lacks (VC 1.1 without the `vc11` feature).
  A full disk doesn't: what a start has to save, that a delivery was
  interrupted, the next one finds again.
- **A credential is recorded before it is sent**, with `deliveryConfirmed:
  false`, so it can be revoked whatever happens next. The record is deleted
  only if the credential was not sent: no connection. After a timeout, a lost
  connection or any answer but a 2xx, or if the hub stops meanwhile, it stays
  and the process ends `ERRORED`, saying so: a holder can store a credential
  and still answer `403` or `500`. A redirect isn't followed, and counts as such
  an answer. (Before, all these left a credential that could not be revoked.)
- **After a restart**, requests awaiting approval still wait, and an approved
  delivery that had sent nothing starts again. The holder's access token
  for the delivery is saved with the process, encrypted, until it ends; it may
  have expired since (see "Stale token on manual approval").
- **Configuration and admin API.** Only definitions changed, added or deleted
  on the admin API are saved. They win over `IDENTITY_HUB_ISSUER_CONFIG`, with a
  warning at startup; the others follow the file.
- **Records are deleted 7 days after the credential expires**
  (`IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`, at least 1), at startup and every hour. The index
  is then free, which bounds what the list can hold: with 7 days and
  credentials of one hour, some 18,700 issued a day. Processes that ended as
  long ago go too, unless a credential still refers to them. Holders stay: they
  are decisions.
- **Numbered records.** Each has a number, which keeps them in the order they
  were created.

Limits:

- **Restoring a backup undoes the revocations made since**, brings back the
  keys replaced since, stolen or not, and frees the
  indexes given since. The vault can't detect it. Take a backup after each
  revocation, or revoke again after restoring.
- **A clock far ahead deletes records too early**, by more than the retention
  past a credential's expiry. Once the clock is right again, a revoked one is
  valid again and can't be revoked. Keep the clock synchronized.
- **A deleted record stays on disk, encrypted**, for a day at most while the
  hub runs. Whoever has the vault, or a backup, and its key can still read it.
- OID4VCI offers, access tokens and nonces are not saved: they last ten minutes
  at most, and an offer not yet redeemed has to be made again. Nor is
  the cache of `jti` values already seen.
- The records of a DID follow its `IDENTITY_HUB_DID_HOST`: under another host, the
  hub starts with an empty state (and credentials issued before point to the
  former one for their revocation list).

### Proposed: the status of one credential

Not implemented. Indexes are random, so nobody can tell from the list which
credential a bit is about, and a verifier has to download it all (some
KB compressed) for one bit. A holder, or a verifier that accepts being seen,
could send the credential instead:

`POST /credentials/status`, with the credential (`application/vc+jwt`) as body.
The hub checks that it signed it, finds its record by `id`, compares the
index, and answers a short-lived JWT: `active`, `revoked`, or `unknown` when the
record was deleted.

- **Having the credential is the authorization**: an id or an index alone gets
  nothing, so the list can't be explored this way.
- **It tells the issuer who checks what, and when**, which status lists are
  made to avoid. So it stays an addition: credentials keep naming the
  list, and a verifier uses this only by choice.
- To settle: whether to require a DCP token from the caller, rate limits, and
  whether an operator needs it (the admin API already finds a record by
  `statusListIndex`, with a `filterExpression`).

## Persistent received credentials

**2026-12-25.** With a vault, a Credential Service keeps the credentials it
receives, over DCP and over OID4VCI. Before, a restart lost them all, though
their issuers had seen them accepted, and each had to be requested again.

The RDF graph stays in memory. Each delivery is saved as one JSON record in a
table of its own (`Table::Received`), and all are put back in the graph at startup,
in the same order and with the same ids. `CredentialStore` does both, so that no
path can store a credential without saving it.

- **Saved before it is accepted**, as for the issuer's state. If it can't be, the
  Storage API answers `500` and the credential isn't presented: the issuer then
  doesn't take it as delivered. If the disk failed at the very end, it can be there
  all the same after a restart; the issuer can still revoke it. Over OID4VCI, redeeming answers `500`, but the offer is used up:
  a new one is needed. Every later change is refused until a restart.
- **A record that can't be read stops the hub at startup**, rather than
  leave a credential out.
- **Expired ones are deleted**, 7 days after (`IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`, as for
  the issuer's records), at startup and every hour. A delivery goes when all its
  credentials have expired; others stay
  until the store is full: those without an end that can be read (none, one that
  isn't a whole number, one only in `vc.expirationDate` for VC 1.1, or VC 1.1 in a
  build without `vc11`), and rejections, which have no credential.
- **The limit is the graph's**, 2048 deliveries. When it is full, one is deleted
  for a new one, in the vault too: first the oldest of those that can't be presented
  (expired, or rejected by the issuer), else the oldest.

Limits:

- **With 2048 deliveries that can all be presented, the oldest is lost** for a new one.
- **A clock ahead by more than the retention past a credential's expiry deletes it
  too early**, for good.
- **The limit counts deliveries, not bytes.** One can have 2 MB, so a trusted issuer
  can fill some 4 GB, on disk and in memory, which a restart no longer empties.
- **A deleted credential stays on disk, encrypted**, as the issuer's records do.
- **Memory of deleted credentials is given back late**, when the in-memory store has
  enough changes to compact itself.
- Accepted credential offers (`POST /offers`) are not saved: nothing acts on them yet.
- As for the issuer, the records follow the `IDENTITY_HUB_DID_HOST`, and restoring a backup loses
  the credentials received since.

## Trusted issuers registry

**2026-10-17.** `IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY` (`Config::trusted_issuers_registry`)
replaces the static `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` list with the dataspace's trusted
issuers registry (`ds-trusted-issuers-registry-rs`), through its
network-free `trusted-issuers-core` crate (git dependency pinned by rev,
sharing this project's `ds-dcp-core-rs` rev). `crate::registry_trust`
fetches `GET {registry}/v1/snapshot`, resolves the registry's `did:web`,
verifies the snapshot (`verify_snapshot`: ES256, `typ`, issuer, `kid`, expiry,
and the registry's own write rules on its content) and caches it, refreshing
after a quarter of its lifetime (the registry's `Cache-Control`) or 30 s
before expiry. Both requests go through `OutboundPolicy`, to which the
registry's base-URL host and DID host are added.

Unlike the static list, which names callers only, the registry says who may
issue which credential types, so the check is per type, and covers the
credential's own issuer as well as the caller: the Storage API checks the
caller against every delivered `credentialType` and, after proof
verification, each container's own `iss` against its type; the Credential
Offer API checks the caller against every offered `credentialType` (an offer
naming no type needs the caller trusted for at least one of its own); the
OID4VCI wallet checks the credential's `iss` against the type it files it
under. Fails closed: no verified, unexpired snapshot means nobody is
trusted (`AuthError::TrustRegistryUnavailable`); a failed refresh keeps the
cached snapshot until it expires. Coverage: `tests/trusted_issuers_registry.rs`
(a stand-in registry serving a snapshot signed with the registry's own
`sign_snapshot`), plus the refresh schedule's unit test. Without the flag,
behaviour is unchanged, so the DCP TCK configuration is unaffected.

The whole integration is behind the `trusted-issuers-registry` Cargo
feature, off by default: without it `trusted-issuers-core` is not a
dependency, the registry flags and `Config::trusted_issuers_registry` do not
exist, and `registry_trust::check_issuer` always uses the static list. CI
checks the default build has no registry dependency and lints and tests the
feature build (`cargo test -p identity-hub-http --features
trusted-issuers-registry`, which includes `tests/trusted_issuers_registry.rs`).

## OID4VCI alongside DCP

**2026-10-14.** Both process modes also speak
[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
on the same port as DCP, so a participant can obtain credentials over
either protocol and present them over DCP. Wire shapes and the network-free
proof checks live in `identity-hub-core/src/oid4vci.rs`; routes in
`identity-hub-http/src/oid4vci.rs`; end-to-end coverage in
`identity-hub-http/tests/oid4vci.rs`.

All of it is behind the `oid4vci` Cargo feature, on by default (2026-12-25).
Without it the routes are not compiled in and the settings are refused
(`tests/without_oid4vci.rs`).

- **Issuer Service = Credential Issuer, Pre-Authorized Code flow.** The
  Credential Issuer Identifier is the service's base URL; it is its own
  Authorization Server (no `authorization_servers` in its metadata, RFC 8414
  metadata at `/.well-known/oauth-authorization-server`). One configuration,
  `membership-credential` by default - one configuration per entry of the
  same credential catalog (`AppState::definitions`) the DCP Issuer Metadata
  API serves, format `vc+jwt` (VC 2.0; OID4VCI 1.0 defines no identifier for
  it and recommends the media type) or `jwt_vc_json` (VC 1.1), signed by the same
  `handlers::mint_credential` the DCP delivery path calls, so the two
  protocols issue the same kind of credential, both recorded and
  revocable. Key proofs must be `typ: openid4vci-proof+jwt`, ES256, `aud`
  equal to the issuer identifier, `iat` within 300 s (30 s skew), and carry a
  single-use `c_nonce` from `POST /oid4vci/nonce`. The holder key is either a
  `did:web` `kid` (resolved through `AppState::outbound`, exactly like DCP
  DID resolution) or an inline P-256 `jwk` (holder bound as its `did:jwk`).
  Pre-authorized codes and offers are single-use; an optional six-digit
  Transaction Code gets three tries before its code is burned. All four
  issuer tables are capped at 2048 entries, oldest evicted, with per-entry
  expiry (offers/codes 600 s, tokens and nonces 300 s), following the
  bounded-state pattern of the 2026-09-20 audit fixes. Both the 1.0 `proofs`
  object and the older single `proof` object are accepted.
- **Credential Service = Wallet.** `POST /oid4vci/wallet/offers` accepts an
  `openid-credential-offer://` URI, a by-value offer, or a
  `credential_offer_uri`, then runs discovery, token, nonce and credential
  requests, signing its key proof with its own `did:web` key. Every URL it
  fetches, including ones taken from issuer metadata, goes through
  `OutboundPolicy` first. A returned credential is stored only if it passes
  the same checks the DCP Storage API applies (`check_trusted_issuer`, deny
  by default, and `validation::verify_credential_proofs`) plus two
  wallet-specific ones: bound (`sub`) to this Credential Service's own DID,
  and not expired. It lands in the same `CredentialStore` as DCP
  deliveries (filed under its most specific type), so DCP's Presentation API discloses it under the usual scope
  rules with no further step.
- **Operator endpoints.** Neither spec defines how an issuer mints an offer
  or how a wallet is told to redeem one. `POST /oid4vci/offers` (Issuer
  Service) and `POST /oid4vci/wallet/offers` (Credential Service) take HTTP
  Basic auth with the existing STS client credentials rather than adding a
  second operator secret, which shares the STS's known limitation of one
  hardcoded pair.

- **Wallet against third-party issuers.** The wallet also speaks what
  stricter issuers require. When the Authorization Server metadata lists
  ES256 in `dpop_signing_alg_values_supported`, the token, nonce and
  credential requests carry a DPoP proof (RFC 9449) signed with the hub's
  DID key, and one `use_dpop_nonce` challenge per endpoint is answered. With
  `IDENTITY_HUB_OID4VCI_CLIENT_ID` set, the wallet authenticates to the token endpoint
  with `private_key_jwt` (RFC 7523: `iss` = `sub` = client_id, `aud` = the
  AS issuer, `kid` = the hub's DID URL) and puts the client_id in its key
  proofs' `iss`. `credential_identifiers` from the token response's
  `authorization_details` are used in place of the configuration id.
  Credentials in a format other than those two (for example SD-JWT VC)
  are requested and received but not stored: the response lists them under
  `not_stored`, because DCP can only present JWT VCs.
- **Credential Offer Endpoint (off by default).** `IDENTITY_HUB_OID4VCI_OFFER_ENDPOINT`
  mounts `GET /oid4vci/wallet/credential_offer?credential_offer=...` (or
  `credential_offer_uri=...`), the wallet endpoint the spec lets an issuer
  send offers to. It is unauthenticated by nature, so it only exists when
  asked for; every request it makes still goes through `OutboundPolicy`,
  and storage still requires a trusted issuer. `IDENTITY_HUB_OID4VCI_OFFER_TX_CODE`
  sets the Transaction Code it answers with (conformance testing only).
  `IDENTITY_HUB_EXTRA_ROOT_CERTS` adds a PEM trust anchor for outbound TLS.

### OID4VCI wallet conformance

The `oid4vci-conformance` CI job (`ci/oidf/run.sh`) runs the OpenID
Foundation conformance suite, pinned at `release-v5.3.3` and using its
prebuilt images, next to a release build of the Credential Service, and
drives the `oid4vci-1_0-wallet-test-plan` module
`oid4vci-1_0-wallet-test-credential-issuance` with variants: pre-authorized
code, offer by value, issuer initiated, `private_key_jwt`, DPoP, plain
`vci` profile, `sd_jwt_vc`, unencrypted, immediate issuance. The suite acts
as the issuer and delivers its offer to the hub's Credential Offer Endpoint
through its headless browser. `ci/oidf/build-config.py` derives the plan
config from the suite's own `vci-wallet-test-config-plain.json`, with the
hub's DID key as `client.jwks`. The suite's nginx gets a certificate for
`localhost.emobix.co.uk` from a throwaway CA the hub trusts via
`IDENTITY_HUB_EXTRA_ROOT_CERTS`. The plan only offers `sd_jwt_vc` or `mdoc`, so this
exercises the protocol exchange, not storage. The suite has not been run
from the development sandbox (its registry and build dependencies were
unreachable there); the CI job is its first run.

Not done for OID4VCI: the Authorization Code flow, deferred and batch
issuance, the Notification Endpoint, encrypted requests/responses, and
storing formats other than `vc+jwt` and `jwt_vc_json`.

## Credential formats

`CredentialFormat` (`identity-hub-core/src/credential.rs`) has one value per
DCP profile, and `JwtCredential` reads the issuer, types, subject and validity
of either, so that intake, presentation and the wallet have one code path.

- **VC 2.0** (`vc20-bssl/jwt`, EDC's `VC2_0_JOSE`), the default. The JWT payload
  is the credential, with `typ: vc+jwt`. A presentation is a `typ: vp+jwt` JWT
  whose payload is the presentation and holds each credential as an
  `EnvelopedVerifiableCredential`. EDC's hub signs that once more, inside an
  `EnvelopedVerifiablePresentation`, by default; this hub doesn't, because the
  DCP TCK reads the plain one only and EDC 1.0.0 reads both. EDC before 1.0 may
  not.
- **VC 1.1** (`vc11-sl2021/jwt`, `VC1_0_JWT`): the credential is the `vc` claim.
  All of it is behind the `vc11` feature, on by default.
- **One presentation per data model**, as DCP's profiles require. With nothing
  to present, `presentation` is an empty array, as in EDC.
- **A label may not contradict the payload.** The delivery `format` is the
  profile's alias, as in EDC (it was `jwt` until 2026-12-25). `jwt`,
  `jwt_vc_json` and `vc+jwt` are accepted too.

Tests: `tests/vc_data_model_2.rs`, and the DCP TCK once per profile.

## Issuer Admin API

**2026-10-14.** Issuer-service mode gains the operator API the governance
console (`ds-authority-governance-ui`) drives, implementing
`governance/api-contract.md` section 1 - shaped like Eclipse EDC
IdentityHub's Issuer Admin API `v1alpha`. Routes in
`identity-hub-http/src/admin.rs`, state in `identity-hub-http/src/issuer.rs`,
end-to-end coverage (real `did:web` holder with a Storage API) in
`identity-hub-http/tests/issuer_admin_api.rs`. Flags and the endpoint table
are in `README.md`.

What is real:

- **A separate, token-gated listener.** `identity_hub_http::build_admin`
  returns a router only for an Issuer Service with a non-empty admin token
  (deny by default); `cli.rs` serves it on `IDENTITY_HUB_ADMIN_BIND`, loopback by
  default. The bearer check runs before routing, with a constant-time
  comparison and a case-insensitive scheme name, so unknown paths are
  `401` too; with the token, unknown paths, wrong methods and bad path
  encodings all answer JSON `{"error"}` (404/405/400). `{pc}` is decoded from any
  base64 flavour and must equal `IDENTITY_HUB_PARTICIPANT_CONTEXT_ID`.
- **Credential definitions** replace `AppState::supported_credential`. The
  catalog drives `GET /metadata`, the DCP Credential Request API (`400` on
  an unknown id), and the OID4VCI credential configurations. Deleting a
  definition still needed by a SUBMITTED or APPROVED process is `409`.
- **Holders and approval.** A DCP request from a DID with no holder record
  creates one, `approved` (`IDENTITY_HUB_HOLDER_APPROVAL=auto`, the default and the
  TCK's flow) or `pending` (`manual`). A pending holder's issuance process
  waits as `SUBMITTED`; approving the holder moves every such process to
  `APPROVED` and spawns delivery through the same
  `deliver_issued_credential` path (and `delivery_semaphore`) as before;
  rejecting moves them to `REJECTED` (and stops APPROVED ones still queued
  for delivery) and refuses that DID's later requests `403`. Status decisions and process transitions happen in one
  holders -> requests critical section, so a request racing an approval is
  never stranded in `SUBMITTED`.
- **Issuance processes** are the old request records, in the same bounded,
  oldest-evicted `RequestTable` (`MAX_TRACKED_REQUESTS`). A process is
  `DELIVERED` when the holder's Storage API accepts the `CredentialMessage`,
  `ERRORED` (with `errorDetail`) on any failure. DCP `GET /requests/{id}`
  maps them onto RECEIVED/ISSUED/REJECTED.
- **Issued credentials and revocation.** Each VC gets a record, before it is
  sent, and a random index in a 131072-bit list, its own for as long as it has
  a record; the VC carries the matching entry. The one list is served in both
  shapes on the public API, as a JWT signed with the issuer key:
  `GET /statuslist/bitstring` (a `BitstringStatusListCredential`, valid 24 h,
  signed again after 12 h) for VC 2.0 and `GET /statuslist/revocation` (a
  `StatusList2021Credential`) for VC 1.1. Each is cached until the next
  revocation.

Bounded like everything else reachable from outside:

- **Holders: `issuer::MAX_HOLDERS` (4096), refusal not eviction.** Any
  party that can host a `did:web` document creates a holder record just by
  sending a Credential Request, so without a cap the registry is unbounded
  memory growth. Eviction is not an option: forgetting a `rejected` record
  would let that DID straight back in, and forgetting a `pending` one would
  silently drop an operator's work item. The cost of refusal is a **DoS
  lever**: whoever controls 4096 DIDs (cheap - one web server can host any
  number of `did:web` paths) fills the registry, after which every
  *new* DID gets `503`. **Known limit:** holders can't be deleted yet (the
  contract has no endpoint for it). Without a vault a restart empties the
  registry; with one it doesn't, so a full registry stays full, and the data
  about a holder (its DID, name and properties) can't be erased.
  Existing holders are unaffected. A real deployment would need holder
  deletion/expiry of never-approved pending records, or rate limiting in
  the gateway in front of the public API.
- **Credential Requests: at most 16 distinct ids**
  (`MAX_REQUEST_CREDENTIALS`, after deduplication), a `holderPid` of 256 bytes
  (`MAX_HOLDER_PID_BYTES`) and an access token of 16 KiB
  (`MAX_ACCESS_TOKEN_BYTES`), else `400`: the last two are saved.
- **Issuance processes.** The request table (`MAX_TRACKED_REQUESTS`)
  evicts only terminal (DELIVERED/ERRORED/REJECTED) records, oldest first.
  SUBMITTED processes wait on an operator and are never evicted by other
  callers' traffic; instead they have their own caps - 8 per holder
  (`MAX_PENDING_PROCESSES_PER_HOLDER`) and 1024 in total
  (`MAX_PENDING_PROCESSES`) - over which a new request is `503`. APPROVED
  processes are in flight and are not evicted either; if the table is ever
  full of non-terminal records, a new request is `503`.
- **Status list indexes** are freed when a credential could not be sent, and
  some time after it expired (see "Persistent issuer state"). A holder whose
  Storage API always fails does hold indexes until then, like one that answers
  `200`: failing gains it nothing. Once all 131072 are taken, deliveries fail
  `ERRORED`.
- Definitions at `MAX_CREDENTIAL_DEFINITIONS` (256), query pages at 500,
  filters at 16 criteria.

Simplified or not implemented:

- **In memory only without a vault.** Changes to the configured definitions,
  holders (with the properties their credentials are filled from), processes,
  issued-credential records and the status list are then lost on restart, and
  so are the keys that signed the credentials. See "Persistent issuer state".
- **Single tenant.** One participant context; there is no participant
  CRUD, only `GET /v1alpha/participants/{pc}`.
- **Suspend/resume are not implemented** (not routed); revocation is the
  only status change, and it is permanent.
- **Definitions are partly evaluated** - see the catalog entry in "What's
  simplified or stubbed".
- **An index is given again** only after its credential could not be sent, or
  after its record was deleted, some time after it expired. So no two valid
  credentials share one, whatever a holder answered.
- **OID4VCI issuance skips holder approval, by design.** The operator's
  pre-authorized offer is the approval for that redemption (decided
  2026-10-17). Since the 2026-10-16 audit (E1) the credential still carries
  a `credentialStatus`, gets a holder record (per `IDENTITY_HUB_HOLDER_APPROVAL`), a
  `DELIVERED` issuance process (`holderPid` `oid4vci`) and an
  issued-credential record the admin API can revoke, and a rejected holder
  is refused with `credential_request_denied`.
- **Stale token on manual approval.** With `IDENTITY_HUB_HOLDER_APPROVAL=manual`,
  delivery forwards the `token` claim the holder sent with its original
  request (DCP step 7). Those tokens are short-lived (typically 5 minutes),
  and an operator may approve hours later, so a holder that checks the
  forwarded token will refuse the delivery and the process ends `ERRORED`
  (the credential keeps its record: the hub can't tell a refusal from a
  failure after storing it). The holder then has to send a new
  Credential Request, which, now that it is approved, is delivered at once.
  Approval does not, and cannot, refresh the holder's token.
- **Rejecting a holder** moves its SUBMITTED processes to `REJECTED`, and
  also any APPROVED process whose delivery task has not started yet
  (queued on the delivery semaphore). A delivery that has started checks the
  holder again as it records the credential, just before sending it: if the
  holder was rejected by then, also before a restart, nothing is sent and the
  process ends `ERRORED`. A rejection after that finds the credential on
  record, to be revoked. OID4VCI checks and records in one step too.

## What's out of scope for this bootstrap

- **The Verifier role.** This project never queries anyone else's
  Presentation API; it only answers queries against its own store.
- **Running the TCK's `*.issuance.issuer` package** against this project's
  own Issuer Service mode. The Issuer Service's Credential Request API and
  asynchronous delivery path are implemented and spec-shaped (see above),
  but not yet checked against the real TCK the way the Credential Service
  mode is.
- **A holder-driven response to a Credential Offer.** `POST /offers`
  acknowledges an offer; nothing follows up with a `CredentialRequestMessage`
  in response.
- **Changing a key without a restart**, or on a date set in advance (see "Changing a key").
- **Presentation Exchange `presentationDefinition` support** — genuinely
  rejected with `501 Not Implemented` rather than silently accepted or
  faked (see "What's implemented").
- **A live dataspace control plane, HSM, or persistent credential store.**

## DCP TCK conformance snapshot

**Both profiles pass 54/54 (2026-12-25).** `tests/dcp_tck.rs` runs the kit once
with `vc20-bssl/jwt`, the default of its December 2026 images, and once with
`vc11-sl2021/jwt`. The runs described below were all with the latter.

**Run against a real, locally running `eclipsedataspacetck/dcp-tck-runtime:latest`
container — 2026-09-20, final result: full conformance, 54/54.** Eight
changes today, in order: real per-request authorization added to the
Storage API and Credential Offer API; `verify_bearer_token` gaining
`iss == sub`/`nbf`/`capabilityInvocation`/`jti`-replay checks;
scope-escalation enforcement added to `presentation_query` against the
caller's own nested access-token grant; the Storage API's credential store
and Credential Offer API's accepted-offer record rebuilt on a
Contreforts-backed semantic RDF graph (orthogonal to TCK conformance — see
"Provenance: Contreforts"); an `iat`-in-the-future check added to
`verify_bearer_token`; a trusted-issuer allow-list check added to the
Storage API and Credential Offer API; real message-content/business-logic
validation added to both; and finally, genuine authentication of the
nested `token` claim itself (signature verification plus a confused-deputy
binding check), closing the last two gaps (see "What's simplified or
stubbed" for the full account of each). Not fabricated: `tests/dcp_tck.rs`
boots this crate's real Credential Service in-process and drives the
actual, official TCK container against it via `testcontainers`, exactly as
it runs in CI. The 0-failure result was reproduced identically **three**
times in a row (54/54 `SUCCESSFUL`, byte-identical test sets, zero
failures every run) before being written down here.

Scoped to the Credential Service test packages
(`org.eclipse.dataspacetck.dcp.verification.presentation.cs` +
`....issuance.cs`), per the SUT matrix above:

| Test package | Total | Passed | Failed |
|---|---:|---:|---:|
| `presentation.cs` (VPP) | 23 | 23 | 0 |
| `issuance.cs` (CIP) | 31 | 31 | 0 |
| **Total** | **54** | **54** | **0** |

**Reconfirmed unchanged after a ninth, later change the same day** (see
"What's simplified or stubbed"'s "Deny-by-default read authorization plus
issuer authority" bullet): an independent security audit found three
gaps in the model behind the eighth change's nested-token authentication
that no TCK test exercises (a missing grant read as unrestricted access, a
self-signed token from a non-authoritative issuer, and this hub's own STS
minting tokens its own verifier rejected). Fixing them was re-run against
the same real TCK container and reproduced the identical 54/54 result
three more times — the security fix closed real, TCK-invisible gaps, not
TCK regressions, and did not change this table.

**Reconfirmed unchanged again after a tenth, later change the same day**
(see "What's simplified or stubbed"'s "Outbound request confinement plus
timeouts" bullet): the same independent security audit's remaining
findings — pre-auth SSRF via unvalidated `did:web` resolution, a second
SSRF via an unvalidated issued-credential delivery endpoint, and no timeout
on any outbound call — were fixed by a deny-by-default host allow-list
(`identity_hub_http::outbound::OutboundPolicy`) plus a connect/total
timeout on the shared `reqwest` client, none of which any TCK test
exercises either. This was the highest-regression-risk change of the two
security-audit passes, since the fix's entire mechanism sits directly on
top of the real TCK's own `host.docker.internal`-pinned resolution path
(see "A real networking gotcha" above) — so the real TCK was re-run
repeatedly while building it, not just once at the end. Reproduced the
identical 54/54 result three times after landing; did not change this
table either.

**Reconfirmed unchanged again after an eleventh, later change the same
day** (see "What's simplified or stubbed"'s "Storage API deny-by-default
posture plus a closed credential-format set" bullet): the same independent
security audit's remaining HIGH finding — an empty `trusted_issuer_dids`
meaning "trust everyone" instead of "trust nobody", and a non-`"jwt"`
credential `format` skipping proof verification entirely and being stored
unverified (a signing oracle via `handlers::build_presentation`) — was
fixed without touching the real TCK's own explicit SUT configuration
(`dataspacetck.did.issuer` was never empty, and every format label the TCK
puts on the wire contains `"jwt"`, confirmed from `/app/tck-runtime.jar`,
not guessed). Reproduced the identical 54/54 result three times after
landing; did not change this table either.

**Reconfirmed unchanged again after a twelfth, later change the same day**
(see "What's simplified or stubbed"'s "Bounded, evicting growth for the
three process-lifetime structures a remote caller can grow" bullet): the
same independent security audit's remaining MEDIUM finding — `AppState::
seen_jti`, `AppState::requests`, and the credential graph's accepted
batches/offers all grew for the lifetime of the process with nothing
capping or evicting them — was fixed with caps (4096/2048/2048/2048)
generous enough that nothing the real TCK does ever approaches them: a full
run produces a few hundred tokens and a few dozen batches/requests, three
orders of magnitude below the smallest cap. Verified, not assumed — the
real TCK was re-run against the fixed build and reproduced the identical
54/54 result three times; did not change this table either.

**Reconfirmed unchanged again after a thirteenth, later change the same
day** (see "What's simplified or stubbed"'s "`--insecure-http` can now
actually be turned off" bullet): the same independent security audit's
last remaining finding — a bare `bool` `insecure_http` CLI field that no
command line could ever set to `false`, leaving this binary no way to do
HTTPS `did:web` resolution at all — was fixed by switching the field to
`clap::ArgAction::Set`. The real TCK's own `Config` is built by
`Config::for_test`, not the CLI, so this change touches no code path the
TCK exercises; re-run against the fixed build twice, reproducing the
identical 54/54 result both times, confirming rather than assuming that.
Did not change this table.

`tests/dcp_tck.rs`'s `dcp_tck_reports_full_credential_service_conformance`
now asserts the TCK's own reported failure set is genuinely empty — not a
count check, an assertion against the actual set of failing test method
names the TCK's own stack traces name, which happens to be empty. Before
the eighth change, this test asserted an **exact set** of 2 known
failing test names (`EXPECTED_FAILURES`, now retired — see that test's own
doc comment for why keeping an always-empty constant around would serve no
purpose): `cs_04_03_03_idTokenInvalidIssuerSub` and
`cs_05_04_invalidTokenNotAuthorized`, both closed by this change.

**What closed the last two failures — one gap, two severities: nested-access-token
authentication.** The nested `token` claim (the actual
Verifiable-Presentation access token a caller forwards inside its outer
Self-Issued ID Token, per `base.protocol.md`) already had its `scope` claim
read and enforced (closing `cs_05_04_01_02_invalidScopeEscalationRequest` in
an earlier change today), but its signature was never verified, and nothing
bound it back to the outer envelope's own caller. Confirmed by reading
`PresentationFlowSection4Test`/`PresentationFlowSection5Test` and
`SecureTokenServerImpl` in `eclipse-dataspacetck/dcp-tck`, not guessed from
test names: `idTokenInvalidIssuerSub`'s outer envelope is perfectly valid
(`iss == sub == thirdPartyDid`, genuinely signed, correctly audienced), but
the nested access token it forwards was minted bound (`aud`) to the
*verifier*'s DID, not `thirdPartyDid` — a confused-deputy forward a
scope-only check can't catch, since the forwarded token's `scope` claim is
itself genuine. `invalidTokenNotAuthorized`'s nested token, the literal
`"faketoken"`, isn't a JWS at all — this bootstrap's old scope check simply
couldn't decode it and fell back to *no* restriction, rather than rejecting
the request. Fixed by a new `auth::verify_nested_access_token`
(`identity-hub-http/src/auth.rs`): it resolves the nested token's own `iss`
DID, verifies its JWS signature (the same primitives `verify_bearer_token`
already uses for the outer envelope), checks it hasn't expired, and checks
its `aud` claim equals the outer envelope's own caller — any failure now
rejects the whole request outright. See "What's simplified or stubbed"
("Nested-access-token authentication (confused-deputy fix)") for the full
account, including a latent test-fixture gap this surfaced and fixed in
`presentation_scope_enforcement.rs`.

What's genuinely proven working by the **54 passing tests**: everything
every previous snapshot proved (real `did:web` hosting and
Credential-Service-endpoint discovery, the Storage/Offer APIs'
authorization rejections for every *shape*-level token defect, all four
endpoints' `iss == sub`/`nbf`/`iat`/`capabilityInvocation`/`jti`-replay
checks, the trusted-issuer allow-list, and the Storage/Offer APIs' full
message-content/business-logic validation) plus, new in this snapshot: the
Presentation API genuinely authenticating a caller's nested access token —
rejecting a forwarded (confused-deputy) grant and an undecodable one alike
— rather than trusting or best-effort-reading it. Real, TDD'd, and
TCK-confirmed, not assumed: see `tests/nested_access_token_authentication.rs`
for the same two closing assertions made directly against the HTTP layer,
without a TCK/Docker dependency, alongside regression guards that a
correctly-bound nested token, an expired one, and a bare envelope with no
nested token at all all behave exactly as they should.

Run it yourself: `cargo test -p identity-hub-http --test dcp_tck --
--ignored --nocapture` (needs Docker). See `tests/dcp_tck.rs`'s module doc
comment for the full methodology and the networking gotcha its
configuration works around. For the HTTP-layer-only, no-Docker-needed
coverage of the authorization behavior, see
`cargo test -p identity-hub-http --test storage_offer_auth` (per-request
authorization itself), `cargo test -p identity-hub-http --test
si_token_validation` (the outer-envelope token-content checks, including
`iat`), `cargo test -p identity-hub-http --test
presentation_scope_enforcement` (the scope-escalation check), `cargo test
-p identity-hub-http --test trusted_issuer_allowlist` (the trusted-issuer
allow-list check), `cargo test -p identity-hub-http --test
message_content_validation` (the message-content/business-logic checks),
`cargo test -p identity-hub-http --test
nested_access_token_authentication` (the nested-token authentication
check), `cargo test -p identity-hub-http --test nested_token_authorization`
(the deny-by-default read authorization plus issuer-authority checks),
`cargo test -p identity-hub-http --test outbound_request_confinement` (the
outbound host allow-list plus timeout checks), and `cargo test -p
identity-hub-http --test storage_write_default_posture` (the Storage API's
deny-by-default trusted-issuer posture plus the closed credential-format
set, including a real-binary-spawn regression guard).

## Continuous integration

`.github/workflows/ci.yml` runs three jobs on every push/PR to `main`:

- **`quality`** — `cargo fmt --all -- --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, `cargo test --workspace` (which does not
  run `dcp_tck.rs`'s `#[ignore]`d test). No Docker needed.
- **`dcp-tck`** — the DCP TCK conformance test described above, on
  `ubuntu-latest` (Docker preinstalled). Gating, not `allow-failure`: as of
  2026-09-20 it asserts genuine full conformance (the TCK's own reported
  failure set is empty) on the Credential Service scope this project
  targets, so any real regression fails the job the same way it would fail
  an all-green expectation anywhere else — no categorized-failure-set
  bookkeeping is needed anymore now that there is nothing left to
  categorize (see "DCP TCK conformance snapshot").
- **`oid4vci-conformance`** — the OpenID Foundation OID4VCI wallet test
  plan against the Credential Service (see "OID4VCI wallet conformance").

Unlike `ds-sql-dps-rs`'s pinned `dps-tck-runtime:1.3.0`, this job pins
`dcp-tck-runtime:latest` — the exact version documented as available in
this task's own brief, with no numbered release tag published at the time
of writing. This is a real, accepted risk: an upstream image update could
shift `EXPECTED_FAILURES` without a corresponding change here, in which
case this job would (correctly) start failing until a maintainer re-runs
the TCK, reconciles the new failure set, and updates both this file and
`tests/dcp_tck.rs` together.

## Layout

```
ds-identity-hub-rs/
  crates/
    identity-hub-core/     Domain types: DID/service-identity construction,
                            VPP/CIP wire-message shapes, the
                            Contreforts-backed credential store's public
                            surface (CredentialStore, wrapping
                            identity-hub-graph), scope-to-type matcher, the
                            embedded STS. Built on ds-dcp-core-rs.
      tests/
        bounded_credential_store.rs
                            Confirms CredentialStore inherits
                            identity-hub-graph's MAX_CREDENTIAL_BATCHES cap
                            through its own public surface (store/all/
                            credentials_of_types) - the shape POST
                            /credentials actually goes through (2026-09-20
                            security audit, MEDIUM - real HTTP not needed,
                            drives the store directly).
        saved_credential_store.rs
                            A store loaded from its records is the same, cap
                            included; what can't be saved isn't kept.
    identity-hub-graph/    Embedded RDF store: accepted credential
                            batches and accepted credential offers as real,
                            SPARQL-addressable triples. Own domain types
                            (CredentialBatch/CredentialEntry/AcceptedOffer),
                            independent of identity-hub-core - see
                            "Provenance: Contreforts" above.
      src/
        vocab.rs            Namespace IRIs: real W3C Verifiable Credentials
                            terms plus this project's own ds: predicates.
        model.rs            Plain input/output domain structs.
        store.rs             CredentialGraph: open_in_memory, add_batch/
                            batches/batch, add_offer/offers/offer,
                            credentials_of_types, trim_oldest (the
                            MAX_CREDENTIAL_BATCHES/MAX_ACCEPTED_OFFERS
                            oldest-first eviction, 2026-09-20 security
                            audit, MEDIUM).
      tests/
        bounded_graph_growth.rs
                            add_batch/add_offer bounded-growth red-then-green
                            plus low-volume/oldest-first-eviction guards
                            (2026-09-20 security audit, MEDIUM - no Docker/
                            TCK needed).
    identity-hub-contreforts/
                            Implements contreforts_core::ContrefortsConnector
                            for identity-hub-graph's CredentialGraph, with
                            its own minted EntityKinds and declaration.ttl.
      src/
        lib.rs               CredentialGraphConnector.
        declaration.ttl      Self-description, SHACL-validated.
      tests/
        declaration_validates.rs   Validates declaration.ttl against
                            Contreforts' own real SHACL meta-shapes.
    identity-hub-http/     axum HTTP surface (Credential Service + Issuer
                            Service modes) and the dcp-tck conformance test.
      src/
        config.rs          Mode/Config: which role, bind address, own
                            did:web host, STS credentials, scope pattern,
                            trusted-issuer allow-list, known-holder-pid
                            allow-list, operator-supplied extra outbound
                            hosts, Issuer Admin API settings (admin bind/
                            token, participant context id, holder
                            approval policy).
        state.rs           AppState: identity, STS-party identity, store,
                            reqwest client (host.docker.internal override,
                            connect/total timeouts), the derived
                            OutboundPolicy, the capped SeenJtiCache/
                            RequestTable (MAX_SEEN_JTI/MAX_TRACKED_REQUESTS)
                            and delivery_semaphore
                            (MAX_IN_FLIGHT_DELIVERIES).
        auth.rs             Self-Issued ID Token validation, plus the
                            separate trusted-issuer allow-list check.
        outbound.rs          OutboundPolicy: deny-by-default outbound-host
                            allow-list (host-only match, no wildcard/CIDR)
                            checked before every DID resolution/delivery/
                            catalog-fetch call.
        validation.rs        Message-content/business-logic validation:
                            CredentialMessage status allow-list, known-
                            holderPid check, embedded-credential proof
                            verification, CredentialOfferMessage
                            non-empty/catalog checks.
        handlers.rs         All public HTTP routes for both modes,
                            including issuance delivery and the
                            revocation list endpoints.
        issuer.rs           Issuer governance state: credential catalog,
                            holder registry, issuance-process/issued-
                            credential records, status list, QuerySpec.
        persistence.rs      Saves the issuer's state in the vault.
        admin.rs            Issuer Admin API routes, and the token of the
                            admin listener.
        commands.rs         the commands of cli.rs over the admin API.
        settings.rs         the settings, kept by contreforts-config (settings.ttl
                            declares them)
        main.rs             `identity-hub`: cli.rs and nothing else.
        cli.rs              start, `config import|show`,
                            `identity set|remove|change-key|purge`;
                            also runs the one-off Contreforts round-trip
                            proof at startup (Credential Service mode).
      tests/
        dcp_tck.rs               Real dcp-tck-runtime conformance test.
        admin_commands.rs        The commands, over the admin API and on the
                                  command line (the program itself).
        issuer_admin_api.rs      Issuer Admin API contract, approval flow,
                                  StatusList2021 revocation (real HTTP, no
                                  Docker/TCK needed).
        persistent_issuer_state.rs
                                  The issuer's state across restarts, crashes
                                  and failed writes.
        dcp.tck.properties       TCK config, copied into the container.
        storage_offer_auth.rs    Storage/Offer API authorization rejection
                                  cases (real HTTP, no Docker/TCK needed).
        si_token_validation.rs   iss==sub/nbf/capabilityInvocation/jti-replay
                                  checks (real HTTP, no Docker/TCK needed).
        presentation_scope_enforcement.rs
                                  Scope-escalation enforcement against the
                                  caller's own granted scope (real HTTP, no
                                  Docker/TCK needed).
        trusted_issuer_allowlist.rs
                                  Trusted-issuer allow-list check on the
                                  Storage/Offer APIs (real HTTP, no
                                  Docker/TCK needed).
        message_content_validation.rs
                                  Message-content/business-logic checks on
                                  the Storage/Offer APIs (real HTTP, no
                                  Docker/TCK needed).
        nested_access_token_authentication.rs
                                  Nested access-token authentication
                                  (signature + confused-deputy binding
                                  check) on the Presentation API (real
                                  HTTP, no Docker/TCK needed).
        nested_token_authorization.rs
                                  Deny-by-default read authorization plus
                                  issuer-authority checks on the
                                  Presentation API (2026-09-20 security
                                  audit Findings 1, 2, 9 — real HTTP, no
                                  Docker/TCK needed).
        outbound_request_confinement.rs
                                  Outbound host allow-list plus timeout
                                  checks (2026-09-20 security audit
                                  Findings 4, 5, 6 — real HTTP, no
                                  Docker/TCK needed).
        storage_write_default_posture.rs
                                  Storage API deny-by-default trusted-issuer
                                  posture plus the closed credential-format
                                  set, including a real-binary-spawn
                                  regression guard (2026-09-20 security
                                  audit, remaining HIGH finding — real HTTP,
                                  no Docker/TCK needed).
        bounded_state_growth.rs
                                  AppState::seen_jti/requests bounded-growth
                                  red-then-green plus low-volume/oldest-
                                  first-eviction guards (2026-09-20 security
                                  audit, remaining MEDIUM finding — real
                                  HTTP, no Docker/TCK needed).
  vendor/
    contreforts-core/      Git submodule (contreforts-ai/contreforts-core),
                            pinned to commit edbffff - the same commit
                            ds-control-plane-rs vendors. Provides the
                            ContrefortsConnector trait and, via its nested
                            declaration/ crate, the SHACL meta-shape
                            validator identity-hub-contreforts's test uses.
```

## Building and testing

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                  # fast, no Docker
cargo test -p identity-hub-http --test dcp_tck -- --ignored --nocapture   # needs Docker
```

## Running it

See the README, "Running it" and "Settings". Two defaults are for local tests:
`IDENTITY_HUB_INSECURE_HTTP` is `true`, and an empty
`IDENTITY_HUB_KNOWN_HOLDER_PIDS` accepts any `holderPid` (this service keeps no
credential requests to know them from). An empty
`IDENTITY_HUB_TRUSTED_ISSUER_DIDS` trusts nobody, and
`IDENTITY_HUB_STS_CLIENT_SECRET` has no default.
