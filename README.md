# Identity Hub

*(repo/product: `ds-identity-hub-rs`)*

A from-scratch Rust implementation of a **DCP Identity Hub**: a
[Decentralized Claims Protocol (DCP)](https://eclipse-dataspace-dcp.github.io/decentralized-claims-protocol/)
**Credential Service** implementing both DCP sub-protocols, plus a minimal
**Issuer Service** implementing one of them:

> "This section defines a protocol for storing and presenting Verifiable
> Credentials and other identity-related resources. The Verifiable
> Presentation Protocol covers the following aspects: Endpoints and message
> types for storing identity resources belonging to a Holder in a
> Credential Service; Endpoints and message types for resolving an
> identity Resource; Secure token exchange for restricting access to
> Credential Service endpoints."
> — [`verifiable.presentation.protocol.md`](https://github.com/eclipse-dataspace-dcp/decentralized-claims-protocol/blob/main/specifications/verifiable.presentation.protocol.md)

> "The Credential Issuance Protocol defines the endpoints and message types
> for requesting Verifiable Credentials from a Credential Issuer."
> — [`credential.issuance.protocol.md`](https://github.com/eclipse-dataspace-dcp/decentralized-claims-protocol/blob/main/specifications/credential.issuance.protocol.md)

It is the Rust-native counterpart to `vendor/identity-hub` (the vendored
Eclipse EDC IdentityHub Java reference tracked by the `dataspace` study
repo per ADR-0008), the same way
[`ds-catalog-broker-rs`](https://github.com/ds-labs-org/ds-catalog-broker-rs)
is a from-scratch Rust counterpart to Eclipse EDC's Federated Catalog
module.

## Role and serving surfaces

Two process modes, selected by the setting `IDENTITY_HUB_MODE`
(`credential-service` or `issuer-service`):

- **Credential Service** — both DCP sub-protocols: the **Verifiable
  Presentation Protocol**'s Resolution API (`POST /presentations/query`,
  answering scope-based queries with real signed Verifiable Presentations)
  and the **Credential Issuance Protocol**'s Storage API (`POST
  /credentials`, accepting issued credentials) and Credential Offer API
  (`POST /offers`).
- **Issuer Service** — the Credential Issuance Protocol only: the
  Credential Request API (`POST /credentials`), Credential Request Status
  API (`GET /requests/<id>`), and Issuer Metadata API (`GET /metadata`),
  plus asynchronous delivery of issued credentials to a requester's own
  Credential Service, a public revocation list for each credential format
  (see below), and - on a separate, token-protected
  listener - the **Issuer Admin API** the governance console drives (see
  below).

Both modes also host a `did:web`-resolvable DID document
(`GET /<segment>/did.json`) and a minimal Secure Token Service (`POST
/sts/token`, an OAuth2 `client_credentials`-grant-shaped endpoint that
mints real ES256-signed Self-Issued ID Tokens **in this participant's
name**). It is what the participant's control plane gets its tokens from, as
EDC's does; whoever has its client secret can act as the participant.

### OpenID for Verifiable Credential Issuance (OID4VCI 1.0), side by side

Each mode also speaks
[OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
on the same port, next to DCP (Pre-Authorized Code flow, `vc+jwt` or `jwt_vc_json`,
`jwt` key proofs), unless built without the `oid4vci` feature:

- **Issuer Service = OID4VCI Credential Issuer** — `GET
  /.well-known/openid-credential-issuer`, `GET
  /.well-known/oauth-authorization-server` (it is its own Authorization
  Server), `POST /oid4vci/token`, `POST /oid4vci/nonce`, `POST
  /oid4vci/credential`, and `GET /oid4vci/offers/<id>` (offers by
  reference). It issues the same signed credential the DCP Credential
  Request API delivers.
- **Credential Service = OID4VCI Wallet** — `POST /oid4vci/wallet/offers`
  redeems an offer from any OID4VCI issuer and stores the credential in the
  same store the DCP Storage API writes to, so it is immediately
  presentable over DCP's `POST /presentations/query`.

Creating an offer (`POST /oid4vci/offers` on the Issuer Service) and asking
the wallet to redeem one are operator actions neither spec defines; both
require HTTP Basic auth with the configured STS client credentials. The
wallet keeps the DCP side's posture: outbound allow-list on every request,
and only credentials from a trusted issuer (one of `IDENTITY_HUB_TRUSTED_ISSUER_DIDS`, or
one the trusted issuers registry accredits for the credential's type),
genuinely signed and bound to this Credential Service's own DID, are stored.

Against third-party issuers the wallet also uses DPoP when the issuer
advertises it and `private_key_jwt` client authentication when it has
`IDENTITY_HUB_OID4VCI_CLIENT_ID`. `IDENTITY_HUB_OID4VCI_OFFER_ENDPOINT` mounts the spec's
Credential Offer Endpoint (`GET /oid4vci/wallet/credential_offer`), off by
default. CI runs the OpenID Foundation conformance suite's OID4VCI wallet
test plan against it (`ci/oidf/run.sh`).

### Trusted issuers registry

Behind the `trusted-issuers-registry` Cargo feature, off by default
(`cargo build --features identity-hub-http/trusted-issuers-registry`;
without it the hub refuses the registry settings and has no registry dependency).
With the URL in `IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY` (and optionally
`IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY_DID`, which defaults to the `did:web` of the
URL's host), a Credential Service takes its "Verify Trust" decisions from
the dataspace's
[trusted issuers registry](https://github.com/ds-labs-org/ds-trusted-issuers-registry-rs)
instead of the static `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` list, which is then not
consulted. It fetches the registry's signed snapshot, verifies it against
the key in the registry's DID document (both through the outbound
allow-list, to which the registry's hosts are added), and checks locally:

- Storage API: the caller must be trusted for every delivered credential's
  type, and each credential's own `iss` for its type.
- Credential Offer API: the caller must be trusted for every offered
  credential type.
- OID4VCI wallet: the issued credential's `iss` must be trusted for the
  type it is filed under.

The snapshot is refreshed after a quarter of its lifetime, so a suspension
in the registry reaches the hub within about a quarter of the registry's
snapshot TTL. Without a snapshot that verifies and has not expired, nobody
is trusted; a failed refresh keeps the cached snapshot until it expires.

### Persistent keys and state

By default a restart loses the hub's keys, the issuer's holders, credential records
and revocation list, and the credentials a Credential Service received. A vault,
an encrypted directory, keeps them. Received credentials are deleted 7 days after
they expire (`IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`).

```sh
(umask 077; head -c 32 /dev/urandom > /etc/identity-hub/vault.key)   # once
IDENTITY_HUB_VAULT_PATH=/var/lib/identity-hub/vault \
IDENTITY_HUB_VAULT_KEY_FILE=/etc/identity-hub/vault.key \
  identity-hub config import
```

The settings are kept without it (see "Settings"). One vault
per running hub, on a local disk. Back up the vault and the key file
separately: together they give the private keys, and without the key file the
identities are lost.

**Restoring a backup undoes the revocations made since**: revoke those
credentials again. It also loses the credentials received since, and **brings back the
keys replaced since, stolen or not**: change such a key again before the hub is reachable.
If a change can't be saved (a full disk), the hub answers `500` and refuses all changes until it is
restarted.

**Upgrading from a version before 2026-12-28:** the hub changed its storage engine, and
refuses the old settings store and the old vault. Convert each once, with the hub
stopped. The key files stay the same, and the old directories are only read:

```sh
cargo install --locked --git https://github.com/contreforts-ai/contreforts-oxdb --rev 45c207fa83b9ad16c0ab72b788f9bbf0265cb90c contreforts-oxdb-convert
contreforts-oxdb-convert config <settings store> <new settings store> --key <its key file>
contreforts-oxdb-convert hub-vault <vault> <new vault> --key <its key file>
```

Then move the new directories to the place of the old ones, and delete the old ones once
the hub works: they hold the same keys.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for exactly what's implemented,
simplified, or out of scope, and for a real, date-stamped conformance run
against the official
[Eclipse Dataspace TCK for DCP](https://github.com/eclipse-dataspacetck/dcp-tck).

### Changing a key

With a vault, `identity-hub identity change-key <DID>` gives a DID a new key, `#dsp-key-2` and so on, for the next
start. The hub logs its DID when it starts, and it is the `id` of its DID document.

- **Planned**, the default: what the old key signed stays valid. Its public part is in the DID document until the last
  credential that it signed has expired, and at least a day after that start. Its private part is erased from the vault,
  but **the backups of the vault still have it**.

  Others may keep the DID document for a while (EDC: 5 minutes by default), and refuse a key that is not in theirs. So
  change the key over the admin API, while the hub runs: it publishes the new key at once, and signs with the old one
  until it restarts. **Restart it once they have all read the document again.** Changed on the command line, with the hub
  stopped, the new key signs as soon as it is published, and what it signs may be refused at first.
- **`--compromised`**, when somebody else may have the key: at the next start no old key is in the DID document, so
  **nothing that they signed is valid any more**. Restart at once, as the hub uses the old key until then.
  - The key of the issuer: issue its credentials again. `POST /credentials/query` finds them by the key that signed them:
    `{"filterExpression": [{"operandLeft": "keyId", "operator": "=", "operandRight": "<DID>#dsp-key"}]}`. They stay
    `active` in the answer: that only says that nobody revoked them. A holder that is this hub forgets those that it has
    when it receives a new one from this issuer. Until then it presents them, and verifiers refuse them.
  - The key of a holder: its credentials are still valid, as they name the DID and not the key.

A holder with an OID4VCI client id (`IDENTITY_HUB_OID4VCI_CLIENT_ID`, or `oid4vciClientId` for one identity among several)
authenticates with this key: after either change, give its new public key to the issuers that registered the old one.

After a change, an earlier version of the hub refuses to start with the vault: it only knows the first key of a DID.

### Several identities in one process

Behind the `multi-did` Cargo feature, off by default
(`cargo build --features identity-hub-http/multi-did`). One process then
hosts an issuer and any number of holders, under one domain. They share the
listener and the vault. Each has its own DID, key, token service, client secret
and credentials. Their names and paths are kept with the settings:

```sh
export CONFIG_STORE_PATH=… CONFIG_STORE_KEY_FILE=…   # see "Settings"
# What applies to all. No IDENTITY_HUB_MODE.
IDENTITY_HUB_DID_HOST=participant.example IDENTITY_HUB_INSECURE_HTTP=false \
IDENTITY_HUB_TRUSTED_ISSUER_DIDS=did:web:participant.example:id:issuer \
  identity-hub config import
# Each identity. The variable is its client secret, which is never an argument.
IDENTITY_HUB_STS_CLIENT_SECRET=… identity-hub identity set issuer role=issuer-service
IDENTITY_HUB_STS_CLIENT_SECRET=… identity-hub identity set matrix role=credential-service
IDENTITY_HUB_STS_CLIENT_SECRET=… identity-hub identity set participant role=credential-service didPath=/
identity-hub
```

| Identity | DID | DID document | Endpoints |
| --- | --- | --- | --- |
| `matrix` | `did:web:participant.example:id:matrix` | `/id/matrix/did.json` | `/dcp/matrix/…` |
| `participant`, `didPath=/` | `did:web:participant.example` | `/.well-known/did.json` | `/dcp/participant/…` |

| Field | Default | What it is |
| --- | --- | --- |
| `role` | required | `credential-service`, or `issuer-service` (one at most) |
| `didPath` | `/id/<name>` | the path of the DID, `/` for the domain itself. It can't be changed: that would be another DID |
| `endpointPath` | `/dcp/<name>` | what comes before each endpoint, `sts/token` included. That of an issuer can't be changed, nor its `role`: the credentials it issued say where its revocation lists are |
| `stsClientId` | the name | the client of its token service |
| `trustedIssuerDids` | the setting for all | whose credentials it accepts. Refused with a trusted issuers registry, which says it for all |
| `knownHolderPids` | any | see the setting of that name |
| `oid4vciClientId` | none | the OAuth client its wallet authenticates as, with its own key |

The changes apply at the next start. `identity remove` forgets an identity but
the vault keeps its key and its credentials: the same DID set again has them, under
any name and client secret, and until then `IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`
does not apply to them.

`identity purge <DID>` erases them from the vault, for good: the key, the credentials
received and, for an issuer, its holders, records and revocation list. What the DID
signed can't be verified any more, and the same DID set again has a new key. It refuses
the DID of an identity: remove that first. Stop the hub, whose vault it is, or use the
admin API. **The backups of the vault still have them.**

An issuer that was alone in its hub keeps its DID with `didPath=/issuer-service`, but
its endpoints move under its `endpointPath`: the revocation lists of the credentials it
issued before are no longer where these say. Wait until they have expired.

With OID4VCI, the metadata of an issuer at `/dcp/issuer` is at
`/.well-known/openid-credential-issuer/dcp/issuer` and
`/.well-known/oauth-authorization-server/dcp/issuer`, as those specifications
say. `<endpointPath>/sts/token` is for the identity's own component: don't route
it from outside.

## Admin API

With an admin token (`IDENTITY_HUB_ADMIN_TOKEN`) the hub, in either mode, has an API for
its operator on a listener of its own, `IDENTITY_HUB_ADMIN_BIND` (default
`127.0.0.1:8182`). No token, no listener. Each command of the program has an endpoint
there:

| Command | Endpoint (under `/v1alpha`) | Body, and answer |
|---|---|---|
| `config show` | `GET /settings` | `200 {"settings": {name: value}, "secrets": [name], "identities": [...]}`: of a secret, only that it is set |
| `config import` | `PATCH /settings` | `{name: value}`, where `null` removes; `200 {"kept": [name], "removed": [name]}` |
| `identity set NAME` | `PATCH /identities/{name}` | `{field: value}`, where `null` is the default and `stsClientSecret` the secret; `200` + the identity and its `did` |
| `identity remove NAME` | `DELETE /identities/{name}` | `200 {"name", "did"}`; `404` |
| `identity change-key DID` | `POST /vault/change-key` | `{"did": DID, "compromised": true or false}`; `200 {"keyId"}`, and this key is in the DID document at once; `404` if the vault has no key of it |
| `identity purge DID` | `POST /vault/purge` | `{"did": DID}`; `204`; `404` if the vault has nothing of it; `409` while an identity has it, or the hub hosts it |

The names are those of "Settings", and the fields those of "Several identities in one
process". `identity set`, `remove` and `purge` need its feature, `multi-did`; "Changing a
key" is for any hub that has a vault. As with the commands, **the
changes apply at the next start**, and what could not start is refused (`400`) and changes
nothing. Two differences:

- `IDENTITY_HUB_ISSUER_CONFIG` and `IDENTITY_HUB_EXTRA_ROOT_CERTS` are given as the content
  itself, JSON and PEM, not as the path of a file.
- A name that is not a setting is refused.

Every request needs `Authorization: Bearer <admin token>`, else `401`. Errors are JSON
`{"error"}`; `503` means that a command has the settings open: try again. Whoever has the
token can change all the settings and erase a DID that is not hosted: keep the listener
where only the operator reaches it.

An Issuer Service has the following there too.

## Issuer Admin API (issuer-service mode)

An operator API over the Issuer Service's credential catalog, holders,
issuance processes and issued credentials, shaped like Eclipse EDC
IdentityHub's Issuer Admin API `v1alpha` so the same governance console can
drive either. The contract it implements is `governance/api-contract.md`,
section 1; tests are in `crates/identity-hub-http/tests/issuer_admin_api.rs`.

- **Separate listener**, `IDENTITY_HUB_ADMIN_BIND` (default `127.0.0.1:8182`), started
  only when an admin token is set (`IDENTITY_HUB_ADMIN_TOKEN`). No token, no listener.
- Every request needs `Authorization: Bearer <admin token>`; otherwise
  `401 {"error": ...}`. All errors are JSON `{"error"}`: `400` malformed or
  invalid body, `404` unknown id, `409` duplicate or rule violation, `500`
  the change could not be saved, `503` a capped table is full.
- Single tenant: `{pc}` is the base64 (standard or url-safe, padded or
  not) of `IDENTITY_HUB_PARTICIPANT_CONTEXT_ID` (default `issuer`, i.e. `aXNzdWVy`);
  anything else is `404`.
- `.../query` endpoints take an EDC QuerySpec (`offset`, `limit` default 50
  capped at 500, `filterExpression` with `=` only, `sortField`,
  `sortOrder`) and return a plain JSON array. Timestamps are unix seconds.

| Method and path (under `/v1alpha/participants/{pc}`) | Result |
|---|---|
| `GET ` (the prefix itself) | participant `{participantContextId, did, state}` |
| `POST /credentialdefinitions` | `201`; `409` duplicate id |
| `PUT /credentialdefinitions` | `200`; `404` unknown id |
| `GET /credentialdefinitions/{id}` | `200` / `404` |
| `DELETE /credentialdefinitions/{id}` | `204` / `404` / `409` while a SUBMITTED or APPROVED process uses it |
| `POST /credentialdefinitions/query` | `200 [...]` |
| `POST /holders` | `201`, created `approved`; `409` duplicate holderId or did |
| `PUT /holders` | `200` (updates `name`/`properties`) / `404` |
| `GET /holders/{holderId}` | `200` / `404` |
| `POST /holders/query` | `200 [...]` |
| `POST /holders/{holderId}/approve` | `200`; its SUBMITTED processes -> APPROVED, delivery starts |
| `POST /holders/{holderId}/reject` | `200`; its SUBMITTED processes -> REJECTED |
| `GET /issuanceprocesses/{id}` | `200` / `404` |
| `POST /issuanceprocesses/query` | `200 [...]` |
| `POST /credentials/query` | `200 [...]` |
| `GET /credentials/{id}/status` | `200 {"status": "active"\|"revoked"}` / `404` |
| `POST /credentials/{id}/revoke` | `200` + record (idempotent); sets the status-list bit |

The catalog starts with the definitions of `IDENTITY_HUB_ISSUER_CONFIG` (see
"Which credentials are issued"). `GET /metadata` lists every definition, and a DCP
Credential Request naming an unknown definition id is `400`.

`IDENTITY_HUB_HOLDER_APPROVAL=auto|manual` (default `auto`) decides what a Credential
Request from a DID with no holder record does: `auto` creates the holder
`approved` and delivers immediately (the DCP TCK flow, unchanged); `manual`
creates it `pending` and the issuance process waits as `SUBMITTED` until an
operator approves or rejects the holder. A rejected holder's requests are
refused `403`; once 4096 holders exist, an unknown DID gets `503`. Holders
can't be deleted yet, nor can their data: with a vault, not by a restart either.
A request may name at most 16 distinct credential ids, with a `holderPid` of at
most 256 bytes and an access token of at most 16 KiB (`400` otherwise), and
at most 8 requests per holder (1024 in total) may wait for approval at
once (`503` otherwise).
`GET /requests/{id}` maps SUBMITTED/APPROVED to `RECEIVED`, DELIVERED to
`ISSUED`, and ERRORED/REJECTED to `REJECTED`.

Every credential names its bit in a public revocation list, a JWT
(`application/vc+jwt`) signed with the issuer key. The list has 131072 bits,
most significant bit first, and is served in the shape of each data model:

| Credential | Entry | List |
|---|---|---|
| VC 2.0 | `BitstringStatusListEntry` | `<base>/statuslist/bitstring`, valid 24 hours |
| VC 1.1 | `StatusList2021Entry` | `<base>/statuslist/revocation` |

Bits are given at random. A record is made before its credential is sent; its
`deliveryConfirmed` is `false` while the hub doesn't know that the holder has
it: after a timeout, or any answer but a 2xx. It can be revoked like any other.
Its `keyId` is the key that signed it.
Over OID4VCI `deliveryConfirmed` is always `true`, since the credential is the
answer to the holder's own request. A credential that could not be sent leaves
no record. Records are deleted 7 days after their credential expires
(`IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS`), which frees their bit.

All of this state is lost on restart, unless the hub has a vault (see
"Persistent keys and state").

## Crates

- `identity-hub-core` — domain types: `did:web` service-identity
  construction, DCP's Verifiable Presentation Protocol / Credential
  Issuance Protocol wire-message shapes, OID4VCI 1.0 wire shapes and
  key-proof checks (`oid4vci`), an in-memory accepted-credential
  store, a DCP scope-to-credential-type matcher, and a minimal in-memory
  Secure Token Service. Built on
  [`ds-dcp-core-rs`](https://github.com/ds-labs-org/ds-dcp-core-rs)'s
  role-agnostic compact-JWS and `did:web` primitives — see
  `ARCHITECTURE.md`, "Provenance" for how that crate relates to
  `ds-catalog-broker-rs`.
- `identity-hub-identities` — the identities of one process and their paths,
  as `contreforts-config` keeps them. Only in builds with `multi-did`.
- `identity-hub-http` — the `axum` HTTP surface for both process modes,
  the `identity-hub` binary, and the real `dcp-tck-runtime` conformance
  test (`tests/dcp_tck.rs`).

Reference material: the DCP specification
([`eclipse-dataspace-dcp/decentralized-claims-protocol`](https://github.com/eclipse-dataspace-dcp/decentralized-claims-protocol)),
its conformance suite
([`eclipse-dataspacetck/dcp-tck`](https://github.com/eclipse-dataspacetck/dcp-tck)),
and the real Java reference implementation
([`eclipse-edc/IdentityHub`](https://github.com/eclipse-edc/IdentityHub),
vendored read-only at `dataspace/vendor/identity-hub`). Study and research
behind this rewrite lives in the
[`dataspace`](https://labs.deepthought-solutions.net/Deepthought-Solutions/dataspace)
repo (`docs/spikes/`, `docs/adr/`, `authority/`).

## Layout

```
crates/
  identity-hub-core/       domain types (did:web identities, DCP wire
                            messages, credential store, scope matcher, STS)
  identity-hub-identities/ the identities of one process (`multi-did`)
  identity-hub-http/       HTTP surface, binary, and TCK conformance test
    src/
      config.rs             Mode/Config, and how the settings make one
      settings.rs            the settings, kept by contreforts-config
      state.rs               shared application state
      auth.rs                 Self-Issued ID Token validation
      handlers.rs             all DCP HTTP routes, both modes
      oid4vci.rs              OID4VCI issuer + wallet routes
      cli.rs                  the program: start, config import, config show
      commands.rs             these commands over the admin API
      main.rs                 `identity-hub`: cli.rs and nothing else
    tests/
      dcp_tck.rs              real dcp-tck-runtime conformance test
      dcp.tck.properties      TCK config bind-mounted into the container
      edc.rs                  issuance to and from Eclipse EDC 1.0.0
```

## Building and testing

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                                    # fast, no Docker
cargo test -p identity-hub-http --test dcp_tck -- --ignored --nocapture   # needs Docker
cargo test -p identity-hub-http --test edc -- --ignored --nocapture       # needs Docker
```

## Running it

Give the hub its settings once, with `config import`, then start it:

```bash
cargo build --release -p identity-hub-http
export CONFIG_STORE_PATH=/var/lib/identity-hub/config
export CONFIG_STORE_KEY_FILE=/etc/identity-hub/config.key
(umask 077; head -c 32 /dev/urandom > "$CONFIG_STORE_KEY_FILE")   # once

# A Credential Service (VPP + CIP). Without a trusted issuer it refuses every
# credential and offer with 401.
IDENTITY_HUB_MODE=credential-service \
IDENTITY_HUB_STS_CLIENT_SECRET=change-me-too \
IDENTITY_HUB_DID_HOST=localhost:8080 \
IDENTITY_HUB_TRUSTED_ISSUER_DIDS=did:web:some-issuer.example:issuer \
  identity-hub config import
identity-hub
```

An Issuer Service (CIP only), with a store of its own, the Issuer Admin API on
127.0.0.1:8182 and holders approved by hand:

```bash
IDENTITY_HUB_MODE=issuer-service \
IDENTITY_HUB_STS_CLIENT_SECRET=change-me-too \
IDENTITY_HUB_BIND=0.0.0.0:8081 IDENTITY_HUB_DID_HOST=localhost:8081 \
IDENTITY_HUB_ADMIN_TOKEN=change-me IDENTITY_HUB_HOLDER_APPROVAL=manual \
  identity-hub config import
identity-hub
curl -s -H 'Authorization: Bearer change-me' http://127.0.0.1:8182/v1alpha/participants/aXNzdWVy
```

### Settings

The settings are kept by
[`contreforts-config`](https://github.com/contreforts-ai/contreforts-config) in
the directory `CONFIG_STORE_PATH`, the secrets encrypted with the key in
`CONFIG_STORE_KEY_FILE`: 32 random bytes that "others" have no access to. Those
two variables (and `RUST_LOG`) are the only ones the hub reads when it starts.

- `identity-hub config import` keeps the settings given as variables, removes
  those given empty and leaves the others. It changes nothing if the result is not
  valid; the vault and its key file are only looked at when the hub starts. A
  running hub uses it from its next start.
- `identity-hub config show` prints them; of a secret, only that it is set.

The "Admin API" does both too, while the hub runs.

A hub without settings does not start, nor one that is given a variable of the
table with another value than the kept one, even an empty one: it would be
ignored.

| Variable | Default | Meaning |
|---|---|---|
| `IDENTITY_HUB_MODE` | required | `credential-service` or `issuer-service` |
| `IDENTITY_HUB_BIND` | `0.0.0.0:8080` | address to listen on |
| `IDENTITY_HUB_DID_HOST` | `localhost:<port>` | the `host[:port]` others reach the hub at; it is part of its DID |
| `IDENTITY_HUB_INSECURE_HTTP` | `true` | use HTTP, not HTTPS, for every `did:web` and the hub's own endpoints. Set `false` outside tests |
| `IDENTITY_HUB_STS_CLIENT_ID` | `tck-client` | client of the token service and the OID4VCI operator endpoints |
| `IDENTITY_HUB_STS_CLIENT_SECRET` | required | its **secret** |
| `IDENTITY_HUB_VAULT_PATH`, `IDENTITY_HUB_VAULT_KEY_FILE` | none | see "Persistent keys and state" |
| `IDENTITY_HUB_CREDENTIAL_RETENTION_DAYS` | `7` | days after a credential expires when it, or the issuer's record of it, is deleted; at least 1 |
| `IDENTITY_HUB_ALLOW_RESOLVE_HOSTS` | none | more hosts the hub may send requests to |
| `IDENTITY_HUB_EXTRA_ROOT_CERTS` | none | PEM **files** of more certificate authorities to trust |
| `IDENTITY_HUB_ADMIN_TOKEN` | none | **secret** bearer token of the admin API; without it there is none |
| `IDENTITY_HUB_ADMIN_BIND` | `127.0.0.1:8182` | address of the admin API |
| Credential Service | | |
| `IDENTITY_HUB_TRUSTED_ISSUER_DIDS` | none | issuers whose credentials and offers are accepted |
| `IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY` | none | URL of the registry that says it instead (feature `trusted-issuers-registry`) |
| `IDENTITY_HUB_TRUSTED_ISSUERS_REGISTRY_DID` | the `did:web` of its host | the registry's DID |
| `IDENTITY_HUB_KNOWN_HOLDER_PIDS` | any | the `holderPid`s accepted |
| `IDENTITY_HUB_SCOPE_PATTERN` | the DCP TCK's | regular expression that finds the credential type in a scope |
| `IDENTITY_HUB_OID4VCI_CLIENT_ID` | none | OAuth client the wallet authenticates as |
| `IDENTITY_HUB_OID4VCI_OFFER_ENDPOINT` | `false` | mount the wallet's Credential Offer Endpoint |
| `IDENTITY_HUB_OID4VCI_OFFER_TX_CODE` | none | **secret** Transaction Code it answers with, for conformance tests |
| Issuer Service | | |
| `IDENTITY_HUB_ISSUER_CONFIG` | a `MembershipCredential` | JSON **file** of the credentials to issue |
| `IDENTITY_HUB_HOLDER_APPROVAL` | `auto` | `auto` or `manual`: what happens to unknown DIDs |
| `IDENTITY_HUB_PARTICIPANT_CONTEXT_ID` | `issuer` | the one `{pc}` the admin API answers to |

Lists are separated by commas, and spaces around a value are dropped. The paths of
the vault must be absolute. Of the settings that name files, the content is
kept: import again when a file changes. The vault's key file is read at each
start. A build refuses the settings of a feature it is without.

**Upgrading from the command-line options:** there are none left.
`--did-host H` is `IDENTITY_HUB_DID_HOST=H`, and so on, except that the mode is
`IDENTITY_HUB_MODE` and the options that could be repeated are now lists, with an
`S` at the end. The variables that were read before keep their names, and must be
imported too. The vault stays as it is.

### Which credentials are issued

The file given as `IDENTITY_HUB_ISSUER_CONFIG` lists the
credential types this issuer issues and what each says about its holder, as in
[`examples/issuer-config.json`](examples/issuer-config.json). The model and the
field names are those of EDC IdentityHub's issuer.

- **`attestations`** are sources of data about a holder. `holder` gives the
  `properties` an operator set on the holder (`POST`/`PUT /holders`); `static`,
  which EDC doesn't have, gives the `claims` of its `configuration`, the same
  for everyone. If a definition uses two that give the same name, the later one
  counts.
- **`credentialDefinitions`** are the types: `id`, `credentialType`, `validity`
  in seconds (default 3600), the `attestations` it draws on and its `mappings`.
  `format` is `VC2_0_JOSE` (the default) or `VC1_0_JWT`; EDC's `profile`
  (`vc20-bssl/jwt`, `vc11-sl2021/jwt`) says the same. `additionalContext` adds
  JSON-LD contexts to the credential, for its own terms.
- **`mappings`** copy one value each, from `input` to `output`, both dotted
  paths. An `output` starts with `credentialSubject.`. With `required`, a holder
  without the value gets no credential.

A credential that would have no claims is not issued: over DCP its process ends
`ERRORED` with the reason in `errorDetail`, over OID4VCI the wallet gets
`credential_request_denied`. A file that has a mistake in it is not imported. `rules` are not supported and are refused in the file; the admin
API stores them, unevaluated.

Without a file, the hub issues a `MembershipCredential` with
`membership.status` `Active`
([`default-issuer-config.json`](crates/identity-hub-http/src/default-issuer-config.json)).
The admin API changes the definitions, until the next restart or, with a vault,
for good: they then win over the file. It can only use attestations that are in
the file.

### VC 2.0 and VC 1.1

The hub issues, stores and presents credentials of both DCP profiles:
`vc20-bssl/jwt` (VC Data Model 2.0, the default) and `vc11-sl2021/jwt`
(VC Data Model 1.1). A holder with both gets one presentation for each.

VC 1.1 is legacy, behind the `vc11` Cargo feature, which is on by default.
Without it the hub neither issues, stores nor presents VC 1.1 credentials, has
no StatusList2021 endpoint, and refuses an `IDENTITY_HUB_ISSUER_CONFIG` that
asks for `VC1_0_JWT`. See "Leaving features out" to build it that way.

**Upgrading:** a definition that names no format was issued as VC 1.1 until
2026-12-25, and is now VC 2.0. Add `"format": "VC1_0_JWT"` to keep it as it was.

### Leaving features out

Three Cargo features are on by default, and can be left out of a build:

| Feature | Without it |
|---|---|
| `vc11` | VC 2.0 credentials only |
| `oid4vci` | DCP only: neither the issuer's nor the wallet's OID4VCI endpoints exist, and the hub refuses the `IDENTITY_HUB_OID4VCI_*` settings |
| `vault-oxdb` | nothing is kept across restarts, and the hub refuses the `IDENTITY_HUB_VAULT_*` settings. The settings themselves are still kept, in an encrypted store of the same kind |

`--no-default-features` leaves them all out; name those to keep:

```sh
cargo build --release -p identity-hub-http --no-default-features                                    # none
cargo build --release -p identity-hub-http --no-default-features --features oid4vci,vault-oxdb      # no VC 1.1
cargo build --release -p identity-hub-http --no-default-features --features vc11,vault-oxdb         # no OID4VCI
cargo build --release -p identity-hub-http --no-default-features --features vc11,oid4vci            # no vault
```

OID4VCI round trip between the two. Give the Credential Service the setting
`IDENTITY_HUB_TRUSTED_ISSUER_DIDS=did:web:localhost%3A8081:issuer-service` so it accepts
what that Issuer Service signs; `<id>:<secret>` is `IDENTITY_HUB_STS_CLIENT_ID`/
`IDENTITY_HUB_STS_CLIENT_SECRET` (the secret is required; the id defaults to `tck-client`):

```bash
# 1. Issuer operator mints an offer (add "tx_code": true for a PIN).
curl -s -u <id>:<secret> -H 'content-type: application/json' \
  -d '{}' http://localhost:8081/oid4vci/offers
# 2. Hand its "offer_uri" (plus "tx_code" if any) to the wallet.
curl -s -u <id>:<secret> -H 'content-type: application/json' \
  -d '{"offer": "openid-credential-offer://?credential_offer_uri=..."}' \
  http://localhost:8080/oid4vci/wallet/offers
```

## License

Apache-2.0, matching upstream Eclipse EDC. See [LICENSE](LICENSE).
