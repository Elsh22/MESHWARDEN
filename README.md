# MESHWARDEN

**A zero-trust, offline-capable distributed compute mesh for disconnected, degraded, intermittent, and limited-bandwidth (DDIL) environments, written in pure Rust.**

<!-- TODO photo: lab setup of the old x86 machines the mesh runs on -->

> Status: proof of concept, under active development. The cryptographic, wire, and identity foundations are implemented and tested. Session authentication is being built now. Nodes do not yet run as a mesh. See [Status](#status) and [Roadmap](#roadmap).

## Why

Field and edge networks lose connectivity, run on whatever hardware is at hand, and cannot assume a reachable cloud, certificate authority, or package mirror. MESHWARDEN explores what a compute mesh looks like when it is built for those conditions from the start:

- **Zero trust.** A network connection conveys no trust. Peers prove a mesh identity before anything they say is acted on.
- **Offline-capable.** No dependency on an always-on central service.
- **Runs on old x86 hardware.** The build target is static `x86_64-unknown-linux-musl` binaries with no C dependencies, so a node is a single file to copy onto a machine.
- **Crypto-agile.** Every cryptographic value is tagged with its algorithm, so algorithms can change (including toward post-quantum) without rewriting the system.

**Explicit non-goal:** autonomous weaponization. MESHWARDEN is infrastructure for resilient, authenticated compute, not a weapons system.

## Architecture

The workspace is a set of small crates with strict dependency direction. The diagram shows the crates that contain real code today and their dependency edges, taken from each crate's `Cargo.toml`. Arrows point from a crate to what it depends on.

```mermaid
flowchart TD
    SESSION["mw-session"] --> IDENTITY["mw-identity"]
    SESSION --> PROTO["mw-proto"]
    SESSION --> CRYPTO["mw-crypto"]
    IDENTITY --> PROTO
    IDENTITY --> CRYPTO
    PROTO --> CRYPTO
    TRANSPORT["mw-transport"] --> PROTO
    TRANSPORT --> RUSTLS["rustls + rustls-rustcrypto"]
```

| Layer | Crate | Role |
|---|---|---|
| Crypto boundary | `mw-crypto` | The only crate allowed to use primitive crypto crates. Defines `AlgId`, algorithm-tagged `Signature` and `Digest`, `Signer` and `Verifier` traits, Ed25519, and SHA-256. Depends on no other `mw-*` crate. |
| Wire | `mw-proto` | Length-delimited frames with a big-endian header, wire versioning, postcard payloads (ADR-015), allocation-safe `BoundedBytes` and `BoundedVec`, `Hello`, and the authentication messages `AuthInit`, `AuthResponse`, `AuthConfirm`, and `AuthTranscriptV1`. |
| Identity | `mw-identity` | `NodeId` derived from the node's public key, the node `Keystore`, and the identity-bound capability certificate `NodeCertificate` with a canonical, bounded wire form. |
| Transport | `mw-transport` | TLS 1.3 using the pure-Rust `rustls-rustcrypto` provider (ADR-016), with `mw-proto` framing on top. Every stream is wrapped in an `Unauthenticated<S>` marker type. |
| Session | `mw-session` | Mesh authentication over TLS with channel binding (ADR-017). Currently a scaffold for the pure `AuthMachine`. |

The rest of the workspace is in place as placeholders so that crate boundaries exist before code does:

- Library crates: `mw-policy`, `mw-task`, `mw-audit`, `mw-discovery`, `mw-trust`, `mw-sandbox`, `mw-store`, `mw-telemetry`, `mw-testkit`
- Binaries: `mw-agent`, `mw-ca`, `mw-control`, `mw-cli`, `mw-sim`
- Example workloads: `wl-sensor-agg`, `wl-maptile`, `wl-montecarlo`, `wl-telemetry`, `wl-challenge`

<!-- TODO photo: diagram or screenshot of a multi-node demo once the mesh runs -->

## Status

Status is based on the code in this repository, not on plans.

| Crate | Status | What exists |
|---|---|---|
| `mw-crypto` | Done for the PoC | `AlgId` registry with compile-time drift guard, Ed25519 sign and verify, SHA-256, secret-key zeroize, algorithm-mismatch rejection. Other registry entries (X25519, SHA-384, ML-KEM-768, ML-DSA-87, SLH-DSA-128s) are reserved codes only. |
| `mw-proto` | Done through Slice 3 | Frame codec, wire version, `Hello`, bounded decode types, authentication messages, and a frozen `AuthTranscriptV1` golden vector. |
| `mw-identity` | Done through Slice 2 | `NodeId` with canonical 34-character text form, `Keystore`, `NodeCertificate` sign, verify, and canonical wire encode and decode with bounds checked before allocation. |
| `mw-transport` | In progress (slice 1) | TLS 1.3 over an in-process `tokio::io::duplex` with a throwaway development certificate. Confidential but **not yet mutually authenticated**; nothing may make trust decisions on this channel. |
| `mw-session` | In progress (Slice 4) | Crate created with the `machine` module scaffold and its purity check. The authentication state machine is not implemented yet. |
| Other library crates, binaries, workloads | Not started | Generated placeholders (`cargo new` templates). |

Testing-obligation coverage for ADR-017, row by row, is tracked in [`docs/07-roadmap.md`](docs/07-roadmap.md#testing-obligation-coverage).

## Quickstart

### Prerequisites

- [rustup](https://rustup.rs). The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (Rust 1.97.1 with `rustfmt`, `clippy`, and the `x86_64-unknown-linux-musl` target), and rustup installs it automatically on first use.
- Linux on x86_64 for the static musl build. Other hosts can build and test natively and skip the musl step.
- Optional: [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) for the supply-chain check in [`deny.toml`](deny.toml).

### Build and test

```bash
git clone https://github.com/Elsh22/MESHWARDEN.git
cd MESHWARDEN

# Build every crate and target
cargo build --workspace --all-targets --locked

# Run the full workspace test suite
cargo test --workspace --locked

# Static binaries (Linux x86_64 host)
cargo build --workspace --locked --target x86_64-unknown-linux-musl
```

The musl target is statically linked through [`.cargo/config.toml`](.cargo/config.toml) (`-C target-feature=+crt-static`).

### The build gate

Every commit must pass one script:

```bash
bash xtask/gate.sh

# On a host that cannot link the musl target (for example macOS)
MW_SKIP_MUSL=1 bash xtask/gate.sh
```

It runs, in order: `cargo fmt --check`, the full workspace build, the full workspace tests, the static musl build, the crypto-boundary check, the no-fixed-size-crypto-arrays check, the `mw-session` structural checks from ADR-017, and `cargo deny check` when `cargo-deny` is installed. Crate-local test runs never count as passing the gate.

## Repository layout

```
.
├── crates/          Library crates (mw-crypto, mw-proto, mw-identity, mw-transport, mw-session, placeholders)
├── bin/             Binaries: mw-agent, mw-ca, mw-control, mw-cli, mw-sim (placeholders)
├── workloads/       Example workloads (placeholders)
├── xtask/           Build gate and structural check scripts
├── docs/
│   ├── adr/         Architecture Decision Records
│   ├── spec/        Normative schemas: algorithm registry, wire registry
│   ├── 07-roadmap.md      Sequencing, current position, test coverage
│   └── traceability.md    Requirement to ADR traceability spine
├── lab/             Placeholders for benchmarks, network emulation, demos, results
├── ops/loop/        Task queue and procedure for the development loop
├── deny.toml        cargo-deny policy (bans, licenses, advisories, sources)
├── rust-toolchain.toml
└── Cargo.toml       Workspace definition
```

## Architecture Decision Records

Decisions are written as ADRs before the code that depends on them. The ADR files currently in the repository:

| ADR | Title | Status |
|---|---|---|
| [ADR-015](docs/adr/015-wire-serialization-codec.md) | Wire serialization codec is postcard | Accepted, with Erratum 1 |
| [ADR-016](docs/adr/016-rustls-crypto-provider.md) | rustls CryptoProvider is rustls-rustcrypto (PoC) | Accepted |
| [ADR-017](docs/adr/017-mesh-identity-tls-channel-binding.md) | Mesh Identity Authentication and TLS Channel Binding | Accepted, Revision 6 |

The [ADR index](docs/adr/README.md) also records which decisions are coupled and cannot change independently. Normative schemas live in [`docs/spec/algorithm-registry.md`](docs/spec/algorithm-registry.md) and [`docs/spec/wire-registry.md`](docs/spec/wire-registry.md).

## Security model

The design rules below are enforced by code, tests, or the build gate, not only by documentation.

- **Crypto-agility boundary.** Only `mw-crypto` may depend on primitive crypto crates. `xtask/check-crypto-boundary.sh` fails the gate if any other crate declares one.
- **Algorithm tagging.** Every crypto-bearing value carries an `AlgId`. Verifiers reject a signature tagged with a different algorithm (`AlgMismatch`).
- **No fixed-size crypto arrays on the wire.** Wire types use variable-length bounded types with exact-length checks. `xtask/check-no-fixed-crypto-arrays.sh` enforces this in `mw-proto` and has its own self-test.
- **Bounds before allocation.** Declared lengths and counts are checked before memory is allocated. Tests feed tiny inputs that declare enormous lengths and assert they are rejected without a large allocation.
- **No C-backed crypto.** TLS uses the pure-Rust `rustls-rustcrypto` provider. The gate fails if `aws-lc` or `ring` is reachable from `mw-transport` or `mw-session`.
- **Injected clocks.** Library code never reads the system clock. Certificate validity and session expiry take `now` as an explicit input. `mw-session::machine` must also perform no I/O, timers, or entropy, and `xtask/check-machine-purity.sh` enforces the textual part of that rule.
- **Identity bound to key.** A certificate's subject must equal the `NodeId` derived from its public key, checked on both sign and verify. A wrong issuer key is reported as `IssuerKeyMismatch` before signature verification.
- **Frozen encodings.** Canonical encodings are proven with byte-literal golden vectors (`certificate_signing_bytes`, `AuthTranscriptV1`) that must never change.
- **No trust from a connection.** Until ADR-017 authentication lands, transport streams are typed `Unauthenticated<S>` so they cannot be mistaken for an authenticated session.
- **Pinned supply chain.** `Cargo.lock` is tracked and `deny.toml` defines the cargo-deny policy.

Every security claim must name the test that proves it. Negative tests assert the exact error variant, and bound tests cover both the exact bound and bound + 1.

## Roadmap

From [`docs/07-roadmap.md`](docs/07-roadmap.md). These items are planned, not implemented.

- **Slice 4: `mw-session::machine`** (in progress). The pure authentication state machine, with named tests for reflection, cross-session replay, MITM relay, role confusion, unknown-key-share, validity, algorithm, node id, ordering, and session expiry rows of ADR-017.
- **Slice 5: `mw-session::driver`.** Async driver that owns the TLS stream, enforces pre-authentication bounds, refuses TLS 1.2, and rejects resumption and 0-RTT.
- **Open decision:** where `Hello` is exchanged relative to `AUTH_INIT`, to be settled in an ADR-017 revision before Slice 5.
- **After Slice 5:** revisit the `Unauthenticated<S>` API once the driver's access pattern is proven.
- **Post-quantum signatures:** not decided. A migration will be evaluated in its own ADR.
- **Mesh services, binaries, and workloads:** the placeholder crates (discovery, trust, policy, tasks, sandbox, storage, audit, telemetry) and binaries are not yet sequenced in the roadmap.

## Development approach

- Documentation leads code: an ADR or spec change comes before the code that depends on it.
- Work happens in small slices, one crate or bounded concern at a time, each reviewed against committed source before the next is scoped.
- Contributor rules and invariants are summarized in [`CLAUDE.md`](CLAUDE.md) and [`.cursor/rules/`](.cursor/rules).

## License

No license file has been added yet.

## Author

Hussein Elshowaya ([@Elsh22](https://github.com/Elsh22))
