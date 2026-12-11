# MESHWARDEN autonomous queue

Base: 09dfd51. Harness commit 385188a, then workspace cargo fmt 09dfd51, which already fixed the fmt drift, so T0 skips its devcert formatting step and records that. The musl gate step is skipped locally (MW_SKIP_MUSL=1) because macOS cannot link the Linux musl target; it runs on Linux later. ADR-017 Revision 6.

## Decisions in force (maintainer-confirmed)
- Slice numbering: bounded decode = 1/1b, certificates = 2a/2b, auth wire
  messages = 3, mw-session::machine = 4, mw-session::driver = 5.
- Certificate decode and validation errors are mapped to session errors by the
  machine (Slice 4). ADR-017 "Division of responsibility" says the machine
  performs certificate validation, so MalformedCertificate, LimitExceeded from
  certificate bounds, PeerCertificateNotValidAt, IssuerKeyMismatch, and
  SubjectKeyMismatch are machine-level. Framing-level errors (MalformedMessage,
  UnknownMessageType, cumulative pre-auth bytes) stay with the driver (Slice 5).
- The machine takes `policy_max_session_duration` as an input. No default value
  is chosen in Slice 4.
- Durations and times in mw-session are u64 Unix seconds, matching NodeCertificate valid_from/valid_until. policy_max_session_duration is a u64 seconds input (core::time is banned by the purity check). Computing session_valid_until must never wrap: use checked or saturating arithmetic and test the u64::MAX edge.
- NodeId (crates/mw-identity/src/node_id.rs) keeps its in-memory `prefix: [u8; NODE_ID_PREFIX_LEN]`. It is not a wire or spec field: NodeId serializes only as its 34-char text form (collect_str / deserialize_str), so crypto-boundary.mdc does not apply. Do not flag or change it. Record in the T9 memo for ADR-017 Rev 7.
- T3 local certificate (confirmed 2026-12-06): `LocalCertificate::from_wire_bytes` decodes the node's own certificate before the machine exists, so a bad local certificate fails with that constructor's `mw_identity::Error`, never as a peer error.
- T3 local certificate check (confirmed 2026-12-06): the AuthMachine constructors verify the local certificate against `issuer_public_key` and `now` before sending anything, and fail with a new local-side `AuthError` variant that is clearly not a peer error. Adding that variant is in scope; it is not a wire or spec change.
- T3 auth_version (confirmed 2026-12-06): v1 is the literal 1 from the ADR-017 `AuthTranscriptV1` block, a constant inside mw-session::machine with a doc note that it belongs in mw-proto later. Moving it is a wire-constant change and stays maintainer-only. Record in the T9 memo.
- T3 encoding error (confirmed 2026-12-06): keep `AuthError::Encoding` even though no v1 input reaches it, so the machine never panics. Its doc says it is unreachable in v1 and why.
- T3 node ids (confirmed 2026-12-06): node ids never travel on the wire, so both come from certificate subjects. The ADR parse and subject checks still run but cannot fail at machine level. Tests record those rows as unreachable rather than faking them. Record in the T9 memo for ADR-017 Rev 7.
- Overnight run (confirmed 2026-12-06): stop at T9 as written. Do not start Slice 5. Commits stay local; the maintainer pushes.
- Slice 5 authorized (confirmed 2026-12-08) for T10 to T14 below. ADR-017 is Revision 7: Hello option C, cumulative pre-auth bytes, and the other memo decisions are normative there; cite the ADR, not this file. Demo config defaults: policy_max_session_duration 3 600 s, handshake timeout 10 s. T15 onward also needs the maintainer answers listed in T15's Needs line.
- T13 post-authentication codes (confirmed 2026-12-09, option C of the T13 BLOCKED note): wire-registry allocation rule 4 binds mw-session after authentication too. No application message code exists yet, so `recv_frame` delivers no application frame: `0x0000` and every unallocated code are `UnknownMessageType`, `HELLO` and `AUTH_*` are `ProtocolViolation`, and each closes. `send_frame` may take a raw `u16` code until a code is allocated; document that the peer rejects it. Application codes are decided with the relay demo (T17 memo), not before.
- Post-authentication frame bound (confirmed 2026-12-09): `recv_frame` checks the declared length against `mw_proto::MAX_PAYLOAD_LEN` (16 MiB) from the header before allocating; `MAX_PAYLOAD_LEN + 1` is `LimitExceeded`. Test both edges.
- D1 identity files (confirmed 2026-12-09): `docs/spec/identity-files.md` is normative for `node.key`, `node.cert`, `ca.key`, `ca.pub`.
- D2 binary dependencies (confirmed 2026-12-09): `serde_json` may be added as a workspace dependency for JSON Lines logs in binaries only. No CLI parsing crate; parse arguments with std.
- T15 seed API (confirmed 2026-12-11, answer to the T15 BLOCKED note): mw-crypto gains (1) `ed25519::Keypair::from_seed(&[u8]) -> Result<Keypair>`, any length other than 32 rejected with a new `Error::MalformedSeed { alg, expected_len, actual_len }` whose message never contains key bytes (`MalformedKey` stays public-key only); (2) a `SecretSeed` newtype returned by `Keypair::secret_seed()`, zeroized on drop, `Debug` redacted, no `Clone`, bytes reachable only through `as_bytes(&self) -> &[u8]`; no fixed-size array in either public signature. `zeroize` becomes a direct mw-crypto dependency through `[workspace.dependencies]` at the version already in Cargo.lock: an edge, not a new crate in the tree. mw-identity gains the matching `Keystore::from_seed` and seed export.
- D3 Pi build (confirmed 2026-12-09): `aarch64-unknown-linux-musl` is a pinned toolchain target, linked with `rust-lld`, and built by the gate's musl step.

## Maintainer-only (always STOP, never decide)
- Any edit to docs/adr/** or docs/spec/** (ADR revisions, amendments, rows).
- Any bound constant value, wire format, message code, or golden vector change.
- New dependency edges not listed in ADR-017 "Crate ownership", and any new
  third-party crate.
- Hello's position relative to AUTH_INIT.
- Anything post-quantum.
- Starting Slice 5 (driver).

---

- [x] T0 Housekeeping (commit: see log)
  Needs: none
  Cite: repair slice report items 1, 2, 6; ADR-017 Testing obligations (Structural)
  Scope: crates/mw-transport/src/devcert.rs (formatting only),
         xtask/check-no-fixed-crypto-arrays.sh (new), docs/07-roadmap.md
  Do:
  - rustfmt devcert.rs. `git diff -w -- crates/mw-transport/src/devcert.rs`
    must be empty (whitespace-only change). Paste that in the report.
  - New script xtask/check-no-fixed-crypto-arrays.sh: fails if any
    `[u8; N]` array type appears in crates/mw-proto/src. It must support a
    `--self-test` flag that writes a temp file containing a fixed array, runs
    the check against it, and exits non-zero unless the check caught it. The
    gate already calls this script if it exists. Evidence = self-test output.
  - Roadmap: fix the stale "Current position" section (write "as of <hash>"
    for the base commit). Flip the "No fixed-size crypto array" coverage row
    from Gap to Covered, evidence = the script. Leave the exporter row as Gap
    (T8 closes it).
  Commit: chore: format devcert, add fixed-array structural check, refresh roadmap position

- [x] T1 Slice 4a: scaffold mw-session (commit: see log)
  Needs: T0
  Cite: ADR-017 Crate ownership, Why a new crate, Division of responsibility
  Scope: crates/mw-session/** (new), Cargo.toml (members only), Cargo.lock,
         xtask/check-machine-purity.sh (new)
  Do:
  - New crate crates/mw-session, added to workspace members. Dependencies are
    exactly the edges ADR-017 allows (mw-crypto, mw-identity, mw-proto) plus
    thiserror from the workspace. No tokio, no rustls, no mw-trust, no
    mw-transport yet (the driver adds those in Slice 5).
  - `pub mod machine;` with module docs citing ADR-017 by section. Nothing else.
  - xtask/check-machine-purity.sh: fails if crates/mw-session/src/machine*
    mentions std::time, SystemTime, Instant, tokio, std::net, std::fs,
    thread::sleep, rand, OsRng, getrandom, or any private-key type exported by
    mw-crypto or mw-identity (find the real type names by reading those crates;
    list them in the script with a comment). `--self-test` like T0's script.
  Evidence: gate passes; both self-tests; `cargo tree -p mw-session --depth 1`.
  Commit: feat(session): scaffold mw-session with machine purity check

- [x] T2 Slice 4b: machine API and error taxonomy (commit: see log)
  Needs: T1
  Cite: ADR-017 Division of responsibility (AuthOutcome, capability accessor
        discipline), Authentication flow, Transition points, Failure behavior,
        Session validity and expiry, Testing obligations (Negative table names)
  Scope: crates/mw-session/src/**, crates/mw-session/tests/** (test-author)
  Do:
  - Public types for a sans-I/O AuthMachine for both roles: inputs (start with
    local cert bytes, channel binding, nonce, now, policy_max_session_duration;
    inbound message bytes or decoded messages), outputs (outbound message,
    a SignRequest carrying the transcript signing bytes, AuthOutcome, or error).
    The machine never receives key material; signing comes back as an input.
  - AuthOutcome with the three accessors ADR-017 mandates: complete raw-code
    accessor, has_capability(AlgId), and a lossy accessor whose name says so.
  - One error enum whose variants use the ADR-017 Negative-table names for
    machine-level rows (see Decisions in force). Each variant's doc cites the row.
  - No stub methods with todo!() or placeholder bodies. Each method lands in
    the task that implements and tests it (T3/T4).
  Tests (test-author): compile-level API tests only. Lossy accessor omits an
  unknown code while the raw accessor includes it; has_capability is correct
  for a known code alongside an unknown one. Build AuthOutcome through whatever
  constructor the API exposes to tests (a `#[doc(hidden)]` test constructor is
  acceptable; flag it in the report).
  Commit: feat(session): AuthMachine API, AuthOutcome accessors, error taxonomy

- [x] T3 Slice 4c: client path (commit: see log)
  Needs: T2
  Start: an earlier iteration was cut off by the usage cap. Its uncommitted
  work is saved in ops/loop/runs/T3-wip.patch (auth.rs, local.rs, edits to
  machine.rs, error.rs, events.rs, outcome.rs). Apply it with
  `git apply ops/loop/runs/T3-wip.patch` and review it against runs/T3.md and
  the T3 decisions above instead of starting over. Keep the file name auth.rs
  (the plan says client.rs). Leave the .patch file itself unchanged.
  Cite: ADR-017 Authentication flow, Transition points, AuthTranscriptV1,
        Exact-length validation, v1 signature-list rules, Certificate
        validation ordering, Algorithm handling / v1 validation rules
  Scope: crates/mw-session/src/**, crates/mw-session/tests/** (test-author)
  Do: client builds AUTH_INIT; consumes AUTH_RESPONSE (decode server cert via
  mw-identity, validate in the ADR's order at supplied now, check node id vs
  subject, build AuthTranscriptV1 with role Server, verify the server proof);
  emits SignRequest for its own role; on signature returns AUTH_CONFIRM and an
  AuthOutcome with session_valid_until per ADR-017 Session validity.
  Tests (test-author), all at machine level with real certificates built via
  mw-identity test helpers: happy path; each machine-level Negative row that
  the client can hit (empty/two signatures, duplicate alg codes, unknown alg
  code, signature alg != auth_algorithm, signature alg != cert key alg, node id
  unparseable, node id != subject, cert not valid at now, wrong-but-valid
  issuer key -> IssuerKeyMismatch not BadSignature, subject mismatch, tampered
  proof, 65 capabilities, oversized cert, non-canonical cert encoding,
  exact-length 31/33). Each asserts the exact variant.
  Commit: feat(session): client authentication path

- [x] T4 Slice 4d: server path (commit: see log)
  Needs: T3
  Cite: same as T3
  Scope: crates/mw-session/src/**, crates/mw-session/tests/** (test-author)
  Do: server consumes AUTH_INIT, builds AUTH_RESPONSE (SignRequest for role
  Server), consumes AUTH_CONFIRM, verifies the client proof, returns AuthOutcome.
  Server transitions only after AUTH_CONFIRM validates (ADR-017 Transition points).
  Tests (test-author): server-side mirrors of every T3 negative row, plus a
  full client<->server run with both machines in memory producing matching
  peer NodeIds and capability sets.
  Commit: feat(session): server authentication path

- [x] T5 Slice 4e: adversarial matrix (commit: see log)
  Needs: T4
  Cite: ADR-017 Testing obligations (Negative), Security invariants
  Scope: crates/mw-session/tests/** (test-author), crates/mw-session/src/**
         (only if a test exposes a real defect)
  Tests (test-author), in-memory machines only:
  - Reflection: replay a peer's proof back to it -> rejected on role.
  - Cross-session replay: proof from a run with binding A fed to a run with
    binding B -> rejected on channel_binding.
  - MITM relay: two sessions with different bindings, relay proofs across ->
    rejected.
  - Role confusion; unknown-key-share (substitute one identity).
  - Out-of-order messages; nonce reuse -> ProtocolViolation.
  For each rejection, assert the exact variant AND prove the rejection comes
  from the named field: build a control case that differs only in that field
  and passes.
  If a test fails, the implementer fixes src. The run report lists every
  defect found this way.
  Commit: test(session): adversarial authentication matrix

- [x] T6 Slice 4f: expiry and structural closure (commit: see log)
  Needs: T5
  Cite: ADR-017 Session validity and expiry, Enforcement without an ambient
        clock, Testing obligations (Structural)
  Scope: crates/mw-session/**, docs/07-roadmap.md (the one SessionExpired row)
  Decision (maintainer, 2026-12-07, option A of the T6 BLOCKED note): ADR-017
  "Division of responsibility" puts every operation that returns SessionExpired
  on AuthenticatedSession, which the driver builds. The SessionExpired check
  and its exactly-equal test move to Slice 5. Do not add an expiry API to the
  machine or AuthOutcome.
  Do/Tests: the min-of-three obligation is already covered by the
  session_valid_until_* tests in tests/client.rs and their server_ mirrors;
  cite them, don't duplicate them. Change the roadmap row "`now >=
  session_valid_until`: `SessionExpired`" from layer machine / Slice 4 to
  driver / Slice 5. Confirm the purity script covers the final machine code
  and that no private-key type is reachable from AuthMachine.
  Commit: test(session): structural closure; SessionExpired moves to Slice 5

- [x] T7 Slice 4 close-out (commit: see log)
  Needs: T6
  Cite: docs-discipline.mdc; roadmap "Testing obligation coverage"
  Scope: docs/07-roadmap.md, ops/loop/runs/SLICE-4-REPORT.md
  Do: update every coverage row Slice 4 touched (Planned/Partial -> Covered
  with exact test names, or leave Partial with the reason). Add the Slice 4
  row to Completed work. Update Current position. Write SLICE-4-REPORT.md: a
  maintainer-facing summary of T1-T6 (commits, obligations covered, defects
  found, every flagged choice, open questions).
  Commit: docs(roadmap): close Slice 4

- [x] T8 Transport: channel-binding exporter (commit: see log)
  Needs: T7
  Cite: ADR-017 Channel binding, Status of the exporter value, Crate ownership
        (mw-transport row), Testing obligations (Positive: exporter row)
  Scope: crates/mw-transport/src/**, crates/mw-transport/tests/** (test-author)
  Do: an API on the Unauthenticated<S> TLS stream that returns the channel
  binding via rustls export_keying_material with mw_proto::EXPORTER_LABEL_V1,
  context None, exactly 32 bytes. Redacted Debug. mw-transport still must not
  declare mw-crypto or mw-identity. Return type: use an mw-proto bounded type
  or a transport newtype with an exact-length check; no fixed-size array.
  Flag the choice in the report.
  Tests (test-author): over tokio::io::duplex with the dev cert: 32 bytes;
  client and server values equal within one session; values differ across two
  sessions; calling twice in one session returns the same value.
  Roadmap: flip the exporter coverage row to Covered with test names.
  Commit: feat(transport): TLS exporter channel binding per ADR-017

- [x] T9 Decision memo, then stop (commit: see log)
  Needs: T8
  Scope: ops/loop/runs/DECISION-MEMO.md only
  Do: write a memo for the maintainer covering, with ADR quotes and
  consequences, but NO recommendation presented as decided:
  1. Hello placement relative to AUTH_INIT: options, effect on the 16384-byte
     pre-auth budget, driver behavior, wire behavior, what ADR-017 Rev 7 would
     need to say for each.
  2. Items waiting for Rev 7: a Hello MAX_HELLO_ALGS + 1 obligation row; the
     machine-owns-certificate-errors decision; the exporter return type chosen
     in T8; any flagged choices from SLICE-4-REPORT.md.
  3. Slice 5 prerequisites checklist.
  4. ADR-016 provider risk: rustls-rustcrypto 0.0.2-alpha has had no release since April 2024 and pins rustls-webpki 0.102.8 and rsa. Their advisories are ignored in deny.toml with reachability reasons. List the options for replacing the provider and what each would need in ADR-016.
  5. NodeId fixed-array exemption (see Decisions in force) to record in ADR-017 Rev 7.
  Then write BLOCKED to STATUS with "Maintainer decision required before
  Slice 5" in BLOCKED.md.
  Commit: docs(loop): decision memo for Slice 5 prerequisites

---

## Slice 5: mw-session::driver (ADR-017 Revision 7)

- [x] T10 Slice 5a: driver prerequisites (commit: see log)
  Needs: T9, ADR-017 Revision 7 committed
  Cite: ADR-017 INV-5, Division of responsibility (machine and driver
        bullets), Failure behavior (SelfConnection row)
  Scope: crates/mw-session/**, crates/mw-crypto/src/**, crates/mw-crypto/tests/**
         (test-author), crates/mw-session/tests/** (test-author), Cargo.lock
         (added at T10 review round 1: the self dev-dependency adds one lock line)
  Do: (1) move `AuthOutcome::new_unverified_for_tests` behind a `test-support`
  cargo feature of mw-session; mw-session's own tests enable it through a
  dev-dependency on itself or an equivalent, and no non-test build exposes it.
  (2) Add a nonce function to mw-crypto that returns exactly 32 bytes from the
  OS CSPRNG without a fixed-size array in its public return type (mw-crypto
  must not depend on mw-proto). (3) Machine rejects a peer whose certificate
  subject equals the local subject with a new `AuthError::SelfConnection`, on
  both roles, after peer certificate verification.
  Tests (test-author): build without `test-support` cannot name the test
  constructor (a compile-fail or cfg check, flag the method chosen); nonce is
  32 bytes and two calls differ; SelfConnection on client and server with a
  control that differs only in subject.
  Commit: feat(session): driver prerequisites (test-support gate, nonces, self-connection)

- [x] T11 Slice 5b: TLS configuration hardening (commit: see log)
  Needs: T10
  Cite: ADR-017 Resumption and 0-RTT, INV-1, Testing obligations (TLS 1.2
        offered; Resumption or 0-RTT enabled)
  Scope: crates/mw-transport/src/**, crates/mw-transport/tests/** (test-author)
  Do: make `client_config()` and `server_config()` disable session resumption
  (tickets and session cache) and 0-RTT explicitly, not by relying on rustls
  defaults. TLS 1.3 only stays as is.
  Tests (test-author), over tokio::io::duplex: a client offering only TLS 1.2
  fails the handshake before any application byte; the configs report
  resumption and early data disabled; a second connection from the same client
  config does a full handshake.
  Commit: feat(transport): disable resumption and 0-RTT, test TLS 1.2 refusal

- [x] T12 Slice 5c: driver handshake (commit: see log)
  Needs: T11
  Cite: ADR-017 Authentication flow, Transition points, Hello in v1 sessions,
        Pre-authentication resource bounds (single buffering rule, cumulative
        reading), Bounds-before-allocation item 6, Bounded-decode doctrine
        (never across .await), Division of responsibility (driver), Failure
        behavior, Timeouts
  Scope: crates/mw-session/**, crates/mw-session/tests/** (test-author),
         docs/07-roadmap.md (Slice 5 rows only)
  Do: `mw-session::driver` with async `authenticate_client` and
  `authenticate_server` over `Unauthenticated<S>`. Framed I/O: the reduced
  pre-auth frame bound is checked against the length prefix before any decode;
  a cumulative pre-auth byte counter enforces 16 384; unknown code, code
  0x0000, any HELLO, and any known code in the wrong phase map to the ADR
  errors; nonces from the T10 function; signing via the mw-identity Keystore;
  both mw-transport binding errors map to ChannelBindingUnavailable; one
  handshake timeout from configuration -> HandshakeTimeout. Add the mw-session
  edges to mw-transport, tokio and rustls (ADR-017 Rev 7 Crate ownership);
  keep driver.rs outside the purity scan. No `AuthenticatedSession` yet: return
  the `AuthOutcome` plus the stream.
  Tests (test-author), over tokio::io::duplex with real certificates: mutual
  auth succeeds on both sides with matching peer NodeIds and capabilities;
  each message over its bound; trailing bytes after AuthInit and AuthResponse;
  unknown code; 0x0000; HELLO before AUTH_INIT, between messages, and after
  AUTH_CONFIRM; cumulative pre-auth bytes at 16 384 passes and 16 385 fails;
  33-byte nonce and oversized certificate mapped to the ADR errors; handshake
  timeout with a silent peer (tokio paused time, no real sleeps).
  Roadmap: flip the rows this covers, with test names.
  Commit: feat(session): async authentication driver over Unauthenticated<S>

- [x] T13 Slice 5d: AuthenticatedSession and expiry (commit: see log)
  Needs: T12
  Cite: ADR-017 INV-5, INV-12, INV-13, Application frames after AUTH_CONFIRM
        (server obligations 1 to 4), Session validity and expiry, Enforcement
        without an ambient clock
  Scope: crates/mw-session/**, crates/mw-session/tests/** (test-author),
         docs/07-roadmap.md (Slice 5 rows only)
  Do: private-constructor `AuthenticatedSession<S>` built only by the driver
  from `Unauthenticated<S>` plus a successful `AuthOutcome`. Send frame,
  receive frame, and peer identity query each take `now` and return
  `SessionExpired` when `now >= session_valid_until`, doing no work. Server
  never decodes a frame trailing AUTH_CONFIRM until it validates; on failure
  it closes and discards buffered bytes. Post-authentication codes and the
  frame bound follow "Decisions in force" (T13 option C, 16 MiB bound).
  Tests (test-author): expiry at exactly equal fails and one second before
  passes, for all three operations; a frame coalesced after an invalid
  AUTH_CONFIRM is never processed; a client frame with code 0x0005 written
  right after AUTH_CONFIRM is processed only after server validation, observed
  as `UnknownMessageType` for 0x0005 from the first `recv_frame` after a valid
  AUTH_CONFIRM and never surfaced after an invalid one; post-auth frame length
  at MAX_PAYLOAD_LEN passes the bound check and MAX_PAYLOAD_LEN + 1 is
  LimitExceeded before allocation; a HELLO frame received
  after authentication (including one coalesced after AUTH_CONFIRM, which T12
  returns unprocessed) is ProtocolViolation and closes (ADR-017 "Hello in v1
  sessions"; carried over from T12 at its review round 1).
  Commit: feat(session): AuthenticatedSession with now-checked operations

- [x] T14 Slice 5 close-out (commit: see log)
  Needs: T13
  Cite: docs-discipline.mdc; roadmap "Testing obligation coverage"
  Scope: docs/07-roadmap.md, ops/loop/runs/SLICE-5-REPORT.md
  Do: update every row Slice 5 touched; refresh Current position (it is stale
  since acf0d88); add the Slice 5 row to Completed work; write
  SLICE-5-REPORT.md (commits, obligations, defects, flagged choices, open
  questions, and the Unauthenticated<S> narrowing revisit from ADR-017
  Revisit triggers).
  Commit: docs(roadmap): close Slice 5

## Demo: two machines, one mutual authentication

- [ ] T15 mw-ca minimal
  Needs: T14 (D1 and D2 are recorded in Decisions in force)
  Cite: ADR-017 Certificate representations, Short certificate lifetimes
        (Coupled decisions), naming.mdc (anyhow in binaries, JSON Lines logs)
  Scope: bin/mw-ca/**, crates/mw-crypto/src/** and crates/mw-crypto/Cargo.toml
         (seed API only, per the T15 seed API decision),
         crates/mw-identity/src/** (key load/save only, per
         docs/spec/identity-files.md), Cargo.toml and Cargo.lock (serde_json
         and zeroize workspace dependencies only), tests under the touched
         crates (test-author)
  Do: first the mw-crypto seed API and Keystore::from_seed, with tests:
  31 and 33 bytes are MalformedSeed with the exact lengths, a 32-byte seed
  round-trips through secret_seed() to the same public key, a fixed RFC 8032
  seed gives its known public key (byte-literal fixture), and SecretSeed's
  Debug output contains no seed bytes. Then `mw-ca init` creates a CA keypair; `mw-ca issue` signs a node
  certificate for a node public key with a validity window; files per
  docs/spec/identity-files.md, with tests for each of its rules (exact
  lengths, 0600 and refusal of group or world readable secrets, no overwrite,
  consistency check).
  Commit: feat(ca): minimal certificate issuance

- [ ] T16 mw-agent minimal
  Needs: T15
  Cite: ADR-017 Authentication flow, Division of responsibility (driver),
        Failure behavior
  Scope: bin/mw-agent/**, tests (test-author)
  Do: `mw-agent listen <addr>` and `mw-agent connect <addr>` load the node key,
  node certificate and CA public key (D1), run TLS 1.3 plus the T12 driver
  over TCP, log the authenticated peer NodeId and session_valid_until, and
  close. No application protocol, no new message codes.
  Tests (test-author): two agents on 127.0.0.1 complete mutual
  authentication; an agent with a certificate from another CA is rejected with
  IssuerKeyMismatch on the other side.
  Commit: feat(agent): authenticate one peer over TCP

- [ ] T17 Decision memo for the relay demo, then stop
  Needs: T16
  Scope: ops/loop/runs/RELAY-MEMO.md only
  Do: memo, no decisions taken: what A to B through a drone node needs
  (forwarding model, message codes, ADR-018 status on PR #2, per-hop versus
  end-to-end authentication), the aarch64-unknown-linux-musl build (toolchain
  target in rust-toolchain.toml, gate step, cross-linker), and how to run the
  T16 demo across two physical machines. Then write BLOCKED with
  "Maintainer decision required before the relay demo".
  Commit: docs(loop): relay demo decision memo

