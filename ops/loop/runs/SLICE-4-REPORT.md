# Slice 4 report: mw-session::machine

For the maintainer. Covers T1 to T6 of the autonomous queue. The per-task run
reports (ops/loop/runs/T1.md to T6.md) hold the full evidence; this file
collects what needs a decision. ADR-017 is Revision 6 throughout.

## Commits

| Task | Commit | Subject |
|---|---|---|
| T1 (4a) | `42f73e5` | feat(session): scaffold mw-session with machine purity check |
| T2 (4b) | `f2d20bd` | feat(session): AuthMachine API, AuthOutcome accessors, error taxonomy |
| T3 (4c) | `002f398` | feat(session): client authentication path |
| T4 (4d) | `0950e29` | feat(session): server authentication path |
| T5 (4e) | `71adf3d` | test(session): adversarial authentication matrix |
| T6 (4f) | `acf0d88` | test(session): structural closure; SessionExpired moves to Slice 5 |

Loop and dependency chores between them (`9a0c967`, `b703da1`, `0c737c7`,
`c496d98`, `4f2cef4`, `29e8fcb`, `48ae0e6`) are not Slice 4 work. T1 was
finished by hand by the maintainer (the session could not write the old loop
directory).

## What exists now

- `crates/mw-session`, dependencies exactly `mw-crypto`, `mw-identity`,
  `mw-proto`, `thiserror` (ADR-017 "Crate ownership").
- `mw-session::machine`: `AuthMachine::start_client`, `start_server`, and
  `handle`; `AuthStart`, `AuthInput`, `AuthMessage`, `AuthOutput`,
  `SignRequest`; `LocalCertificate`; `AuthOutcome` with the three accessors
  from "Division of responsibility"; `AuthError` and its detail enums.
- `xtask/check-machine-purity.sh` with a self-test, run by the gate.
- Tests: 141 in `crates/mw-session/tests` (api 18, client 50, server 51,
  adversarial 22). Last gate: 310 passed, 0 failed across 57 binaries,
  GATE: PASS, musl step skipped locally (MW_SKIP_MUSL=1).

## Obligations

Coverage over the 55 ADR-017 rows moved from 19 Covered / 13 Partial / 22
Planned / 1 Gap to 38 Covered / 10 Partial / 5 Planned / 2 Gap. Row-level test
names are in docs/07-roadmap.md "Testing obligation coverage". In short:

- Covered by machine tests: reflection, cross-session replay, MITM relay, role
  confusion, unknown-key-share, certificate outside validity, wrong issuer,
  subject mismatch, tampered proof, empty / two / duplicate signatures,
  unknown algorithm code, unknown signature algorithm code, signature
  algorithm != `auth_algorithm`, 65 capabilities, non-canonical certificate,
  out-of-order and nonce reuse. Both mw-session `cargo tree` rows and the
  machine purity row are Covered.
- Partial, owner Slice 5: mutual authentication over duplex (in-memory run
  only), exact length 33 (cannot reach the machine), certificate over
  `MAX_CERTIFICATE_WIRE_BYTES` (cannot reach the machine).
- Partial or Gap, owner T9 memo (no v1 slice can close them): signature
  algorithm != certificate key algorithm, node id unparseable, node id !=
  subject (Gap), no private key type reachable (lint plus audit only).
- `SessionExpired` moved to Slice 5 (maintainer decision, T6 option A).
- Min-of-three `session_valid_until`, ADR-017 "Session validity and expiry":
  `session_valid_until_is_local_certificate_valid_until_when_smallest`,
  `session_valid_until_is_peer_certificate_valid_until_when_smallest`,
  `session_valid_until_is_now_plus_policy_when_smallest`,
  `session_valid_until_with_u64_max_policy_does_not_wrap`, and their
  `server_` mirrors.

Structural evidence, rerun for this report at `acf0d88` (local paths
trimmed; the full tree was saved and searched, which is the same check as the
two ADR greps):

```
$ cargo tree -p mw-session --depth 1
mw-session v0.1.0
├── mw-crypto v0.1.0
├── mw-identity v0.1.0
├── mw-proto v0.1.0
└── thiserror v2.0.19
$ cargo tree -p mw-session | grep -Eic 'aws-lc|ring|mw-trust'
0
```

Machine purity, from the gate run for this report (`bash xtask/gate.sh`,
GATE: PASS, 310 passed):

```
machine-purity: OK
machine-purity self-test: OK (30 planted lines caught; controls and driver.rs clean)
```

The INV-14 reachability audit (every type the machine imports from mw-crypto
and mw-identity, and their fields) is in T6.md section 4.

## Defects found

None by the adversarial matrix (T5): every attack failed against the existing
machine. Review rounds found and fixed these before commit:
- T2: doc comments claimed INV-5 and INV-9 with no test; an unreachable
  `LimitKind` enum; `SignRequest`'s derived `Debug` printed the transcript,
  which contains the channel binding (now a hand-written `Debug` with tests).
- T3: the local signature algorithm check had no test; three security
  comments named no test.
- T4, T5: comment-only rule 6 fixes.
- T6: the INV-14 audit missed three `mw_identity::Error` payload types
  (conclusion unchanged).

## Flagged choices (the ADR did not dictate these)

API and types:
1. The machine takes decoded `mw_proto` messages, not bytes (T2).
2. `AuthStart.issuer_public_key` is a single Ed25519 trust anchor (T2).
3. `AuthOutput::Authenticated { final_message: Option<AuthConfirm>, outcome }`
   encodes the client/server asymmetry of "Transition points" (T2).
4. `AuthOutcome::new_unverified_for_tests` is public and `#[doc(hidden)]`.
   Any crate can build an unverified outcome; INV-5 holds only if the Slice 5
   driver never accepts an externally supplied one. A `test-support` feature
   would close this (T2).
5. The lossy accessor is `known_capabilities_lossy`, not `known_capabilities`
   as on `NodeCertificate` (T2).
6. `CertificateFault` adds `MalformedSubjectPublicKey` and
   `LifetimeExceedsMaximum` beyond the ADR table rows (T2).
7. `AuthError` is not `PartialEq`, because `MalformedCertificate` carries
   `mw_identity::Error` (T2).
8. `LimitExceeded { declared, max }` cannot tell a capability overflow from an
   oversized key or signature inside a certificate (T2).
9. Durations and times are u64 Unix seconds, because the purity lint bans
   `time::` (T1; recorded in QUEUE decisions).
10. `start_server` returns only the machine; the server sends nothing until
    AUTH_INIT (T4).

Check order:
11. AUTH_RESPONSE: version, nonce length, nonce reuse, signature-list shape
    (empty, duplicate, more than one), signature algorithm, certificate
    decode and verify, node ids, proof (T3). AUTH_INIT mirrors it without the
    signature list (T4).
12. Duplicate codes report `DuplicateSignatureAlgorithm` before
    `MultipleSignatures` (T2, T3).
13. Constructor: exact lengths before the local certificate check (T3).

Behavior:
14. The machine does not verify its own signature before sending it; it
    checks only the algorithm tag and `MAX_SIGNATURE_BYTES`. The at-bound
    tests assert only "not LimitExceeded" (T3, T4).
15. Faults in the local signature use peer-class variants
    (`UnsupportedAlgorithm`, `LimitExceeded`), so a driver bug and a hostile
    peer look the same (T3, T4).
16. The server validates the client certificate at AUTH_INIT and computes the
    outcome then, releasing it only after AUTH_CONFIRM (T4).
17. A node may authenticate to itself; the reflection test uses this to
    isolate the role byte (T5).
18. A wrong-length channel binding reaching the machine is `ProtocolViolation
    (ExactLength)`. The Failure behavior table names
    `ChannelBindingUnavailable` for "Exporter unavailable or wrong length".
    T2 read the second as the driver's check; the ADR text conflicts (T2).

Tooling and evidence:
19. The purity script scans comments and strings too, and bans more than the
    task listed (T1).
20. INV-14 rests on the denylist lint plus a manual audit, not a
    compile-time proof; the roadmap row stays Partial (T6, T7).
21. Roadmap mapping (T7): "Unknown algorithm code" is evidenced by the proof
    signature tests, "Unknown signature algorithm code" by the certificate
    signature tests. The proof tests' own comments (client.rs:692,
    server.rs:1166) cite "Unknown signature algorithm code" instead, so the
    tests and the roadmap disagree on which row they serve. The ADR does not
    say what "Unknown algorithm code" covers once `Hello` accepts unknown
    codes.
22. Roadmap legend (T7): owner `T9 memo` marks rows that no v1 slice can
    close; Gap now allows that owner.
23. Roadmap legend (T7): a machine-level Negative row counts as Covered when
    the error is asserted and the machine is terminal afterwards (INV-9). The
    ADR heading says each row "must close the channel", which is a driver
    action in Slice 5 (T5 section 7).
24. Certificate over `MAX_CERTIFICATE_WIRE_BYTES` keeps owner Slice 5 (T7):
    the 2048-byte bound sits in the message field type, which the driver
    decodes before the machine sees it
    (`certificate_over_wire_bound_is_not_constructible_as_machine_input`).
    QUEUE "Decisions in force" calls `LimitExceeded` from certificate bounds
    machine-level; this reading treats the wire-size bound as a message
    bound. Please confirm.
25. The cross-session replay controls reuse identical nonces across runs, so
    the channel binding is the only difference (T5).
26. `LocalCertificate` does not derive `PartialEq`/`Eq`, because it holds a
    `NodeCertificate` (T3).
27. `MalformedCertificate(mw_identity::Error)` type-checks any identity error,
    so tests must match the exact inner variant, never a wildcard. Every
    current test does (T2).

Process:
28. T3 and T4 wrote the public API before test-author ran so its tests could
    compile (deviation from PROCEDURE step 2 order).
29. T4 continued past its own leftover plan file; PROCEDURE 0.4 was amended
    in `29e8fcb` to allow that.
30. In T4 the subagents ran in the background; the main thread waited for
    each one.

## Open questions for the maintainer

For ADR-017 Rev 7 (to carry into the T9 memo):
- Whether rows unreachable in v1 (signature algorithm != certificate key
  algorithm, node id unparseable, node id != subject) stay as obligations,
  are restated, or are dropped while node ids come from subjects.
- `AUTH_VERSION_V1` lives in mw-session::machine; moving it to mw-proto is a
  wire-constant change.
- The `ChannelBindingUnavailable` versus `ProtocolViolation` conflict (choice
  18).
- Server time of authentication: the server uses the `now` from `AuthStart`
  for client certificate validity and `authenticated_at`, so a client
  certificate that expires between AUTH_INIT and AUTH_CONFIRM is accepted.
  Option: AUTH_CONFIRM carries a fresh `now` (API change).
- Self-connection: should the machine or driver reject a peer whose subject
  equals the local subject?
- Confirm that the "nonce reuse" row means only the per-connection check;
  cross-connection replay is `channel_binding`.
- NodeId's in-memory fixed array exemption (QUEUE decisions).

Code and tooling:
- Should the machine self-verify its signature (choice 14)? If yes, both
  at-bound tests should then assert the exact outcome.
- Should local signature faults get a local-side variant like
  `LocalCertificateInvalid` (choice 15)?
- Close the `new_unverified_for_tests` exposure with a `test-support`
  feature (choice 4)?
- Turn the purity script's private-key denylist into an allowlist of
  mw-crypto and mw-identity names (new task), or accept lint plus audit for
  INV-14?
- Known limits of the purity text lint (T1), which the roadmap's Covered
  purity row rests on: it cannot see a banned type reached through an alias,
  macro, or `include!` defined outside the machine files; it misses a
  multi-line renamed `std` import; and `HashMap`'s default hasher draws
  entropy without naming a banned token. Today `#[path`, `include!`, and
  `macro_rules` are absent from mw-session/src (T6 section 4), and
  `grep -rn 'HashMap\|HashSet' crates/mw-session/src` is empty (T7), so
  nothing exploits these limits yet. Accept, or add
  checks?
- Confirm the reading in choice 23: machine-level terminality stands in for
  "must close the channel" until the Slice 5 driver closes the stream.
- Confirm the owner reading in choice 24.
- The purity script was only exercised with ugrep on macOS; run it with GNU
  grep on Linux. The musl gate step has not run in this slice.
- cargo deny warns about yanked `pin-project-lite` 0.2.17 (via tokio);
  non-fatal, outside Slice 4.
