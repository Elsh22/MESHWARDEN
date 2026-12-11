# Slice 5 report: mw-session::driver

For the maintainer. Covers T10 to T13 of the autonomous queue. The per-task
run reports (ops/loop/runs/T10.md to T13.md) hold the full evidence; this file
collects what needs a decision. ADR-017 is Revision 7 throughout.

## Commits

| Task | Commit | Subject |
|---|---|---|
| T10 (5a) | `5a6f5ea` | feat(session): driver prerequisites (test-support gate, nonces, self-connection) |
| T11 (5b) | `69947ed` | feat(transport): disable resumption and 0-RTT, test TLS 1.2 refusal |
| T12 (5c) | `2c978ae` | feat(session): async authentication driver over Unauthenticated<S> |
| T13 (5d) | `000ce61` | feat(session): AuthenticatedSession with now-checked operations |

Commits around them that are not Slice 5 work: `cbcebf6` (T8 exporter, a
Slice 5 prerequisite), `b15a0c4` (T9 memo), `de78195` (gate fails on a failing
`cargo tree`), `8274a40` (pin-project-lite), `e947656` (ADR-017 Rev 7 and the
Slice 5 queue), `f6fdb83` (T13 option C, identity-files spec, serde_json,
aarch64 target), `1dfbbf0` (clippy gate, git hooks, CI, fmt hook).

## What exists now

- `mw-session` direct dependencies: `mw-crypto`, `mw-identity`, `mw-proto`,
  `mw-transport`, `rustls`, `thiserror`, `tokio` (ADR-017 Rev 7 "Crate
  ownership"). Feature `test-support` gates
  `AuthOutcome::new_unverified_for_tests` and `buffered_for_tests` (INV-5).
- `mw-crypto::random_nonce()` and `NONCE_LEN = 32`.
- `AuthError::SelfConnection`, checked on both roles after peer certificate
  verification.
- `mw-transport`: `client_config()` and `server_config()` disable resumption
  and 0-RTT and return `HardenedClientConfig` / `HardenedServerConfig`;
  `connect` and `accept` accept only those types.
- `mw-session::driver`: `authenticate_client`, `authenticate_server`,
  `DriverConfig`, `DriverError`, `MAX_PREAUTH_UNPROCESSED_BYTES`. The driver
  takes the not-yet-started TLS handshake future and a channel-binding
  closure, runs both plus the three messages under one timeout, and returns
  `AuthenticatedSession<S>`.
- `AuthenticatedSession<S>` (`pub(super)` constructor): `peer_identity`,
  `send_frame`, `recv_frame`, each taking `now` and checking expiry first.
  Every error closes the session. `recv_frame` returns
  `Result<Infallible, SessionError>` until an application code exists.
- Tests added in Slice 5: mw-session `driver.rs` 42, `session.rs` 24,
  `self_connection.rs` 13, `test_support_gate.rs` 1; mw-crypto `nonce.rs` 4;
  mw-transport `tls_hardening.rs` 11, `hardened_config_gate.rs` (compile-fail
  harness). Last gate (this task, tree at `000ce61` plus the T14 doc edits):
  417 passed, 0 failed across 65 binaries, GATE: PASS.

## Obligations

docs/07-roadmap.md "Testing obligation coverage" now has one row per ADR-017
Rev 7 row: 60 rows (11 Positive, 42 Negative, 7 Structural), 56 Covered, 3
Partial, 0 Planned, 1 Gap. At the Slice 4 close-out it was 55 rows (Rev 6),
38 Covered, 10 Partial, 5 Planned, 2 Gap. Row-level test names are in the
roadmap. In short:

- Closed by Slice 5: mutual authentication reaching `AuthenticatedSession`
  over duplex; exact length 33 through the driver; certificate over
  `MAX_CERTIFICATE_WIRE_BYTES` (driver-owned in Rev 7); each message over its
  bound from the length prefix; trailing bytes; unknown code and `0x0000`;
  cumulative pre-auth bytes at 16 384 and 16 385; post-`AUTH_CONFIRM` frame
  with an invalid `AUTH_CONFIRM`; `SessionExpired` at exactly equal with a
  one-second-earlier control for all three operations; TLS 1.2 offered;
  resumption or 0-RTT enabled; and the Rev 7 rows (`HELLO` in any phase,
  `SelfConnection`, `HandshakeTimeout`, `test-support` structural, `Hello`
  `MAX_HELLO_ALGS + 1`).
- Still open, unchanged by Slice 5: signature algorithm != certificate key
  algorithm (Partial, T9 memo), node id unparseable (Partial, Rev 7) and node
  id != subject (Gap, Rev 7), no private key type reachable from `AuthMachine`
  (Partial, lint plus audit).
- T14 corrected the resumption row, which T11 had left Planned (T13 report
  section 7).

Structural evidence, rerun for this report at `000ce61`:

```
$ cargo tree -p mw-session --depth 1 -e normal
mw-session v0.1.0
├── mw-crypto v0.1.0
├── mw-identity v0.1.0
├── mw-proto v0.1.0
├── mw-transport v0.1.0
├── rustls v0.23.48
├── thiserror v2.0.19
└── tokio v1.54.1
$ cargo tree -p mw-session --depth 1 | grep -c mw-trust
0
$ cargo tree -p mw-session | grep -Eic 'aws-lc|ring'
0
$ cargo tree -p mw-transport --depth 1 | grep -Ec 'mw-crypto|mw-identity|mw-session'
0
$ cargo tree -p mw-transport | grep -Eic 'aws-lc|ring'
0
```

The two mw-session checks are also a gate step ("mw-session structure
(ADR-017)"). The two mw-transport checks are still manual.

## Defects found

By tests:
- T12: `tokio::time::timeout(Duration::MAX, ..)` never fires on a paused
  clock, so an overflowing handshake timeout acted as no timeout. Fixed with a
  finite fallback; `duration_max_handshake_timeout_still_expires`.
- T10: two T5 reflection tests connected one identity to itself, which Rev 7
  now rejects as `SelfConnection`. Rewritten by test-author (T10 section 6).

By review, fixed before commit:
- T10 (Medium): Cargo.lock changed outside the task's Scope (the self
  dev-dependency adds one line). Resolved by adding it to the T10 Scope line
  in QUEUE.md with the reason.
- T11 (Medium): `connect` and `accept` took any rustls config, so
  "configuration rejected" did not hold. Fixed with the hardened config
  newtypes and compile-fail tests.
- T12 (Medium): the timeout did not cover the TLS handshake. Fixed by passing
  the handshake future into the driver.
- T12 (Medium): a `HELLO` after `AUTH_CONFIRM` was owned by no task. Added to
  T13 and covered there.
- T12 (Low, fixed in T13): an explicit `Instant::now()` read in library code.
- T10 (Medium): `error.rs` claimed an ordering no test proved. Seven ordering
  tests added; one order (before the client's proof check) left unclaimed.
- Smaller Low findings (doc claims naming no test, wildcard matches in
  controls, stale docs) are listed per task.

## Flagged choices (the ADR did not dictate these)

T10:
1. `random_nonce() -> mw_crypto::Result<Vec<u8>>`, new
   `Error::EntropyUnavailable` (untestable path, shown by inspection).
2. `SelfConnection` is a unit variant; it also runs before the client's proof
   check, which no test pins.
3. The `test-support` gate is proven by an out-of-process compile-fail test.
4. Same-identity reflection is now shown at signature level (T10 section 6).

T11:
5. Rejection is by type (newtypes with private constructors), not a runtime
   validator, because rustls 0.23.48 does not expose the client resumption
   store. Public `connect` / `accept` signatures changed.
6. The server ticketer is the rustls default, asserted by test, because the
   never-ticketer type is not public.
7. Early-data settings equal the rustls defaults, so no test can tell
   explicit from default; no test attempts 0-RTT.
8. TLS 1.3-only is proven by handshake, not inspection.

T12:
9. Channel binding comes through a caller-passed closure, because naming the
   tokio-rustls stream types needs an edge Rev 7 does not list. Nothing ties
   the closure to the stream it is given.
10. The driver takes the TLS handshake future; new `DriverError::TlsHandshake`.
    A caller can pass an already-completed future and put TLS outside the
    timeout.
11. Greedy reads capped at remaining budget + 1; coalesced bytes are kept for
    the session.
12. `BoundExceeded { max: 32 }` in `AuthInit` / `AuthResponse` maps to the
    nonce exact-length violation (breaks if another field gets bound 32,
    RSK-017-16).
13. Error variants not named by the ADR: `UnsupportedWireVersion`,
    `TlsHandshake`, `ConnectionClosed`, `Io`, `NonceUnavailable`, `Signing`,
    `Encoding`. EOF mid-frame is `ConnectionClosed`.
14. `OVERFLOW_FALLBACK_TIMEOUT` = 30 years, used only on overflow.
15. `rustls` is declared although no driver code names a rustls type.
16. The driver does not check that the keystore key matches the local
    certificate; a mismatch shows up as the peer's `AuthProofInvalid`.

T13:
17. Post-authentication header order is wire major, length, code (pre-auth is
    major, code, length).
18. `recv_frame` has no success path until an application code is allocated.
19. Every error closes, including `SessionExpired` and local send refusals;
    expiry is checked before `SessionClosed`.
20. `send_frame` refuses `0x0000`, `HELLO`, and `AUTH_*` locally with
    `CodeNotSendable`.
21. `buffered_for_tests()` behind `test-support`.
22. `peer_identity(&mut self, now) -> Result<&AuthOutcome, _>`.
23. Closing drops the stream; no TLS close_notify is sent.

T14 (this close-out):
24. Added a Completed work row for `cbcebf6` (T8 exporter), which was missing.
25. New roadmap owner value `Rev 7` for the two node-id rows, since Rev 7
    records them as checked but unreachable. The signature/key-algorithm row
    and the private-key row keep owner `T9 memo`: the Rev 7 revision row does
    not mention them.
26. Rewrote the roadmap's "Open decisions" (Hello placement resolved by Rev 7)
    and Sequencing diagram.

## Unauthenticated<S> narrowing revisit (ADR-017 Revisit triggers, "After Slice 5")

ADR-017 "Honesty statement on INV-8 and `Unauthenticated<S>`" defers narrowing
until "the driver's actual access pattern is proven". The proven pattern, at
`000ce61`:

- The driver reads and writes the stream only through `AsyncRead` and
  `AsyncWrite`.
- It gets the exporter through `channel_binding()`, called by the caller's
  closure on the `&Unauthenticated<S>` the driver passes in.
- `AuthenticatedSession<S>` holds the `Unauthenticated<S>` in a private field
  and never returns it.
- No code in `crates/mw-session/src` or `bin/` calls `Unauthenticated::get_ref`
  or `into_inner`. The only callers of `get_ref` are mw-transport's own tests,
  which read the negotiated protocol version and handshake kind.
  `Unauthenticated::into_inner` has no caller anywhere, tests included.

Options, no decision taken. Each changes the Honesty statement table, which is
an ADR-017 revision:
- A. Keep the API. The ADR keeps claiming tiers 2 and 3 only.
- B. Remove or restrict `into_inner` (no caller at all). Restricting
  `get_ref` needs a replacement for the tests' read-only TLS inspection, such
  as a narrow accessor for protocol version and handshake kind.
- C. A sealed exporter trait in mw-transport implemented for the two
  tokio-rustls stream types, so the driver calls `channel_binding()` itself.
  This removes the closure and flagged choice 9, without a new crate edge.
- D. Make the handshake an mw-transport type that the driver starts, so the
  timeout always covers TLS (flagged choice 10).
B, C, and D can be combined. None reaches tier 1 while `AsyncWrite` is public
on `Unauthenticated<S>`.

## Open questions for the maintainer

From Slice 5:
- Narrowing options above, and whether C or D should land before binaries
  call the driver (T15, T16).
- INV-5 "only the driver constructs `AuthenticatedSession`" rests on
  `pub(super)` with no test or gate check. A compile-fail test needs trybuild
  (new crate); an xtask grep is the alternative (T13 finding 2).
- Feature leak: `cargo build --workspace --all-targets` turns on
  dev-dependency features, so once a binary depends on mw-session that build
  may compile it with `test-support`. A gate step over `cargo tree -e
  features` for shipping binaries would catch it; xtask/gate.sh is protected
  (T10 section 7). This matters from T16.
- Client-side 16 385-byte case is untestable: the extra byte sits in a TLS
  record a client holding `AUTH_RESPONSE` does not read. The single buffering
  rule does not say whether unread bytes must be detected (T12).
- Should `SelfConnection` be pinned before the client's proof check (T10)?
- Confirm the same-identity reflection rewrite as evidence for the
  Reflection row (T10).
- `hardened_config_gate.rs` matches rustc's E0423 message prose; a toolchain
  rewording breaks the test while the protection still holds (T11).
- rustls-rustcrypto cannot complete a TLS 1.2 handshake even between two TLS
  1.2 configs. Harmless for INV-1; the fixture control fails if the provider
  changes (T11).

Small follow-ups outside this docs-only task (T13 review):
- `authenticate_server` doc claims obligation 4 without naming
  `frame_coalesced_after_invalid_auth_confirm_is_never_processed` (rule 6).
- `SessionError::ConnectionClosed` (peer closes mid-header) and
  `SessionError::Io` have no test.

Carried from the Slice 4 report and not mentioned in the Rev 7 revision row
(the loop cannot tell whether they were decided):
- Machine self-verification of its own signature (Slice 4 choice 14).
- A local-side variant for local signature faults (choice 15).
- Purity script: denylist versus allowlist for private key types, and its
  known text-lint limits.
- The "Unknown algorithm code" versus "Unknown signature algorithm code" row
  mapping (choice 21).

Tooling:
- The static musl step did not run locally in any Slice 5 task
  (MW_SKIP_MUSL). `aarch64-unknown-linux-musl` was built by hand during T13
  review; `x86_64-unknown-linux-musl` does not link on macOS. Only CI covers
  both.
