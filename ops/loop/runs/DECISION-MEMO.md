# Decision memo: Slice 5 prerequisites

For the maintainer. Written by queue task T9 at HEAD `cbcebf6`. ADR-017 is
Revision 6. This memo lists options and their consequences. It decides
nothing. Where it gives byte counts, they are worked out from the ADR bound
constants, the 8-byte frame header (`crates/mw-proto/src/frame.rs`,
`HEADER_LEN = 2 + 2 + 4`), and postcard varint sizes. They are not
measurements.

Sections:
1. Hello placement relative to `AUTH_INIT`
2. Items waiting for ADR-017 Revision 7
3. Slice 5 prerequisites checklist
4. ADR-016 provider risk
5. NodeId fixed-array exemption

---

## 1. Hello placement relative to `AUTH_INIT`

### What the sources say

ADR-017 §*Authentication flow* names three messages and nothing else:

> Three messages after TLS 1.3 handshake completion: **one round trip plus a
> final client flight (~1.5 RTT)**.

ADR-017 §*Authoritative source*:

> `Hello`'s advertisement is **advisory** — usable for routing and
> diagnostics, never for a security decision.

(Quotations in this memo keep the ADR's own punctuation.)

ADR-017 §*Pre-authentication resource bounds*, the single buffering rule:

> **Total unprocessed bytes accepted before authentication completes must
> never exceed 16 384.**
> - Bytes trailing `AUTH_CONFIRM` in an already-read chunk **count toward this
>   limit**.

and bounds-before-allocation item 6:

> The pre-authentication framing layer applies its reduced maximum frame size
> against the length prefix **before** any postcard decode.

`docs/spec/wire-registry.md` assigns `0x0001 HELLO` (Active, pre-existing).
`docs/07-roadmap.md` §*Open decisions* records that `tls_channel.rs` sends
Hello right after the handshake as a transport slice 1 test artifact, not a
specification. The ADR has a per-message bound for each `AUTH_*` message
(`MAX_AUTH_INIT_BYTES` 4 096, `MAX_AUTH_RESPONSE_BYTES` 4 096,
`MAX_AUTH_CONFIRM_BYTES` 1 024) and none for a Hello payload. It bounds only
the element count (`MAX_HELLO_ALGS = 64`).

### Size arithmetic used below

- Hello worst case: postcard writes the 64-element count as 1 byte and each
  `u16` as at most 3 bytes, so the payload is at most 1 + 64 x 3 = 193 bytes.
  Framed: 201 bytes.
- Server inbound before it authenticates the client, without Hello:
  `AUTH_INIT` (8 + 4 096) + `AUTH_CONFIRM` (8 + 1 024) = 5 136 bytes. The
  remaining room under 16 384 for coalesced trailing bytes is 11 248.
- Client inbound before it authenticates the server, without Hello:
  `AUTH_RESPONSE` 8 + 4 096 = 4 104 bytes.
- The rule says "unprocessed bytes". It does not say whether a frame that was
  fully decoded and handled (for example a Hello the driver already consumed)
  still counts. The obligation row says "Cumulative pre-auth bytes exceeding
  16 384". Under a cumulative reading a pre-auth Hello always counts; under a
  buffered-at-any-instant reading it counts only while it sits unread.
  Revision 7 needs to say which reading applies, whichever option is chosen.

### Option A: Hello before `AUTH_INIT` (pre-authentication)

Wire behavior. The first frame after the handshake is Hello from the client.
The ADR would have to say whether the server also sends a Hello and where
(before `AUTH_RESPONSE` in the same flight keeps ~1.5 RTT; a separate server
Hello that the client waits for adds a round trip). Hello is not a field of
`AuthTranscriptV1`, and the transcript cannot gain it in v1 (it is a frozen
golden vector).

Integrity is the same as under option B once authentication succeeds. TLS 1.3
protects record integrity, so only an attacker who terminates TLS can change
Hello. That attacker holds two TLS sessions with two exporter values, and
ADR-017 §*Status of the exporter value* says MITM resistance "rests on a
relaying attacker terminating two *different* TLS sessions with two
*different* exporter values, and being unable to produce a peer signature
over the other session's value." Authentication then fails, so a Hello on a
session that authenticates came from the authenticated peer, even though it
is not in the transcript. The machine-level evidence for the binding half is
`mitm_relayed_auth_response_across_bindings_is_rejected_by_client`,
`mitm_relayed_auth_confirm_across_bindings_is_rejected_by_server`, and
`auth_response_replayed_into_session_with_other_binding_is_rejected_on_channel_binding`
(mw-session). TLS record integrity itself is a TLS 1.3 property (INV-1
requires TLS 1.3), not something a MESHWARDEN test asserts. Nothing yet tests
the whole path from a real TLS session through to rejection; that arrives
with the Slice 5 driver.

The difference from option B is timing. Under A the driver holds Hello before
the peer is authenticated, so the ADR has to forbid acting on it until
authentication completes. Under B that cannot happen.

Budget effect. Server inbound worst case rises to 5 337 bytes (room for
trailing bytes falls from 11 248 to 11 047). Client inbound rises to 4 305
if the server also sends Hello. Both stay under 16 384.

Driver behavior. The driver must handle a frame that is not an `AUTH_*`
message before the machine starts or between machine steps. The ADR's
§*Division of responsibility* says the machine consumes authentication
inputs; it does not mention Hello, so Revision 7 has to place Hello handling
in the driver or the machine. The driver needs a pre-auth frame bound for
Hello before decode (item 6 above), which is a new bound constant. It also
needs rules for: Hello missing, Hello repeated, Hello after `AUTH_INIT`, and
which local error each produces (`ProtocolViolation` is the closest Failure
behavior row: "Out-of-order message").

What Revision 7 would need to say:
- Hello's position in the flow diagram, for each role, and whether it is
  mandatory.
- A Hello payload bound constant (value is maintainer-only) in
  §*Pre-authentication resource bounds* and the bound-constant ownership list.
- That Hello bytes count toward `MAX_PREAUTH_UNPROCESSED_BYTES`, and the
  reading of "unprocessed".
- The local error for missing, repeated, or misplaced Hello.
- New Negative rows: Hello payload at bound passes, bound + 1 is
  `LimitExceeded`; Hello after `AUTH_INIT` is `ProtocolViolation`.
- How Hello relates to INV-8 ("Official MESHWARDEN drivers transmit no
  application frame before authentication completes") and to server
  obligation 3 in §*Application frames after `AUTH_CONFIRM`* ("The driver
  **must not read or decode another application frame** until
  `AUTH_CONFIRM` validates"). A pre-auth Hello is either an application frame,
  which INV-8 forbids, or a named exemption.
- That the driver must not act on a pre-auth Hello until authentication
  completes.

### Option B: Hello after authentication completes

Wire behavior. Hello becomes an ordinary frame under `AuthenticatedSession`.
The client may send it right after `AUTH_CONFIRM` (ADR-017 §*Application
frames after `AUTH_CONFIRM`*). The peer is authenticated and the TLS session
is bound to that identity before Hello is read. Integrity is the same as
under option A (see there); the difference is that no Hello is held before
the peer is authenticated. Flow length stays ~1.5 RTT. SLICE-4-REPORT choice
10 ("`start_server` returns only the machine; the server sends nothing until
AUTH_INIT") already matches this ordering on the server side.

Budget effect. None while authentication is in progress, except that a client
Hello coalesced after `AUTH_CONFIRM` counts toward the 16 384 limit under the
existing rule ("Bytes trailing `AUTH_CONFIRM` ... count toward this limit").
201 bytes fits inside the 11 248 bytes of room.

Driver behavior. Any Hello frame received before authentication completes is
a protocol error. The Failure behavior table does not name one for "known
message type, wrong phase". Candidates: `ProtocolViolation` ("Out-of-order
message") or `UnknownMessageType`. The second is wrong on its face because
the code is known. INV-12 already stops the server from decoding a Hello that
trails an unvalidated `AUTH_CONFIRM`.

What Revision 7 would need to say:
- That Hello is a post-authentication message, and the error for a pre-auth
  Hello.
- Whether Hello is mandatory after authentication and who sends first.
- A Negative row: Hello before `AUTH_INIT` (and between `AUTH_*` messages) is
  rejected with the named error and closes the channel.
- Whether `MAX_HELLO_ALGS` stays only in §*Bound-constant ownership* (it is
  not a pre-auth bound under this option).

### Option C: Hello is not used by the v1 session protocol

The certificate is already the authoritative capability statement
(§*Authoritative source*), and `AuthOutcome` already carries the peer's raw
capability codes. A v1 driver could reject Hello in every phase.

Wire behavior. `0x0001` stays Active in the registry. Retirement applies only
when a message kind is removed (`docs/spec/wire-registry.md` §*Retirement*),
so removing Hello from the protocol would be a registry decision too.

Budget effect. None.

Driver behavior. Same rejection path as option B, in every phase.
`tls_channel.rs`'s Hello round trip stays a framing test only.

What Revision 7 would need to say: that v1 sessions carry no Hello, the error
for receiving one, and whether `HELLO` is retired or kept for a later
protocol version. The two Hello Positive rows in §*Testing obligations* would
then cover only the decoder.

### Excluded shape: Hello fields inside `AuthInit`

Listed so it is not rediscovered later. `docs/spec/wire-registry.md`
§*Version compatibility* rule 2: "Within a given `WireVersion.major`, the
payload schema associated with a message code is immutable." Adding fields to
`AuthInit` would need a new `WireVersion.major` (and is a wire format change,
maintainer-only).

---

## 2. Items waiting for ADR-017 Revision 7

### 2.1 Hello `MAX_HELLO_ALGS + 1` obligation row

ADR-017 §*Testing obligations* Positive has "A `Hello` with exactly
`MAX_HELLO_ALGS` codes round-trips. Pinned by
`encode_decode_symmetry_at_bound_edges`." There is no bound + 1 row, though
CLAUDE.md evidence rule 4 asks for both edges. The roadmap carries it under
"Outside ADR-017's list": `Hello` at `MAX_HELLO_ALGS + 1` rejected as
`BoundExceeded { declared: 65, max: 64 }` on construct and decode, Covered by
`hello_bound_plus_one_is_rejected_at_exact_edge` (mw-proto). Revision 7 would
add it as a Negative row. If option A in section 1 is chosen, the row's
expected error at session level is `LimitExceeded` and its owner is the
driver; under B or C it stays a decode-level row.

### 2.2 Machine owns certificate errors

QUEUE "Decisions in force" records the maintainer's reading of ADR-017
§*Division of responsibility* ("Performs certificate validation"):
`MalformedCertificate`, `LimitExceeded` from certificate bounds,
`PeerCertificateNotValidAt`, `IssuerKeyMismatch`, and `SubjectKeyMismatch`
are machine-level; `MalformedMessage`, `UnknownMessageType`, and cumulative
pre-auth bytes stay with the driver. The ADR text does not say this
explicitly.

Open edge, from SLICE-4-REPORT choice 24: the 2 048-byte certificate bound is
enforced by the message field type (`BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>`
in `AuthInit` and `AuthResponse`), which the driver decodes before the
machine sees the certificate
(`certificate_over_wire_bound_is_not_constructible_as_machine_input`). The
roadmap treats that row as a message bound owned by Slice 5. The QUEUE
decision says certificate-bound `LimitExceeded` is machine-level. Revision 7
would need to say which layer owns the oversized-certificate row.

Consequence of recording it: the roadmap's owner rule (§*Testing obligation
coverage*) currently cites QUEUE.md as its authority. After Revision 7 it can
cite the ADR.

### 2.3 Exporter return type chosen in T8

ADR-017 §*Channel binding* fixes label, context `None`, and exactly 32 bytes.
It does not name a type. T8 chose a transport newtype,
`mw_transport::ChannelBinding`, wrapping `mw_proto::BoundedBytes<32>`, built
only through a private exact-length constructor, with redacted `Debug`
(ADR-017 §*Status of the exporter value*) and `into_bounded_bytes()` that
feeds the machine's existing `BoundedBytes<32>` input. The reason given: bare
`BoundedBytes<32>` admits shorter values.

Related points Revision 7 could settle at the same time:
- `CHANNEL_BINDING_LEN = 32` exists twice: in mw-transport and as a private
  constant in `crates/mw-session/src/machine/auth.rs`. A single home in
  mw-proto would be a wire-constant addition (maintainer-only).
- mw-transport has two error variants, `ChannelBindingUnavailable(rustls::Error)`
  and `ChannelBindingLength { expected, actual }`, for one Failure behavior
  row ("Exporter unavailable or wrong length" -> `ChannelBindingUnavailable`).
  The driver must map both to `AuthError::ChannelBindingUnavailable`.
- SLICE-4-REPORT choice 18: a wrong-length binding that reaches the machine
  is `ProtocolViolation(ExactLength)`, while the Failure behavior table names
  `ChannelBindingUnavailable` for "wrong length". The ADR text supports both
  readings (driver check versus machine check). With the T8 newtype, a
  wrong-length value cannot reach the machine through the official path, so
  the machine's check is defensive only.
- `ChannelBindingUnavailable` has no test: an `Unauthenticated` value exists
  only after a completed handshake, so the public API cannot make rustls
  refuse the export (T8 section 7).

### 2.4 Flagged choices from SLICE-4-REPORT.md that touch ADR text

Numbers are the report's choice numbers. Choices 3, 5, 7, 9 to 13, 19, 22,
and 25 to 30 are left out here because they do not touch ADR text (choice 10 is
cited under section 1 option B). Code and tooling items that block Slice 5
are in section 3.

| # | Choice | ADR text affected | What Revision 7 would need |
|---|---|---|---|
| 1 | Machine takes decoded `mw_proto` messages, not bytes | §*Division of responsibility* ("Consumes validated inputs") | Confirm, or require byte input |
| 2 | `AuthStart.issuer_public_key` is a single Ed25519 trust anchor | INV-3 | State whether v1 allows one or several anchors |
| 4 | `AuthOutcome::new_unverified_for_tests` is public and `#[doc(hidden)]` | INV-5 (enforcement "Type system") | INV-5 holds only if the driver never accepts an externally built outcome; either restrict the constructor or restate the enforcement strength |
| 6 | `CertificateFault` adds `MalformedSubjectPublicKey` and `LifetimeExceedsMaximum` | §*Failure behavior* table | Add the rows, or map them to existing ones |
| 8 | `LimitExceeded { declared, max }` cannot say which certificate field overflowed | RSK-017-16 covers decode only | Extend RSK-017-16 to the session error, or not |
| 14 | Machine does not self-verify its own signature before sending | silent | Whether self-verification is required |
| 15 | Local signature faults use peer-class variants | §*Failure behavior* | Whether local faults need a local-side variant |
| 16 | Server uses the `now` from `AuthStart` for client certificate validity and `authenticated_at`, validates at `AUTH_INIT`, and releases the outcome at `AUTH_CONFIRM` | §*Session validity*, §*Transition points* | Whether `AUTH_CONFIRM` must carry a fresh `now` (a certificate that expires between the two messages is accepted today) |
| 17 | A node may authenticate to itself | silent | Whether a peer whose subject equals the local subject is rejected, and by which layer |
| 18 | Wrong-length binding at the machine | §*Failure behavior* | See 2.3 |
| 20 | INV-14 rests on a denylist lint plus a manual audit | INV-14 enforcement "Type system" | Restate the strength, or require a compile-time proof (roadmap row is Partial, owner T9 memo) |
| 21 | Which tests serve "Unknown algorithm code" versus "Unknown signature algorithm code" | §*Testing obligations* | Define the first row now that Hello accepts unknown codes |
| 23 | Machine terminality stands in for "must close the channel" | §*Testing obligations* Negative heading | Confirm the reading for machine-level rows |
| 24 | Oversized certificate row owner | see 2.2 | see 2.2 |

Rows unreachable in v1, from the report's open questions and roadmap rows
marked owner `T9 memo`:
- Signature algorithm != certificate key algorithm (`UnsupportedAlgorithm`):
  Partial. `auth_algorithm` and the certificate key algorithm are both
  Ed25519, so the `auth_algorithm` check fires first.
- Node id unparseable (`ProtocolViolation`): Partial. Node ids never travel
  on the wire; both come from certificate subjects (QUEUE decision "T3 node
  ids").
- Node id != certificate subject (`ProtocolViolation`): Gap, for the same
  reason. The machine still runs the check.

ADR-017 §*NodeId representation* says "`mw-session` must verify, for each
endpoint, that the transcript's node-id field: 1. parses as a valid `NodeId`,
and 2. equals the `subject` of the corresponding certificate." Options for
Revision 7: keep the rows as obligations that become reachable only if node
ids are ever sent separately; restate them as "checked, unreachable in v1";
or drop them while node ids derive from subjects.

Other open questions from the report that need ADR text:
- `AUTH_VERSION_V1` (the literal 1 from the `AuthTranscriptV1` block) lives
  in `mw-session::machine`. Moving it to mw-proto is a wire-constant change
  (QUEUE decision "T3 auth_version").
- Whether the "nonce reuse" row means only the per-connection check, with
  cross-connection replay covered by the `channel_binding` rows.

---

## 3. Slice 5 prerequisites checklist

Decisions and documents (maintainer):
- [ ] Hello placement (section 1), recorded in ADR-017 Revision 7.
- [ ] Reading of "unprocessed bytes" in the single buffering rule (section 1).
- [ ] Owner of the oversized-certificate row (section 2.2).
- [ ] Error for a known message code in the wrong phase (sections 1 B and C).
- [ ] `ChannelBindingUnavailable` versus `ProtocolViolation(ExactLength)`
      (section 2.3).
- [ ] Dependency edges for the driver. ADR-017 §*Crate ownership* shows
      `mw-transport -> mw-session`. It does not list tokio or a CSPRNG crate
      for mw-session. QUEUE "Maintainer-only" treats edges not listed in
      §*Crate ownership* as maintainer decisions, and
      `crates/mw-session/Cargo.toml` says "The mw-transport edge, tokio, and
      rustls arrive with the driver in Slice 5."
- [ ] Nonce source. The driver "Supplies ... CSPRNG nonces" (§*Division of
      responsibility*). mw-crypto has no nonce API today (its only `OsRng`
      use is key generation in `crates/mw-crypto/src/ed25519.rs`), and only
      mw-crypto may import primitive crypto crates (CLAUDE.md invariants).
      Decide whether mw-crypto gains a nonce function.
- [ ] Signing path. The driver "Performs signing in response to the machine's
      request". Decide which key type the driver holds (mw-identity keystore
      or mw-crypto) and how it answers a `SignRequest`.
- [ ] A value or input for `policy_max_session_duration` at the driver
      (QUEUE: "No default value is chosen in Slice 4").
- [ ] Wall-clock timeouts: §*Failure behavior* says they "belong to the
      driver slice". No values or error variant exist.
- [ ] Whether `new_unverified_for_tests` moves behind a `test-support`
      feature before the driver exists (choice 4, INV-5).
- [ ] Self-connection rejection, and the server's time of authentication
      (choices 16, 17).

Code and evidence the driver slice will own (no decision needed, listed so
nothing is lost):
- [ ] Resumption and 0-RTT disabled in rustls configuration, with a test
      (ADR-017 §*Resumption and 0-RTT*). `client_config()` and
      `server_config()` in `crates/mw-transport/src/channel.rs` set TLS 1.3
      only and do not touch resumption or ticket fields, so rustls defaults
      apply. Whether those defaults allow resumption is unverified here; the
      Slice 5 test has to settle it.
- [ ] TLS 1.2 refused before authentication, with a test (INV-1).
- [ ] Rows marked Slice 5 in the roadmap: duplex mutual authentication to
      `AuthenticatedSession`, exact-length 33, oversized certificate (pending
      2.2), each message over its bound, trailing bytes after `AuthInit` and
      `AuthResponse`, unknown message code, code `0x0000`, cumulative pre-auth
      bytes, invalid `AUTH_CONFIRM` with trailing frame, `SessionExpired`.
- [ ] The violation channel is never held across `.await` (ADR-017
      §*Bounded-decode doctrine*, RSK-017-14).
- [ ] Map both mw-transport channel-binding errors to
      `AuthError::ChannelBindingUnavailable` (section 2.3).
- [ ] Keep `driver.rs` outside the machine purity scan (the self-test already
      checks this).
- [ ] Refresh the roadmap Current position: it is "as of `acf0d88`" and still
      says mw-transport has no exporter (T8 section 7).

Environment:
- [ ] Run the gate on Linux: the musl build step and the purity script under
      GNU grep have not run yet (QUEUE header; SLICE-4-REPORT open
      questions).
- [ ] cargo deny warns about yanked `pin-project-lite` 0.2.17 via tokio
      (SLICE-4-REPORT). Non-fatal.

---

## 4. ADR-016 provider risk

### Facts

- `Cargo.lock`: `rustls-rustcrypto 0.0.2-alpha`, `rustls 0.23.48`,
  `rustls-webpki 0.102.8` (pulled by rustls-rustcrypto) and `0.103.17` (used
  by rustls), `rsa 0.9.10`.
- The QUEUE task text states rustls-rustcrypto has had no release since April
  2024. This memo did not re-check the registry.
- `deny.toml` ignores RUSTSEC-2026-0098, -0099, -0104, -0049, and -0382
  (webpki 0.102.8; reason: rustls-rustcrypto uses it only for `alg_id`
  constants, and rustls validates paths with 0.103.17), RUSTSEC-2026-0387
  (crypto-bigint 0.5.5 through p256 0.13; reached by the dev-cert signer and
  rustls-rustcrypto), RUSTSEC-2023-0071 (rsa Marvin; no RSA private key is
  loaded), and RUSTSEC-2024-0436 (`paste`, unmaintained proc macro). Four of
  these reasons say "Revisit with the ADR-016 provider review" (0098, 0049,
  0382, 0387). This list covers the provider-related ignores only;
  `deny.toml` also ignores RUSTSEC-2026-0620 (curve25519-dalek), which is
  not provider-related.
- ADR-016 §*Revisit triggers* includes "`rustls-rustcrypto` reaches an
  audited, production-declared state". It has no trigger for an
  unmaintained provider or for accumulated ignored advisories.
- ADR-017 §*Coupled decisions*: "Application-layer authentication exists
  largely to avoid coupling identity to this provider." RSK-017-11:
  "`rustls-rustcrypto` is 0.0.2-alpha and unaudited. Accepted under ADR-016
  for PoC only." ADR-017 §*Revisit triggers*: "`rustls-rustcrypto` reaches a
  stable audited release, or is replaced."
- INV-11 and the ADR-016 gate: no `ring` or `aws-lc*` reachable from
  mw-transport or mw-session.

Because mesh identity does not depend on the TLS provider, replacing the
provider affects TLS confidentiality, the channel-binding exporter, and the
build gate. It does not affect `AuthTranscriptV1`, certificates, or golden
vectors.

### Options

**P1. Keep rustls-rustcrypto 0.0.2-alpha.**
Consequences: the ignore list stays and may grow; webpki 0.102.8 and rsa stay
in the tree. The pure-Rust static-musl gate (ADR-003, ADR-006) is unchanged.
ADR-016 would need: a revisit trigger for "no upstream release for N months"
or "M ignored advisories", and a statement that the reachability arguments in
`deny.toml` are part of the accepted risk.

**P2. Track rustls-rustcrypto's upstream main branch (git dependency) or a
newer pre-release if one exists.**
Consequences: may drop webpki 0.102.8. `deny.toml` sets
`unknown-git = "deny"`, so a git source needs an explicit allowance. A new
third-party source is maintainer-only (QUEUE). Unpublished code has no
release process to track.
ADR-016 would need: the source and pin policy, and an amended `deny.toml`
sources rule.

**P3. Vendor or fork rustls-rustcrypto into the workspace.**
Consequences: MESHWARDEN maintains a TLS provider. Removes the stale pins
under its own control, but the crypto-boundary rule ("only mw-crypto imports
primitive crypto crates") would have to be reconciled with a provider crate
that imports RustCrypto primitives, or the fork would live under mw-crypto.
ADR-016 would need: ownership, review expectations, and the crypto-boundary
reconciliation (which also touches `.cursor/rules/crypto-boundary.mdc`, a
protected path).

**P4. A different pure-Rust provider, if one exists.**
This memo did not survey candidates. Consequences depend on the candidate:
suite coverage, exporter support (ADR-017 §*Verified capability* was a spike
on the current stack and would need repeating), musl build.
ADR-016 would need: the candidate, the repeated exporter spike result, and
the same experimental-status risk statement it has today.

**P5. Switch to `aws-lc-rs` (ADR-016's named fallback).**
ADR-016: "It is the leading candidate *if and when* the gate is relaxed or a
FIPS driver appears." Consequences: breaks the pure-Rust static-musl gate;
violates INV-11 and the ADR-016 gate as written (`aws-lc` reachable); opens
the FIPS path (ADR-005 coupling). ADR-017 INV-11 and its dependency-gate
greps would change too.
ADR-016 would need: superseding, with the gate relaxation recorded against
ADR-003 and ADR-006.

**P6. `ring`.**
Same gate break as P5, without the FIPS path. ADR-016 already rejects it
("No advantage over aws-lc-rs for our constraints").

---

## 5. NodeId fixed-array exemption

QUEUE "Decisions in force": `NodeId` (`crates/mw-identity/src/node_id.rs`)
keeps its in-memory `prefix: [u8; NODE_ID_PREFIX_LEN]`. It is not a wire or
spec field: `NodeId` serializes only as its 34-character text form
(`collect_str` / `deserialize_str`), so `crypto-boundary.mdc` does not apply.

ADR-017 context: §*NodeId representation* says "`AuthTranscriptV1` uses the
**existing canonical textual representation** — exactly 34 ASCII bytes. **No
new raw 16-byte NodeId wire representation is introduced.**" The structural
obligation "No fixed-size crypto array in any `mw-proto` wire or spec
structure" is checked only over `crates/mw-proto/src`
(`xtask/check-no-fixed-crypto-arrays.sh`), so the NodeId array is outside
that check by scope, not by an exemption.

What Revision 7 would record: that in-memory derived values in mw-identity
may use fixed arrays when they never serialize in raw form, with NodeId as
the instance and its text-only serde as the reason. Consequence of not
recording it: a future reviewer applying `crypto-boundary.mdc` literally may
flag the field, and the decision lives only in QUEUE.md.

The text-only serde form, which the exemption's reasoning rests on, is pinned
indirectly: `wire_golden_vector_decodes_and_reencodes_identically`
(mw-identity, `crates/mw-identity/tests/wire.rs`) decodes a hex byte fixture
whose subject and issuer fields are the 34-character text, and asserts them
equal to `NodeId` values. No test targets NodeId serde on its own. Whether a
dedicated test is wanted is a question for the maintainer.
