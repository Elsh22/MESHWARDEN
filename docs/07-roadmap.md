# 07-roadmap

## Purpose

This document sequences implementation work, states the current position, and records exit criteria for the next slice. Decisions live in `docs/adr/`. Schemas live in `docs/spec/`. This document cites those sources.

## Working method

Documentation leads code. An ADR or spec change precedes the code that depends on it.

One slice is one crate or one bounded concern. One agent conversation per slice. Each slice ends with a report that is independently reviewed against committed source before the next slice is scoped.

Security claims must be evidenced by tests.

Build gate: every slice's exit criteria include `cargo test --workspace` and `cargo build --workspace --all-targets`, not only the tests of the crate under change. Slice 3 changed a public `mw-proto` type and broke `mw-transport`'s tests, undetected from `e5a5501` until the Repair (post-Slice 3) slice.

Lessons that keep recurring, and that are now standing review checks:

- (a) A test must check what the code should do.
- (b) Canonical encodings are proven by byte-level fixtures.
- (c) A bound is enforced where the information to name the violation exists.
- (d) Green tests are not sufficient if they only confirm existing behavior.

## Completed work

Slice numbers are maintainer-confirmed. Rows without a slice number predate slice numbering.

| Commit(s) | Area | What landed | Governing ADR/spec |
|---|---|---|---|
| `5d63c5f` | Repository | Initial commit (README only). | None recorded |
| `b39bdd9` | Planning | Phase 3 plan in `docs/README.md`. | None recorded |
| `51e072b` | Bootstrap | Workspace skeleton, `deny.toml`, and the crypto-boundary check. | `.cursor/rules/crypto-boundary.mdc` |
| `312846f`, `06c05de`, `b9c8a2b` | mw-crypto | Public-key verifier, algorithm registry under `docs/spec/`, and secret-key zeroize (`312846f`, continued in `06c05de`). `AlgId` registry-code conversion centralized (`b9c8a2b`). | `docs/spec/algorithm-registry.md` |
| `c713068` | mw-proto framing | Frame codec, `Hello`, wire version, and algorithm-code mapping. Commit subject is "update". | ADR-015, `docs/spec/wire-registry.md`, `docs/spec/algorithm-registry.md` |
| `f2270a9` | Identity; ADR-015; ADR-016 | `NodeId`, certificate, and keystore types. ADR-015 and ADR-016 added in this commit. Commit subject is "update". | ADR-015, ADR-016 |
| `01541f8` | Transport | TLS channel, development certificate, and verify wrapper. Commit subject is "update 2". | ADR-016 |
| `9602626` | Hygiene | Stop tracking Rust build artifacts. | None recorded |
| `b1911bd` | Identity and transport (slice-one) | Boundary hardening, including subject/issuer key consistency. | ADR-017 (builds on this commit) |
| `2826b9f`, `f478136`, `7fadab0`, `bfccd91`, `3dfc86a` | ADR-017 | Mesh identity and TLS channel binding. Revision 5 was recorded and corrected before push. | ADR-017 |
| `b2ee556`, `9c30702`, `893c9b2`, `27e2aa0` | Bounded decode (Slice 1 / 1b) | Allocation-safe bounded types, Hello preallocation removed, allocation-discrimination tests, depth-aware violation scope. | ADR-017 |
| `7fcf808`, `2ffba60`, `984e67c`, `7632c4c`, `bd20110` | Certificate capability and wire form (Slice 2 (2a/2b)) | Raw capability codes and validation hardening, subject-key point-validity coverage, discrimination-margin enforcement, certificate wire representation, field bounds checked before encode. Code comments label `7fcf808` as 2a and `7632c4c` as 2b. `2ffba60`, `984e67c`, and `bd20110` carry no label, so the group is not split. | ADR-017, `docs/spec/algorithm-registry.md` |
| `e5a5501` | Authentication messages (Slice 3) | `AuthInit`, `AuthResponse`, `AuthConfirm`, and `AuthTranscriptV1`. Hello carries unknown algorithm codes. `MAX_HELLO_ALGS` allocated. | ADR-017 |
| `3dac79a`, `65723e7`, and the roadmap commit that adds this row | Repair (post-Slice 3) | `tls_channel.rs` builds `Hello` from raw registry codes and compiles again. `Hello` bound pinned at `MAX_HELLO_ALGS + 1` with byte fixtures. Workspace build gate, slice numbering, obligation coverage, and the Hello placement decision recorded here. | ADR-017 |
| `42f73e5`, `f2d20bd`, `002f398`, `0950e29`, `71adf3d`, `acf0d88`, and the roadmap commit that adds this row | mw-session::machine (Slice 4 (4a-4f)) | New `mw-session` crate and machine purity check (4a). Machine API, `AuthOutcome` accessors, and error taxonomy (4b). Client path (4c). Server path (4d). Adversarial matrix, no defects found (4e). Structural closure; `SessionExpired` moved to Slice 5 (4f). Slice report: `ops/loop/runs/SLICE-4-REPORT.md`. | ADR-017 |
| `cbcebf6` | Transport exporter | Channel-binding exporter on `Unauthenticated<S>` with `mw_proto::EXPORTER_LABEL_V1`, no context, 32 bytes. | ADR-017 |
| `5a6f5ea`, `69947ed`, `2c978ae`, `000ce61`, and the roadmap commit that adds this row | mw-session::driver (Slice 5 (5a-5d)) | `test-support` feature gate for the `AuthOutcome` test constructor, `mw-crypto` nonce function, and `SelfConnection` (5a). TLS configs with resumption and 0-RTT disabled, behind hardened config newtypes (5b). Async authentication driver over `Unauthenticated<S>` with pre-auth bounds and one handshake timeout (5c). `AuthenticatedSession<S>` with `now`-checked operations (5d). Slice report: `ops/loop/runs/SLICE-5-REPORT.md`. | ADR-017 |

## Current position

This section is as of `000ce61`, where ADR-017 is Revision 7. Slice 5 has landed. `mw-session` holds the pure `mw-session::machine` and the async `mw-session::driver`: `authenticate_client` and `authenticate_server` run the TLS handshake future and the three authentication messages under one handshake timeout and return an `AuthenticatedSession<S>`. Its `send_frame`, `recv_frame`, and `peer_identity` take `now` and return `SessionExpired` at `session_valid_until`. No application message code is allocated, so `recv_frame` rejects every frame (`ops/loop/QUEUE.md` "Decisions in force", T13 option C). `mw-transport` has the exporter and hardened TLS configs. No binary uses the driver yet. Next is the two-machine demo (`mw-ca`, `mw-agent`), then the relay demo memo.

## Done: Slice 4, mw-session::machine

Closed at `acf0d88`. Every row below is now in §*Testing obligation coverage*; rows Slice 4 could not close are marked Partial or Gap there with the reason. The text below is the scope as planned.

Goal: the pure `AuthMachine`, per ADR-017 §*Division of responsibility*.

First step: create `crates/mw-session` and add it to the workspace members list. Its allowed dependency edges are exactly those in ADR-017 §*Crate ownership*. It must not depend on `mw-trust`.

In scope: the machine only. Out of scope: the driver, any I/O, tokio, rustls, clocks, timers, entropy, private key types, and `AuthenticatedSession<S>` construction.

Tests: the ADR-017 §*Testing obligations* rows that are decidable at the machine level:

- Reflection, cross-session replay, MITM relay, role confusion, unknown-key-share.
- Certificate outside validity at the supplied `now`.
- Issuer and subject mismatch.
- Signature-list arity and duplicates.
- Algorithm mismatches.
- Node id checks.
- Out-of-order messages and nonce reuse.

`SessionExpired` was in this list and moved to Slice 5: ADR-017 §*Division of responsibility* puts the operations that return it on `AuthenticatedSession`, which the driver builds.

Rows that need a real stream or a TLS configuration belong to Slice 5, listed in §*Then*.

Structural checks from ADR-017 §*Testing obligations* that apply to this slice:

- `cargo tree -p mw-session --depth 1 | grep mw-trust` is empty.
- `cargo tree -p mw-session | grep -Ei 'aws-lc|ring'` is empty.
- No clock read, socket, timer, or sleep anywhere in `mw-session::machine`.
- No private key type reachable from `AuthMachine`.

Exit criteria: every machine-level row has a named test. Each negative test asserts the specific error variant, not just `is_err`. All structural checks are run, and their output is pasted in the slice report.

## Then

**Slice 5: `mw-session::driver` (async). Done** at `000ce61` (tasks T10 to T13 in `ops/loop/QUEUE.md`). Every driver-level row is now in §*Testing obligation coverage*. The slice report is `ops/loop/runs/SLICE-5-REPORT.md`.

**Demo: two machines, one mutual authentication.** Next. `mw-ca` issues identity files per `docs/spec/identity-files.md`; `mw-agent` runs TLS and the driver over TCP and logs the peer `NodeId`. Then a decision memo for the relay demo.

**After Slice 5.** Revisit `Unauthenticated<S>` API narrowing with the driver's proven access pattern (ADR-017 §*Revisit triggers*). The access pattern is recorded in the Slice 5 report; the decision is the maintainer's.

**Post-quantum signatures.** Not decided. ADR-017 §*Bound-constant ownership and sizing* records that a post-quantum migration moves the bound-constant family, the transcript, and the exporter-label version together. That evaluation is its own ADR.

## Testing obligation coverage

One row per row of ADR-017 §*Testing obligations* (Revision 7), as of the Slice 5 close-out (`000ce61`). Machine-level tests are in `crates/mw-session/tests/` (`client.rs`, `server.rs`, `adversarial.rs`, `api.rs`, `self_connection.rs`). Driver-level tests are in `crates/mw-session/tests/` (`driver.rs`, `session.rs`, `test_support_gate.rs`) and `crates/mw-transport/tests/` (`tls_hardening.rs`, `hardened_config_gate.rs`, `channel_binding.rs`).

- Level: where the cited evidence sits, or where the row will be tested if there is none. decode is `mw-proto`, identity is `mw-identity`, machine is Slice 4, driver is Slice 5.
- Covered: a named test asserts the variant or property the row names. Owner is Done.
- Partial: a test asserts a lower-level variant (for example `BoundExceeded` where the row names `LimitExceeded`), or covers only part of the row. Owner is the slice that maps it to the session error.
- Planned: no evidence yet; Owner is the slice that will add it.
- Gap: no test, and no slice owns the row. Owner is None, or `T9 memo` when the row waits on a maintainer decision.
- Owner `T9 memo` also marks Partial rows that no v1 slice can close, because the v1 machine cannot reach the failing case. `T9 memo` is the loop's decision memo (`ops/loop/runs/DECISION-MEMO.md`); the maintainer decides these rows in an ADR-017 revision.
- Owner `Rev 7` marks the two node-id rows. ADR-017 Revision 7 records them as checked but unreachable in v1 while node ids derive from certificate subjects. They become testable under the ADR-017 §*Revisit triggers* item "Node ids ever travel separately from certificates".
- ADR-017 says each Negative row "must close the channel". Closing the channel is a driver action (Slice 5). The driver drops the stream on every error, which closes the transport. Tests assert closure for the handshake timeout (`server_with_silent_client_is_handshake_timeout_and_connection_closed`) and, through `assert_session_closed` in `crates/mw-session/tests/session.rs`, for the `AuthenticatedSession` errors `SessionExpired`, `UnknownMessageType`, `ProtocolViolation`, `LimitExceeded`, `UnsupportedWireVersion`, and `CodeNotSendable`. `SessionError::ConnectionClosed` and `SessionError::Io` have no test, and `SessionError::Encoding` is unreachable (`ops/loop/runs/SLICE-5-REPORT.md` "Open questions"). At machine level, a Negative row is Covered when the named error is asserted and the machine is terminal afterwards: every later input is `ProtocolViolation(UnexpectedInput)`. Structurally, `handle` sets the state to `Failed` before any handler runs (`crates/mw-session/src/machine/auth.rs`); the tests sample one rejection per input stage: `valid_response_after_rejected_response_is_unexpected_input`, `correct_signature_after_rejected_signature_is_unexpected_input`, `valid_auth_init_after_rejected_auth_init_is_unexpected_input`, `correct_server_signature_after_rejected_signature_is_unexpected_input`, and `valid_auth_confirm_after_rejected_auth_confirm_is_unexpected_input` (mw-session).
- Owner for Partial rows follows ADR-017 §*Division of responsibility*: the machine "consumes validated inputs", and the driver "performs framed I/O under the pre-authentication bounds". So `ProtocolViolation`, `UnsupportedAlgorithm`, and validity rows go to Slice 4. Certificate decode and validation errors, including `MalformedCertificate` and `LimitExceeded` from certificate bounds, are also machine-level (maintainer reading of ADR-017 §*Division of responsibility*, recorded in `ops/loop/QUEUE.md` "Decisions in force"), except `MAX_CERTIFICATE_WIRE_BYTES`, which ADR-017 Rev 7 makes driver-owned. `LimitExceeded` for message and pre-auth bounds, `MalformedMessage`, and `UnknownMessageType` rows go to Slice 5.

**Positive**

| Obligation | Level | Status | Evidence | Owner |
|---|---|---|---|---|
| Mutual authentication over `tokio::io::duplex` reaches `AuthenticatedSession` with correct peer `NodeId` and capabilities | driver | Covered | `full_client_server_run_yields_matching_peer_node_ids_and_capability_sets` (mw-session) runs both machines in memory and checks peer `NodeId`s and capability sets. Over TLS on `tokio::io::duplex`: `mutual_authentication_succeeds_with_peer_node_ids_and_capabilities` (mw-session) drives both sides through `mw-session::driver` to an `AuthenticatedSession` and checks peer `NodeId`s and capability codes through `peer_identity`. | Done |
| `AuthTranscriptV1` golden vector | decode | Covered | `auth_transcript_v1_golden_vector_is_permanently_frozen` (mw-proto) | Done |
| `certificate_signing_bytes` golden vectors unchanged | identity | Covered | `golden_vector_canonical_form_and_node_id_are_unchanged` (mw-identity) | Done |
| `certificate_wire_bytes` round-trips; re-encode equals original | identity | Covered | `wire_golden_vector_decodes_and_reencodes_identically`, `sign_to_wire_from_wire_verify_round_trip_preserves_signing_bytes` (mw-identity) | Done |
| Exporter is 32 bytes, deterministic within a session, distinct across sessions | driver | Covered | `exporter_is_exactly_32_bytes_on_both_sides`, `repeated_export_is_deterministic_within_a_session`, `binding_differs_across_independent_sessions`, `client_and_server_derive_identical_binding_within_one_session`, `binding_equals_rfc8446_exporter_with_v1_label_and_no_context` (mw-transport) | Done |
| Certificate with `MAX_CERT_CAPABILITIES` capabilities encodes within `MAX_CERTIFICATE_WIRE_BYTES` | identity | Covered | `sixty_four_capabilities_encode_within_wire_byte_budget` (mw-identity) | Done |
| Unknown capability code round-trips the wire form; signing bytes unchanged | identity | Covered | `unknown_capability_code_survives_wire_decode_and_reencodes`, `unknown_capability_code_signing_bytes_indifferent_to_resolvability` (mw-identity) | Done |
| `has_capability` correct for a known code alongside an unknown code | identity | Covered | `has_capability_searches_raw_codes_with_unknown_present` (mw-identity). On `AuthOutcome`: `has_capability_true_for_known_code_alongside_unknown_code`, `has_capability_false_for_absent_known_code_alongside_unknown_code` (mw-session) | Done |
| `Hello` with an unknown algorithm code is accepted | decode | Covered | `unknown_hello_algorithm_code_is_accepted` (mw-proto) | Done |
| `Hello` with exactly `MAX_HELLO_ALGS` codes round-trips | decode | Covered | `encode_decode_symmetry_at_bound_edges`, `hello_bound_plus_one_is_rejected_at_exact_edge` (mw-proto) | Done |
| `AuthTranscriptV1` worst case pinned at 4293 bytes | decode | Covered | `auth_transcript_worst_case_fits_max_auth_transcript_bytes` (mw-proto) | Done |

**Negative**

| Obligation | Level | Status | Evidence | Owner |
|---|---|---|---|---|
| Reflection: rejected on `role` | machine | Covered | `server_proof_reflected_back_to_server_as_auth_confirm_is_rejected_on_role`, `client_proof_reflected_back_to_client_as_auth_response_is_rejected_on_role` (control differs only in the role byte), `server_proof_reflected_between_distinct_identities_is_auth_proof_invalid` (mw-session) | Done |
| Cross-session replay: rejected on `channel_binding` | machine | Covered | `auth_response_replayed_into_session_with_other_binding_is_rejected_on_channel_binding`, `auth_confirm_replayed_into_session_with_other_binding_is_rejected_on_channel_binding` (mw-session) | Done |
| MITM relay: rejected on `channel_binding` | machine | Covered | `mitm_relayed_auth_response_across_bindings_is_rejected_by_client`, `mitm_relayed_auth_confirm_across_bindings_is_rejected_by_server` (mw-session) | Done |
| Role confusion: rejected | machine | Covered | `server_proof_signed_in_client_role_is_rejected_by_client`, `client_proof_signed_in_server_role_is_rejected_by_server` (mw-session) | Done |
| Unknown-key-share: rejected | machine | Covered | `attacker_certificate_with_proof_naming_honest_server_is_rejected_by_client`, `attacker_proof_naming_honest_server_node_id_only_is_rejected_by_client`, `attacker_certificate_with_honest_server_proof_is_rejected_by_client`, `attacker_certificate_with_proof_naming_honest_client_is_rejected_by_server`, `attacker_proof_naming_honest_client_node_id_only_is_rejected_by_server`, `attacker_certificate_with_honest_client_proof_is_rejected_by_server` (mw-session). Only the node id field is isolated by a control; no test isolates the certificate field alone. | Done |
| Certificate outside validity: `PeerCertificateNotValidAt` | machine | Covered | `peer_certificate_not_yet_valid_is_not_valid_at`, `peer_certificate_at_exactly_valid_until_is_not_valid_at`, `client_certificate_not_yet_valid_is_not_valid_at`, `client_certificate_at_exactly_valid_until_is_not_valid_at` (mw-session). Lower level: `certificate_is_expired_at_and_after_valid_until`, `certificate_is_not_yet_valid_before_valid_from` (mw-identity). | Done |
| Wrong-but-valid issuer key: `IssuerKeyMismatch`, not `BadSignature` | machine | Covered | `peer_certificate_from_wrong_but_valid_issuer_is_issuer_key_mismatch`, `expired_peer_certificate_from_wrong_issuer_is_issuer_key_mismatch`, `client_certificate_from_wrong_but_valid_issuer_is_issuer_key_mismatch`, `expired_client_certificate_from_wrong_issuer_is_issuer_key_mismatch` (mw-session). Lower level: `wrong_issuer_key_fails_as_issuer_mismatch_not_bad_signature`, `expired_certificate_with_wrong_issuer_reports_issuer_mismatch` (mw-identity). | Done |
| Subject mismatch: `SubjectKeyMismatch` | machine | Covered | `peer_certificate_subject_not_derived_from_its_key_is_subject_key_mismatch`, `client_certificate_subject_not_derived_from_its_key_is_subject_key_mismatch` (mw-session). Lower level: `subject_key_mismatch_is_rejected_by_sign_and_verify` (mw-identity). | Done |
| Tampered proof signature: `AuthProofInvalid` | machine | Covered | `tampered_proof_signature_is_auth_proof_invalid`, `proof_signed_by_key_other_than_server_certificate_key_is_auth_proof_invalid`, `tampered_confirm_proof_is_auth_proof_invalid`, `confirm_proof_signed_by_key_other_than_client_certificate_key_is_auth_proof_invalid` (mw-session) | Done |
| Empty signature list: `ProtocolViolation` | machine | Covered | `empty_proof_signature_list_is_protocol_violation`, `empty_confirm_signature_list_is_protocol_violation` (mw-session) | Done |
| Two signatures: `ProtocolViolation` | machine | Covered | `two_proof_signatures_with_distinct_codes_is_protocol_violation`, `two_confirm_signatures_with_distinct_codes_is_protocol_violation` (mw-session) | Done |
| Duplicate algorithm codes: `ProtocolViolation` | machine | Covered | `duplicate_proof_signature_algorithm_codes_is_protocol_violation`, `duplicate_confirm_signature_algorithm_codes_is_protocol_violation` (mw-session) | Done |
| Unknown algorithm code: `UnsupportedAlgorithm` | machine | Covered | `unknown_proof_signature_algorithm_code_is_unsupported_algorithm`, `unknown_confirm_proof_algorithm_code_is_unsupported_algorithm` (mw-session). Lower level: `alg_from_u16_rejects_unknown_code` (mw-proto). | Done |
| Unknown signature algorithm code: `UnsupportedAlgorithm` | machine | Covered | `unknown_peer_certificate_signature_algorithm_code_is_unsupported_algorithm`, `unknown_client_certificate_signature_algorithm_code_is_unsupported_algorithm` (mw-session), the certificate signature side. Lower level: `unknown_wire_signature_algorithm_is_rejected_with_code` (mw-proto), `unknown_signature_algorithm_code_is_rejected_with_code` (mw-identity). | Done |
| Certificate `public_key` not a well-formed Ed25519 point: rejected by `sign` and `verify` with a typed error | identity | Covered | `subject_public_key_invalid_point_rejected_by_sign_and_verify`, `subject_public_key_of_wrong_length_rejected_by_sign_and_verify` (mw-identity) assert `MalformedSubjectPublicKey` | Done |
| `NodeId` with non-zero trailing bits: rejected | identity | Covered | `node_id_rejects_nonzero_trailing_bits` (mw-identity) | Done |
| `NodeId` lowercase input: rejected | identity | Covered | `node_id_rejects_lowercase_input` (mw-identity) | Done |
| Resolved-subset accessor omits an unknown capability code; raw accessor includes it | identity | Covered | `capability_codes_includes_unknown_known_capabilities_omits_it` (mw-identity) | Done |
| Signature algorithm ≠ `auth_algorithm`: `UnsupportedAlgorithm` | machine | Covered | `proof_signature_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`, `confirm_proof_algorithm_other_than_auth_algorithm_is_unsupported_algorithm` (mw-session). The local signature returned to the machine: `local_signature_with_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`, `server_local_signature_with_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`. | Done |
| Signature algorithm ≠ certificate key algorithm: `UnsupportedAlgorithm` | machine | Partial | Unreachable at machine level in v1: `auth_algorithm` and the certificate key algorithm are both Ed25519, so the `auth_algorithm` check fires first. Lower level: `mismatched_alg_id_is_rejected` (mw-crypto) asserts `AlgMismatch` at the primitive. | T9 memo |
| Node id unparseable: `ProtocolViolation` | identity | Partial | Unreachable at machine level in v1: node ids never travel on the wire and both come from certificate subjects. ADR-017 Rev 7 records the row as "checked; unreachable in v1". Lower level: `malformed_node_id_strings_are_rejected` (mw-identity) asserts `MalformedNodeId`. | Rev 7 |
| Node id ≠ certificate subject: `ProtocolViolation` | machine | Gap | None, and none can be written in v1: both node ids are taken from certificate subjects. ADR-017 Rev 7 records the row as "checked; unreachable in v1". The machine still runs the check. | Rev 7 |
| Exact-length field with 31 or 33 bytes: `ProtocolViolation` | machine | Covered | 31 bytes: `server_nonce_of_31_bytes_is_exact_length_violation`, `client_nonce_of_31_bytes_in_init_is_exact_length_violation`, `channel_binding_of_31_bytes_is_exact_length_violation_at_start`, `local_nonce_of_31_bytes_is_client_nonce_exact_length_violation_at_start`, `server_channel_binding_of_31_bytes_is_exact_length_violation_at_start`, `server_local_nonce_of_31_bytes_is_server_nonce_exact_length_violation_at_start` (mw-session). 33 bytes cannot reach the machine: `thirty_three_byte_nonce_is_not_constructible_as_machine_input` (mw-session); decode rejects it, `transcript_exact_length_fields_reject_len_minus_one_and_plus_one`, `auth_init_encode_rejects_non_exact_nonce` (mw-proto). Over the wire, the driver maps the 33-byte decode error to the same variant: `server_client_nonce_of_33_or_31_bytes_is_exact_length_violation`, `client_server_nonce_of_33_or_31_bytes_is_exact_length_violation` (mw-session), each with a 32-byte control. | Done |
| Certificate with 65 capabilities: `LimitExceeded` | machine | Covered | `peer_certificate_with_65_capabilities_is_limit_exceeded`, `client_certificate_with_65_capabilities_is_limit_exceeded` (mw-session) assert `LimitExceeded { declared: 65, max: 64 }` with a 64-capability control. | Done |
| Certificate exceeding `MAX_CERTIFICATE_WIRE_BYTES`: `LimitExceeded` | driver | Covered | Cannot reach the machine: `certificate_over_wire_bound_is_not_constructible_as_machine_input` (mw-session). `twenty_forty_nine_bytes_of_garbage_is_wire_too_large_not_parse_error` (mw-identity) asserts `WireTooLarge`; `declared_certificate_length_above_max_is_bound_exceeded` (mw-proto) asserts `BoundExceeded`. Driver: `server_client_certificate_over_2048_bytes_is_limit_exceeded`, `client_server_certificate_over_2048_bytes_is_limit_exceeded` (mw-session) assert `LimitExceeded { declared: 2049, max: 2048 }` with a 2048-byte control. | Done |
| Each message exceeding its payload bound: `LimitExceeded` | driver | Covered | From the length prefix, before the payload: `server_auth_init_declared_over_bound_is_limit_exceeded_from_length_prefix`, `client_auth_response_declared_over_bound_is_limit_exceeded_from_length_prefix`, `server_auth_confirm_declared_over_bound_is_limit_exceeded_from_length_prefix`, with at-bound controls `server_auth_init_declared_at_bound_is_decoded_not_limit_exceeded`, `client_auth_response_declared_at_bound_is_decoded_not_limit_exceeded`, `server_auth_confirm_declared_at_bound_is_decoded_not_limit_exceeded` (mw-session). Decode level: `input_above_max_auth_bytes_is_message_too_large_before_parsing`, `oversized_payload_declaration_is_rejected` (mw-proto). | Done |
| Tiny input declaring an enormous vector length: rejected promptly, no oversized allocation | decode | Covered | mw-proto: `vec_tiny_input_with_enormous_declared_count_is_rejected_promptly`, `bytes_tiny_input_with_enormous_declared_len_is_rejected_promptly`, `hello_enormous_declared_alg_count_allocates_nothing_large`, `auth_init_enormous_declared_certificate_len_allocates_nothing_large`, `auth_confirm_enormous_declared_signature_count_allocates_nothing_large`. mw-identity: `enormous_declared_capability_count_allocates_nothing_large` and the other `enormous_declared_*` tests. No `AuthResponse`-specific test; it uses the same bounded types. | Done |
| Non-canonical certificate encoding: `MalformedCertificate` | machine | Covered | `non_canonical_peer_certificate_encoding_is_malformed_certificate`, `non_canonical_client_certificate_encoding_is_malformed_certificate` (mw-session) assert `MalformedCertificate(NonCanonicalEncoding)`. Lower level: `overlong_varint_in_capability_count_is_non_canonical`, `overlong_varint_in_timestamp_is_non_canonical` (mw-identity). | Done |
| Trailing bytes after any message: `MalformedMessage` | driver | Covered | `server_auth_init_with_trailing_byte_is_malformed_message`, `client_auth_response_with_trailing_byte_is_malformed_message`, `server_auth_confirm_with_trailing_byte_is_malformed_message` (mw-session) assert `MalformedMessage(TrailingBytes { remaining: 1 })`. Decode level: `one_trailing_byte_is_trailing_bytes_not_non_canonical`, `hello_from_bytes_rejects_trailing_bytes`, `decode_exact_rejects_one_trailing_byte` (mw-proto). | Done |
| Unknown message code: `UnknownMessageType`, no panic | driver | Covered | `server_unknown_code_and_code_zero_are_unknown_message_type`, `client_unknown_code_and_code_zero_are_unknown_message_type`, `server_unknown_code_instead_of_auth_confirm_is_unknown_message_type`, `message_code_is_checked_before_declared_length` (mw-session) assert `UnknownMessageType { code }` for `0x0005` and `0xFFFF`. Decode level: `message_type_codes_and_from_u16_are_exhaustive` (mw-proto). | Done |
| Message code `0x0000`: rejected | driver | Covered | The same driver tests assert `UnknownMessageType { code: 0 }` (mw-session). | Done |
| Out-of-order message; nonce reuse: `ProtocolViolation` | machine | Covered | Out-of-order: `out_of_order_inputs_before_response_are_unexpected_input`, `out_of_order_inputs_before_auth_init_are_unexpected_input`, `own_auth_init_reflected_to_client_is_unexpected_input`, `own_auth_response_reflected_to_server_is_unexpected_input`, `auth_confirm_before_auth_response_is_unexpected_input`, `messages_replayed_after_completion_are_unexpected_input`. Nonce reuse: `server_nonce_equal_to_client_nonce_is_nonce_reuse`, `client_nonce_equal_to_server_local_nonce_is_nonce_reuse`, `relay_echoing_client_nonce_as_server_nonce_is_nonce_reuse`, `relay_rewriting_client_nonce_to_server_nonce_is_nonce_reuse` (mw-session). Per connection only; replay across connections is the `channel_binding` rows. | Done |
| Cumulative pre-auth bytes exceeding 16 384: `LimitExceeded` | driver | Covered | `server_cumulative_preauth_bytes_at_16384_passes_with_padding_unprocessed`, `server_cumulative_preauth_bytes_at_16385_is_limit_exceeded`, `client_cumulative_preauth_bytes_at_16384_passes_with_padding_unprocessed` (mw-session). No client-side 16 385 test: the extra byte would arrive in a second TLS record that a client already holding `AUTH_RESPONSE` does not read (`ops/loop/runs/T12.md`). | Done |
| Post-`AUTH_CONFIRM` frame with invalid `AUTH_CONFIRM`: never processed | driver | Covered | `frame_coalesced_after_invalid_auth_confirm_is_never_processed` (mw-session) asserts `AuthProofInvalid` and closure with a `0x0005` frame or a `HELLO` coalesced after a tampered `AUTH_CONFIRM`. Control: `frame_coalesced_after_valid_auth_confirm_is_processed_by_first_recv_frame` (mw-session), where the first `recv_frame` reports `UnknownMessageType { code: 5 }`. | Done |
| `now >= session_valid_until`: `SessionExpired` | driver | Covered | At exactly `session_valid_until`, with a one-second-earlier control, for each operation: `peer_identity_at_session_valid_until_is_session_expired_and_closes`, `peer_identity_one_second_before_session_valid_until_succeeds`, `send_frame_at_session_valid_until_is_session_expired_writes_nothing_and_closes`, `send_frame_one_second_before_session_valid_until_delivers_the_exact_frame`, `recv_frame_at_session_valid_until_is_session_expired_without_reading_and_closes`, `recv_frame_one_second_before_session_valid_until_reads_the_frame`, `client_session_expiry_at_session_valid_until_and_pass_one_second_before` (mw-session). | Done |
| TLS 1.2 offered: refused before authentication | driver | Covered | `tls12_only_client_is_refused_by_server_config_before_any_application_byte` (mw-transport). Through the driver: `tls12_only_client_is_tls_handshake_error_before_authentication`, with control `tls13_client_reaches_channel_binding_step` (mw-session), asserts `TlsHandshake` and that the binding step is never reached. | Done |
| `HELLO` frame in any phase of a v1 session: `ProtocolViolation` (Rev 7) | driver | Covered | Before `AUTH_INIT` and between messages: `server_hello_before_auth_init_is_protocol_violation`, `client_hello_instead_of_auth_response_is_protocol_violation`, `server_hello_instead_of_auth_confirm_is_protocol_violation` (mw-session). After authentication: `hello_after_authentication_is_protocol_violation_and_closes`, `hello_coalesced_after_auth_confirm_is_protocol_violation_and_closes`, `client_session_rejects_post_authentication_frames_by_the_same_rules` (mw-session). The handshake driver leaves a coalesced `HELLO` uninterpreted (INV-12): `server_hello_coalesced_after_auth_confirm_is_returned_unprocessed`. | Done |
| `Hello` with `MAX_HELLO_ALGS + 1` codes: `BoundExceeded { declared: 65, max: 64 }` on construct and decode (decoder-level, Rev 7) | decode | Covered | `hello_bound_plus_one_is_rejected_at_exact_edge` (mw-proto) | Done |
| Peer certificate subject equals local subject: `SelfConnection` (Rev 7) | machine | Covered | `client_peer_certificate_identical_to_local_certificate_is_self_connection`, `client_peer_certificate_with_local_subject_but_different_window_and_caps_is_self_connection`, `server_peer_certificate_identical_to_local_certificate_is_self_connection`, `server_peer_certificate_with_local_subject_but_different_window_and_caps_is_self_connection` (mw-session), each with a control that differs only in subject. Checked after certificate verification: the `*_same_subject_certificate_*_not_self_connection` tests in `self_connection.rs`. Terminal afterwards: `server_input_after_self_connection_is_not_accepted`. | Done |
| No progress within the handshake timeout: `HandshakeTimeout`, connection closed (Rev 7) | driver | Covered | `server_with_silent_client_is_handshake_timeout_and_connection_closed`, `client_with_silent_server_is_handshake_timeout_and_connection_closed`, `handshake_timeout_covers_the_tls_handshake`, `duration_max_handshake_timeout_still_expires` (mw-session), on tokio paused time. | Done |
| Driver build without `test-support` exposes no `AuthOutcome` test constructor (Rev 7) | structural | Covered | `build_without_test_support_cannot_name_auth_outcome_test_constructor` (mw-session): a throwaway consumer crate fails to compile with E0599 without the feature and compiles with it (control). | Done |
| Resumption or 0-RTT enabled: configuration rejected | driver | Covered | Rejected by type: `connect` and `accept` take only `HardenedClientConfig` and `HardenedServerConfig`, which have no public constructor: `connect_and_accept_reject_any_config_not_built_by_mw_transport`, `hardened_config_newtypes_cannot_be_built_from_a_raw_rustls_config` (mw-transport), each with a compiling control. Configuration: `client_config_disables_early_data`, `server_config_disables_resumption_and_early_data`, control `default_server_config_would_fail_the_resumption_checks`. Behavior: `second_connection_from_shared_configs_is_a_full_handshake`, `server_config_forces_full_handshake_for_resumption_capable_client`, `client_config_forces_full_handshake_against_ticket_issuing_server`, control `detector_control_default_configs_resume_on_second_connection`. No test attempts 0-RTT (`ops/loop/runs/T11.md` section 6). | Done |

**Structural**

| Obligation | Level | Status | Evidence | Owner |
|---|---|---|---|---|
| `cargo tree -p mw-transport --depth 1` has no `mw-crypto`, `mw-identity`, or `mw-session` edge | structural | Covered | Run in the Repair (post-Slice 3) slice report and rerun in the Slice 5 report; output empty. Manual, not automated. | Done |
| `cargo tree -p mw-transport` has no `aws-lc` or `ring` | structural | Covered | Run in the Repair (post-Slice 3) slice report and rerun in the Slice 5 report; output empty. Manual, not automated. | Done |
| `cargo tree -p mw-session` has no `aws-lc` or `ring` | structural | Covered | `xtask/gate.sh` step "mw-session structure (ADR-017)" fails on a match. Rerun in the Slice 5 report; output empty. | Done |
| `cargo tree -p mw-session --depth 1` has no `mw-trust` | structural | Covered | `xtask/gate.sh` step "mw-session structure (ADR-017)" fails on a match. Rerun in the Slice 5 report; output empty (direct dependencies are `mw-crypto`, `mw-identity`, `mw-proto`, `mw-transport`, `rustls`, `thiserror`, `tokio`). | Done |
| No clock read, socket, timer, or sleep in `mw-session::machine` | structural | Covered | `xtask/check-machine-purity.sh` scans every `machine*.rs` file and `machine/` directory under `crates/mw-session/src`. `xtask/gate.sh` runs it and its `--self-test`. It is a text lint; its known limits are listed in `ops/loop/runs/SLICE-4-REPORT.md` "Open questions". | Done |
| No private key type reachable from `AuthMachine` | structural | Partial | `xtask/check-machine-purity.sh` bans the private key type names of `mw-crypto` and `mw-identity`, plus a manual reachability audit in `ops/loop/runs/T6.md` section 4. No compile-time proof, and the script is a denylist: a private key type added later under a new name is not caught. | T9 memo |
| No fixed-size crypto array in any `mw-proto` wire or spec structure | structural | Covered | `xtask/check-no-fixed-crypto-arrays.sh` fails on any `[u8; N]` array type outside comments and string or char literals in `crates/mw-proto/src`. Its self-test includes non-array `u8;` controls. `xtask/gate.sh` runs it and its `--self-test`. | Done |

Counts over the 60 rows in the Positive, Negative, and Structural tables: 56 Covered, 3 Partial, 0 Planned, 1 Gap. These match ADR-017 Revision 7 row for row (11 Positive, 42 Negative, 7 Structural). The `Hello` `MAX_HELLO_ALGS + 1` row moved from a separate "Outside ADR-017's list" table into the Negative table, because Rev 7 lists it.

## Open decisions

**Hello placement relative to `AUTH_INIT`.** Resolved by ADR-017 Revision 7: v1 sessions carry no `Hello` in any phase (ADR-017 §*`Hello` in v1 sessions*).

**Open after Slice 5.** The maintainer items are listed in `ops/loop/runs/SLICE-5-REPORT.md` "Open questions". They include the `Unauthenticated<S>` narrowing revisit, how the channel-binding source is tied to the stream, a structural proof for INV-5's driver-only constructor, and the application message codes (decided with the relay demo memo, `ops/loop/QUEUE.md` T17).

## Sequencing

```mermaid
flowchart TD
    S4["Slice 4 machine"] --> REV7["ADR-017 Rev 7"]
    REV7 --> S5["Slice 5 driver"]
    S5 --> DEMO["Two-machine demo"]
    DEMO --> RELAY["Relay demo memo"]
    S5 --> REVISIT["Revisit Unauthenticated"]
    REVISIT --> PQC["PQC signature ADR"]
```

## IDs

TST and DEM IDs are defined in this document per docs discipline, and none are allocated yet. Allocation is a separate maintainer decision.
