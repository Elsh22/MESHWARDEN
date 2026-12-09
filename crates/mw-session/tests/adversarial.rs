//! Adversarial matrix for `mw_session::machine::AuthMachine` (task T5, Slice 4e).
//!
//! In-memory client and server machines only. Every expected value comes from
//! ADR-017: "Authentication flow" ("Mutual": both signatures cover identical
//! field values, differing only in `role`), "`AuthTranscriptV1`" and its
//! "Field rationale", "v1 signature-list rules" ("Signature fails
//! verification: `AuthProofInvalid`"), "Failure behavior", "Security
//! invariants" (INV-9), and the Testing obligations Negative table.
//!
//! A proof over a transcript that differs from the verifier's in any field
//! fails verification, so every proof-level attack below is expected to end in
//! `AuthError::AuthProofInvalid`. The Negative table also names the field each
//! rejection must come from. Each test proves that with a control that differs
//! only in that field and passes, and where the claim is about transcript
//! bytes, by asserting the exact offsets at which two transcripts differ. The
//! offsets are pinned from first principles (ADR-015 postcard, ADR-017 field
//! order) by `control_transcript_field_offsets_match_postcard_layout`.
//!
//! # Obligations covered (ADR-017 Testing obligations, Negative)
//!
//! - "Reflection: replay a peer's proof back to it -> rejected on `role`":
//!   `server_proof_reflected_back_to_server_as_auth_confirm_is_rejected_on_role`,
//!   `client_proof_reflected_back_to_client_as_auth_response_is_rejected_on_role`,
//!   `server_proof_reflected_between_distinct_identities_is_auth_proof_invalid`.
//! - "Role confusion -> rejected":
//!   `server_proof_signed_in_client_role_is_rejected_by_client`,
//!   `client_proof_signed_in_server_role_is_rejected_by_server`.
//! - "Cross-session replay -> rejected on `channel_binding`":
//!   `auth_response_replayed_into_session_with_other_binding_is_rejected_on_channel_binding`,
//!   `auth_confirm_replayed_into_session_with_other_binding_is_rejected_on_channel_binding`.
//! - "MITM relay: proof from session A on session B -> rejected on
//!   `channel_binding`":
//!   `mitm_relayed_auth_response_across_bindings_is_rejected_by_client`,
//!   `mitm_relayed_auth_confirm_across_bindings_is_rejected_by_server`.
//! - "Unknown-key-share: substitute one identity -> rejected":
//!   `attacker_certificate_with_proof_naming_honest_server_is_rejected_by_client`,
//!   `attacker_proof_naming_honest_server_node_id_only_is_rejected_by_client`,
//!   `attacker_certificate_with_honest_server_proof_is_rejected_by_client`,
//!   `attacker_certificate_with_proof_naming_honest_client_is_rejected_by_server`,
//!   `attacker_proof_naming_honest_client_node_id_only_is_rejected_by_server`,
//!   `attacker_certificate_with_honest_client_proof_is_rejected_by_server`.
//! - "Out-of-order message; nonce reuse -> `ProtocolViolation`" (two-machine
//!   relay forms; single-machine forms live in `tests/client.rs` and
//!   `tests/server.rs`):
//!   `own_auth_init_reflected_to_client_is_unexpected_input`,
//!   `own_auth_response_reflected_to_server_is_unexpected_input`,
//!   `auth_confirm_before_auth_response_is_unexpected_input`,
//!   `messages_replayed_after_completion_are_unexpected_input`,
//!   `relay_echoing_client_nonce_as_server_nonce_is_nonce_reuse`,
//!   `relay_rewriting_client_nonce_to_server_nonce_is_nonce_reuse`.
//!
//! # Not covered, and why
//!
//! - Cross-connection nonce reuse (the same nonce in two different
//!   connections) is not detectable by a per-connection pure machine: the
//!   machine holds no state across connections (ADR-017 "No ambient clock",
//!   machine purity). ADR-017 "Field rationale" assigns replay across
//!   connections to `channel_binding`, which the cross-session tests cover; the
//!   controls there deliberately reuse identical nonces across runs.
//! - "Each must close the channel": closing is a driver action. At machine
//!   level, INV-9 is that the machine is terminal after any error; the
//!   single-machine terminal-state tests are, in `tests/server.rs`:
//!   `valid_auth_confirm_after_rejected_auth_confirm_is_unexpected_input`,
//!   `valid_auth_init_after_rejected_auth_init_is_unexpected_input`,
//!   `correct_server_signature_after_rejected_signature_is_unexpected_input`;
//!   and in `tests/client.rs`:
//!   `valid_response_after_rejected_response_is_unexpected_input`,
//!   `correct_signature_after_rejected_signature_is_unexpected_input`.
//! - Reflection isolated to `role` at machine level. It requires both ends to
//!   hold the same identity (a node connected to itself), and ADR-017 Rev 7
//!   rejects that configuration with `SelfConnection` ("Failure behavior").
//!   The two same-identity reflection tests therefore prove role isolation at
//!   the signature level (the reflected proof fails verification and the
//!   transcripts differ only at the role byte) and assert `SelfConnection` at
//!   machine level. Reflection between distinct identities is
//!   `server_proof_reflected_between_distinct_identities_is_auth_proof_invalid`.

use std::ops::Range;

use mw_crypto::ed25519::PublicKey;
use mw_crypto::{Signature, Signer, Verifier};
use mw_identity::{CertificateFields, Keystore, NodeCertificate};
use mw_proto::{
    AUTH_ROLE_CLIENT, AUTH_ROLE_SERVER, AUTH_TRANSCRIPT_DOMAIN_V1, AuthConfirm, AuthInit,
    AuthResponse, AuthTranscriptV1, BoundedBytes, BoundedVec, MAX_PROOF_SIGNATURES, WireSignature,
};
use mw_session::machine::{
    AuthError, AuthInput, AuthMachine, AuthMessage, AuthOutcome, AuthOutput, AuthStart, InputKind,
    LocalCertificate, Role, SignRequest, ViolationKind,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

// docs/spec/algorithm-registry.md "Registry".
const ED25519: u16 = 0x0001;
// ADR-017 AuthTranscriptV1: `auth_version` is 1.
const AUTH_VERSION_V1: u16 = 1;

const NOW: u64 = 1_800_000_000;
const FROM: u64 = NOW - 3_600;
const UNTIL: u64 = NOW + 7_200;
const POLICY: u64 = 3_600;
const CAPS: [u16; 1] = [ED25519];

const CLIENT_NONCE: [u8; 32] = [0xC1; 32];
const SERVER_NONCE: [u8; 32] = [0x5E; 32];
const OTHER_SERVER_NONCE: [u8; 32] = [0x5F; 32];

// Channel bindings for distinct TLS connections.
const BINDING_A: [u8; 32] = [0x0A; 32];
const BINDING_B: [u8; 32] = [0x0B; 32];
const BINDING_X: [u8; 32] = [0x1C; 32];
const BINDING_Y: [u8; 32] = [0x1D; 32];

// Byte offsets inside `AuthTranscriptV1` signing bytes (ADR-017 field order,
// ADR-015 postcard): domain length (1) + domain (16) = 17; auth_version 1 is a
// one-byte varint at 17; auth_algorithm 0x0001 is a one-byte varint at 18; role
// is a raw u8 at 19; channel_binding length at 20, bytes 21..53; client node id
// length at 53, bytes 54..88; server node id length at 88, bytes 89..123.
// Proven by `control_transcript_field_offsets_match_postcard_layout`.
const ROLE_OFFSET: usize = 19;
const CHANNEL_BINDING_SPAN: Range<usize> = 21..53;
const CLIENT_NODE_ID_SPAN: Range<usize> = 54..88;
const SERVER_NODE_ID_SPAN: Range<usize> = 89..123;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn bb<const N: usize>(v: &[u8]) -> BoundedBytes<N> {
    BoundedBytes::<N>::from_slice(v).expect("fixture within bound")
}

fn wire_sig(sig: &Signature) -> WireSignature {
    WireSignature {
        algorithm: sig.alg.as_u16(),
        signature: bb(&sig.bytes),
    }
}

/// One enrolled node: its key and its issuer-signed certificate wire bytes.
struct Node {
    key: Keystore,
    wire: Vec<u8>,
}

impl Node {
    fn id_text(&self) -> Vec<u8> {
        self.key.node_id().to_string().into_bytes()
    }

    fn sign(&self, bytes: &[u8]) -> Signature {
        Signer::sign(&self.key, bytes).expect("node signs")
    }
}

/// One issuer. Every node in a test, including the attacker, is enrolled by
/// the same issuer, so every certificate is valid.
struct Pki {
    issuer: Keystore,
}

impl Pki {
    fn new() -> Self {
        Self {
            issuer: Keystore::generate(),
        }
    }

    fn enroll(&self) -> Node {
        let key = Keystore::generate();
        let wire = NodeCertificate::sign(
            CertificateFields {
                subject: key.node_id(),
                public_key: key.public_key_bytes(),
                capabilities: CAPS.to_vec(),
                valid_from: FROM,
                valid_until: UNTIL,
                issuer: self.issuer.node_id(),
            },
            &self.issuer,
        )
        .expect("fixture certificate signs")
        .to_wire_bytes()
        .expect("fixture certificate encodes");
        Node { key, wire }
    }

    fn start(&self, local: &Node, binding: &[u8], local_nonce: &[u8]) -> AuthStart {
        AuthStart {
            local_certificate: LocalCertificate::from_wire_bytes(bb(&local.wire))
                .expect("local certificate decodes"),
            issuer_public_key: PublicKey::from_bytes(&self.issuer.public_key_bytes())
                .expect("issuer key is valid"),
            channel_binding: bb(binding),
            local_nonce: bb(local_nonce),
            now: NOW,
            policy_max_session_duration: POLICY,
        }
    }
}

/// `AuthTranscriptV1` signing bytes, built independently of the machine, with
/// every field supplied explicitly so an attacker's transcript can name any
/// identity.
#[allow(clippy::too_many_arguments)]
fn transcript_raw(
    role: u8,
    binding: &[u8],
    client_node_id: &[u8],
    server_node_id: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
    client_certificate: &[u8],
    server_certificate: &[u8],
) -> Vec<u8> {
    AuthTranscriptV1::new(
        AUTH_TRANSCRIPT_DOMAIN_V1.to_vec(),
        AUTH_VERSION_V1,
        ED25519,
        role,
        binding.to_vec(),
        client_node_id.to_vec(),
        server_node_id.to_vec(),
        client_nonce.to_vec(),
        server_nonce.to_vec(),
        client_certificate.to_vec(),
        server_certificate.to_vec(),
    )
    .expect("fixture transcript is valid")
    .to_signing_bytes()
    .expect("fixture transcript encodes")
}

/// The honest transcript between `client` and `server`.
fn transcript(
    role: u8,
    binding: &[u8],
    client: &Node,
    server: &Node,
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Vec<u8> {
    transcript_raw(
        role,
        binding,
        &client.id_text(),
        &server.id_text(),
        client_nonce,
        server_nonce,
        &client.wire,
        &server.wire,
    )
}

fn init_msg(client_nonce: &[u8], client_wire: &[u8]) -> AuthInit {
    AuthInit {
        auth_version: AUTH_VERSION_V1,
        client_nonce: bb(client_nonce),
        client_certificate: bb(client_wire),
    }
}

fn response_msg(server_nonce: &[u8], server_wire: &[u8], sig: WireSignature) -> AuthResponse {
    AuthResponse {
        auth_version: AUTH_VERSION_V1,
        server_nonce: bb(server_nonce),
        server_certificate: bb(server_wire),
        signatures: BoundedVec::new(vec![sig]).expect("one signature"),
    }
}

fn confirm_msg(sig: WireSignature) -> AuthConfirm {
    AuthConfirm {
        signatures: BoundedVec::new(vec![sig]).expect("one signature"),
    }
}

fn only_sig(list: &BoundedVec<WireSignature, MAX_PROOF_SIGNATURES>) -> WireSignature {
    assert_eq!(list.len(), 1, "v1 carries exactly one signature");
    list.as_slice()[0].clone()
}

/// Offsets at which two equal-length byte strings differ.
fn differing_offsets(a: &[u8], b: &[u8]) -> Vec<usize> {
    assert_eq!(
        a.len(),
        b.len(),
        "compared transcripts must be equal length"
    );
    a.iter()
        .zip(b)
        .enumerate()
        .filter(|(_, (x, y))| x != y)
        .map(|(i, _)| i)
        .collect()
}

fn assert_differ_only_within(a: &[u8], b: &[u8], span: Range<usize>) {
    let diff = differing_offsets(a, b);
    assert!(!diff.is_empty(), "transcripts must differ");
    assert!(
        diff.iter().all(|i| span.contains(i)),
        "transcripts differ outside {span:?}: {diff:?}"
    );
}

// ---------------------------------------------------------------------------
// Machine drivers and assertions
// ---------------------------------------------------------------------------

fn start_client(pki: &Pki, node: &Node, binding: &[u8], nonce: &[u8]) -> (AuthMachine, AuthInit) {
    match AuthMachine::start_client(pki.start(node, binding, nonce)) {
        Ok((m, AuthOutput::Send(AuthMessage::AuthInit(init)))) => (m, init),
        Ok((_, other)) => panic!("expected Send(AuthInit), got {other:?}"),
        Err(e) => panic!("start_client failed: {e:?}"),
    }
}

fn start_server(pki: &Pki, node: &Node, binding: &[u8], nonce: &[u8]) -> AuthMachine {
    match AuthMachine::start_server(pki.start(node, binding, nonce)) {
        Ok(m) => m,
        Err(e) => panic!("start_server failed: {e:?}"),
    }
}

fn deliver(m: &mut AuthMachine, msg: AuthMessage) -> Result<AuthOutput, AuthError> {
    m.handle(AuthInput::Message(msg))
}

fn expect_sign(out: Result<AuthOutput, AuthError>) -> SignRequest {
    match out {
        Ok(AuthOutput::Sign(req)) => req,
        Ok(other) => panic!("expected Sign, got {other:?}"),
        Err(e) => panic!("expected Sign, got error {e:?}"),
    }
}

fn expect_send_response(out: Result<AuthOutput, AuthError>) -> AuthResponse {
    match out {
        Ok(AuthOutput::Send(AuthMessage::AuthResponse(r))) => r,
        Ok(other) => panic!("expected Send(AuthResponse), got {other:?}"),
        Err(e) => panic!("expected Send(AuthResponse), got error {e:?}"),
    }
}

fn expect_client_authenticated(out: Result<AuthOutput, AuthError>) -> (AuthConfirm, AuthOutcome) {
    match out {
        Ok(AuthOutput::Authenticated {
            final_message: Some(confirm),
            outcome,
        }) => (confirm, outcome),
        Ok(other) => panic!("expected client Authenticated with AUTH_CONFIRM, got {other:?}"),
        Err(e) => panic!("expected client Authenticated, got error {e:?}"),
    }
}

fn expect_server_authenticated(out: Result<AuthOutput, AuthError>) -> AuthOutcome {
    match out {
        Ok(AuthOutput::Authenticated {
            final_message: None,
            outcome,
        }) => outcome,
        Ok(other) => panic!("expected Authenticated {{ final_message: None, .. }}, got {other:?}"),
        Err(e) => panic!("expected server Authenticated, got error {e:?}"),
    }
}

fn expect_err(out: Result<AuthOutput, AuthError>) -> AuthError {
    match out {
        Ok(o) => panic!("expected an error, got {o:?}"),
        Err(e) => e,
    }
}

fn assert_auth_proof_invalid(out: Result<AuthOutput, AuthError>) {
    let err = expect_err(out);
    assert!(
        matches!(err, AuthError::AuthProofInvalid),
        "expected AuthProofInvalid, got {err:?}"
    );
}

fn assert_violation(out: Result<AuthOutput, AuthError>, expected: ViolationKind) {
    match expect_err(out) {
        AuthError::ProtocolViolation(k) => assert_eq!(k, expected),
        other => panic!("expected ProtocolViolation({expected:?}), got {other:?}"),
    }
}

fn unexpected(received: InputKind) -> ViolationKind {
    ViolationKind::UnexpectedInput { received }
}

/// A server that accepted `AUTH_INIT { client_nonce, client_wire }`, signed
/// its request with its own key, and now awaits `AUTH_CONFIRM`. Returns the
/// machine, the bytes it asked to sign, and the `AUTH_RESPONSE` it emitted.
fn server_awaiting_confirm(
    pki: &Pki,
    server: &Node,
    client_wire: &[u8],
    binding: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> (AuthMachine, SignRequest, AuthResponse) {
    let mut m = start_server(pki, server, binding, server_nonce);
    let req = expect_sign(deliver(
        &mut m,
        AuthMessage::AuthInit(init_msg(client_nonce, client_wire)),
    ));
    assert_eq!(req.role, Role::Server);
    let sig = server.sign(req.signing_bytes.as_slice());
    let resp = expect_send_response(m.handle(AuthInput::Signature(sig)));
    (m, req, resp)
}

/// Everything observable in one honest run between two machines.
struct Run {
    init: AuthInit,
    server_req: SignRequest,
    response: AuthResponse,
    confirm: AuthConfirm,
    client: AuthMachine,
    server: AuthMachine,
}

/// Runs an honest client and server over one binding to completion.
fn honest_run(
    pki: &Pki,
    client: &Node,
    server: &Node,
    binding: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Run {
    let (mut cm, init) = start_client(pki, client, binding, client_nonce);
    let mut sm = start_server(pki, server, binding, server_nonce);
    let server_req = expect_sign(deliver(&mut sm, AuthMessage::AuthInit(init.clone())));
    let response = expect_send_response(sm.handle(AuthInput::Signature(
        server.sign(server_req.signing_bytes.as_slice()),
    )));
    let client_req = expect_sign(deliver(
        &mut cm,
        AuthMessage::AuthResponse(response.clone()),
    ));
    let (confirm, client_outcome) = expect_client_authenticated(cm.handle(AuthInput::Signature(
        client.sign(client_req.signing_bytes.as_slice()),
    )));
    let server_outcome =
        expect_server_authenticated(deliver(&mut sm, AuthMessage::AuthConfirm(confirm.clone())));
    assert_eq!(client_outcome.peer_node_id(), server.key.node_id());
    assert_eq!(server_outcome.peer_node_id(), client.key.node_id());
    Run {
        init,
        server_req,
        response,
        confirm,
        client: cm,
        server: sm,
    }
}

// ---------------------------------------------------------------------------
// Fixture controls
// ---------------------------------------------------------------------------

// ADR-017 AuthTranscriptV1 field list and order; ADR-015 postcard. Control for every offset used below.
#[test]
fn control_transcript_field_offsets_match_postcard_layout() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let t = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_eq!(t[0], 0x10, "domain length 16");
    assert_eq!(&t[1..17], b"MESHWARDEN-AUTH\0");
    assert_eq!(t[17], 0x01, "auth_version 1");
    assert_eq!(t[18], 0x01, "auth_algorithm 0x0001");
    assert_eq!(t[ROLE_OFFSET], 0x02, "role Server");
    assert_eq!(t[20], 0x20, "channel_binding length 32");
    assert_eq!(&t[CHANNEL_BINDING_SPAN], &BINDING_A);
    assert_eq!(t[53], 0x22, "client node id length 34");
    assert_eq!(&t[CLIENT_NODE_ID_SPAN], c.id_text().as_slice());
    assert_eq!(t[88], 0x22, "server node id length 34");
    assert_eq!(&t[SERVER_NODE_ID_SPAN], s.id_text().as_slice());
    assert_eq!(t[123], 0x20, "client nonce length 32");
    assert_eq!(&t[124..156], &CLIENT_NONCE);
    // Control: the honest run's server request is exactly this layout, so the
    // independent transcript builder agrees with the machine.
    let run = honest_run(&pki, &c, &s, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    assert_eq!(run.server_req.signing_bytes.as_slice(), t.as_slice());
}

// ---------------------------------------------------------------------------
// 1. Reflection
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Negative "Reflection: replay a peer's proof back to it -> rejected on role"; Field rationale (role); Negative "Peer certificate subject equals local subject (Rev 7) -> SelfConnection".
#[test]
fn server_proof_reflected_back_to_server_as_auth_confirm_is_rejected_on_role() {
    let pki = Pki::new();
    // Reflection isolated to role needs both ends to hold the same identity.
    let a = pki.enroll();
    let t_server = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &a,
        &a,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let t_client = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &a,
        &a,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    // The reflected proof's transcript differs from the expected one only at the role byte.
    assert_eq!(differing_offsets(&t_server, &t_client), vec![ROLE_OFFSET]);

    // Rejected on role: A's role-Server proof does not verify as a role-Client
    // proof under A's own key, and the role byte is the only difference.
    let pk = PublicKey::from_bytes(&a.key.public_key_bytes()).expect("valid key");
    let reflected = a.sign(&t_server);
    let err = pk
        .verify(&t_client, &reflected)
        .expect_err("reflected proof must not verify in the other role");
    assert!(
        matches!(err, mw_crypto::Error::VerificationFailed),
        "expected VerificationFailed, got {err:?}"
    );
    // Control: the same signature verifies over the role it was made for.
    pk.verify(&t_server, &reflected)
        .expect("proof verifies in its own role");

    // Machine level (Rev 7): that same-identity configuration is a
    // self-connection, refused at AUTH_INIT before any proof is exchanged.
    let mut server = start_server(&pki, &a, &BINDING_A, &SERVER_NONCE);
    let err = expect_err(deliver(
        &mut server,
        AuthMessage::AuthInit(init_msg(&CLIENT_NONCE, &a.wire)),
    ));
    assert!(
        matches!(err, AuthError::SelfConnection),
        "expected SelfConnection, got {err:?}"
    );
    // Control: identical AUTH_INIT from a distinct identity proceeds.
    let c = pki.enroll();
    let mut control = start_server(&pki, &a, &BINDING_A, &SERVER_NONCE);
    let req = expect_sign(deliver(
        &mut control,
        AuthMessage::AuthInit(init_msg(&CLIENT_NONCE, &c.wire)),
    ));
    assert_eq!(req.role, Role::Server);
}

// ADR-017 Testing obligations Negative "Reflection ... rejected on role"; Field rationale (role); Negative "Peer certificate subject equals local subject (Rev 7)". Client direction.
#[test]
fn client_proof_reflected_back_to_client_as_auth_response_is_rejected_on_role() {
    let pki = Pki::new();
    let a = pki.enroll();
    let t_client = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &a,
        &a,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let t_server = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &a,
        &a,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_eq!(differing_offsets(&t_client, &t_server), vec![ROLE_OFFSET]);

    // Rejected on role: A's role-Client proof does not verify as a role-Server proof.
    let pk = PublicKey::from_bytes(&a.key.public_key_bytes()).expect("valid key");
    let client_proof = a.sign(&t_client);
    let err = pk
        .verify(&t_server, &client_proof)
        .expect_err("reflected proof must not verify in the other role");
    assert!(
        matches!(err, mw_crypto::Error::VerificationFailed),
        "expected VerificationFailed, got {err:?}"
    );
    pk.verify(&t_client, &client_proof)
        .expect("proof verifies in its own role");

    // Machine level (Rev 7): A's own certificate in AUTH_RESPONSE is a self-connection.
    let (mut client, _) = start_client(&pki, &a, &BINDING_A, &CLIENT_NONCE);
    let err = expect_err(deliver(
        &mut client,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &a.wire,
            wire_sig(&client_proof),
        )),
    ));
    assert!(
        matches!(err, AuthError::SelfConnection),
        "expected SelfConnection, got {err:?}"
    );
    // Control: a distinct server identity with its honest proof proceeds.
    let s = pki.enroll();
    let s_proof = s.sign(&transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &a,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    ));
    let (mut control, _) = start_client(&pki, &a, &BINDING_A, &CLIENT_NONCE);
    let req = expect_sign(deliver(
        &mut control,
        AuthMessage::AuthResponse(response_msg(&SERVER_NONCE, &s.wire, wire_sig(&s_proof))),
    ));
    assert_eq!(req.role, Role::Client);
}

// ADR-017 Testing obligations Negative "Reflection"; v1 signature-list rules "Signature fails verification".
#[test]
fn server_proof_reflected_between_distinct_identities_is_auth_proof_invalid() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let (mut server, _, response) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut server,
        AuthMessage::AuthConfirm(confirm_msg(only_sig(&response.signatures))),
    ));

    // Control: the client's proof over the same session is accepted.
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let t_client = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    expect_server_authenticated(deliver(
        &mut control,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&c.sign(&t_client)))),
    ));
}

// ---------------------------------------------------------------------------
// 2. Role confusion
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Negative "Role confusion -> rejected"; Field rationale (role).
#[test]
fn server_proof_signed_in_client_role_is_rejected_by_client() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let wrong = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let right = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_eq!(differing_offsets(&wrong, &right), vec![ROLE_OFFSET]);

    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut client,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &s.wire,
            wire_sig(&s.sign(&wrong)),
        )),
    ));

    // Control: role Server, otherwise identical: accepted.
    let (mut control, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    expect_sign(deliver(
        &mut control,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &s.wire,
            wire_sig(&s.sign(&right)),
        )),
    ));
}

// ADR-017 Testing obligations Negative "Role confusion -> rejected"; Field rationale (role).
#[test]
fn client_proof_signed_in_server_role_is_rejected_by_server() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let wrong = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let right = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_eq!(differing_offsets(&wrong, &right), vec![ROLE_OFFSET]);

    let (mut server, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut server,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&c.sign(&wrong)))),
    ));

    // Control: role Client, otherwise identical: accepted.
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    expect_server_authenticated(deliver(
        &mut control,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&c.sign(&right)))),
    ));
}

// ---------------------------------------------------------------------------
// 3. Cross-session replay
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Negative "Cross-session replay -> rejected on channel_binding"; Field rationale (channel_binding).
#[test]
fn auth_response_replayed_into_session_with_other_binding_is_rejected_on_channel_binding() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // Session A completes. Session B reuses identical nonces and certificates,
    // so the channel binding is the only difference between the two.
    let run_a = honest_run(&pki, &c, &s, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let t_b = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_B,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_differ_only_within(
        run_a.server_req.signing_bytes.as_slice(),
        &t_b,
        CHANNEL_BINDING_SPAN,
    );

    let (mut client_b, _) = start_client(&pki, &c, &BINDING_B, &CLIENT_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut client_b,
        AuthMessage::AuthResponse(run_a.response.clone()),
    ));

    // Control: a client on binding A accepts the same AUTH_RESPONSE.
    let (mut control, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    expect_sign(deliver(
        &mut control,
        AuthMessage::AuthResponse(run_a.response),
    ));
}

// ADR-017 Testing obligations Negative "Cross-session replay -> rejected on channel_binding"; Field rationale (channel_binding).
#[test]
fn auth_confirm_replayed_into_session_with_other_binding_is_rejected_on_channel_binding() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let run_a = honest_run(&pki, &c, &s, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);

    let (mut server_b, req_b, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_B, &CLIENT_NONCE, &SERVER_NONCE);
    // Server B's transcript differs from session A's only in channel_binding.
    assert_differ_only_within(
        run_a.server_req.signing_bytes.as_slice(),
        req_b.signing_bytes.as_slice(),
        CHANNEL_BINDING_SPAN,
    );
    assert_auth_proof_invalid(deliver(
        &mut server_b,
        AuthMessage::AuthConfirm(run_a.confirm.clone()),
    ));

    // Control: a server on binding A accepts the same AUTH_CONFIRM.
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    expect_server_authenticated(deliver(
        &mut control,
        AuthMessage::AuthConfirm(run_a.confirm),
    ));
}

// ---------------------------------------------------------------------------
// 4. MITM relay
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Negative "MITM relay: proof from session A on session B -> rejected on channel_binding".
#[test]
fn mitm_relayed_auth_response_across_bindings_is_rejected_by_client() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // Leg X: client <-> relay. Leg Y: relay <-> server. The relay forwards
    // every message unmodified.
    let (mut client, init) = start_client(&pki, &c, &BINDING_X, &CLIENT_NONCE);
    let mut server = start_server(&pki, &s, &BINDING_Y, &SERVER_NONCE);
    let req_y = expect_sign(deliver(&mut server, AuthMessage::AuthInit(init.clone())));
    let response_y = expect_send_response(
        server.handle(AuthInput::Signature(s.sign(req_y.signing_bytes.as_slice()))),
    );
    let t_x = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_X,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_differ_only_within(req_y.signing_bytes.as_slice(), &t_x, CHANNEL_BINDING_SPAN);

    assert_auth_proof_invalid(deliver(&mut client, AuthMessage::AuthResponse(response_y)));

    // Control: X == Y (no relay, one connection): the client accepts.
    let (mut client_x, init_x) = start_client(&pki, &c, &BINDING_X, &CLIENT_NONCE);
    let mut server_x = start_server(&pki, &s, &BINDING_X, &SERVER_NONCE);
    assert_eq!(init_x, init);
    let req_x = expect_sign(deliver(&mut server_x, AuthMessage::AuthInit(init_x)));
    let response_x = expect_send_response(
        server_x.handle(AuthInput::Signature(s.sign(req_x.signing_bytes.as_slice()))),
    );
    expect_sign(deliver(
        &mut client_x,
        AuthMessage::AuthResponse(response_x),
    ));
}

// ADR-017 Testing obligations Negative "MITM relay: proof from session A on session B -> rejected on channel_binding".
#[test]
fn mitm_relayed_auth_confirm_across_bindings_is_rejected_by_server() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // Session on X runs to completion; its AUTH_CONFIRM is relayed to a
    // server on Y that received the same AUTH_INIT.
    let run_x = honest_run(&pki, &c, &s, &BINDING_X, &CLIENT_NONCE, &SERVER_NONCE);
    let (mut server_y, req_y, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_Y, &CLIENT_NONCE, &SERVER_NONCE);
    assert_differ_only_within(
        run_x.server_req.signing_bytes.as_slice(),
        req_y.signing_bytes.as_slice(),
        CHANNEL_BINDING_SPAN,
    );
    assert_auth_proof_invalid(deliver(
        &mut server_y,
        AuthMessage::AuthConfirm(run_x.confirm.clone()),
    ));

    // Control: X == Y: the server accepts the same AUTH_CONFIRM.
    let (mut server_x, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_X, &CLIENT_NONCE, &SERVER_NONCE);
    expect_server_authenticated(deliver(
        &mut server_x,
        AuthMessage::AuthConfirm(run_x.confirm),
    ));
}

// ---------------------------------------------------------------------------
// 5. Unknown-key-share / identity substitution
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Negative "Unknown-key-share: substitute one identity -> rejected"; Field rationale (node ids, certificates): control differs in both identity fields; node id alone is isolated by attacker_proof_naming_honest_server_node_id_only_is_rejected_by_client.
#[test]
fn attacker_certificate_with_proof_naming_honest_server_is_rejected_by_client() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let e = pki.enroll();
    // E presents its own valid certificate but signs, with its own key, a
    // transcript naming S (S's node id and S's certificate).
    let naming_s = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut client,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &e.wire,
            wire_sig(&e.sign(&naming_s)),
        )),
    ));

    // Control: E signs a transcript naming E. Accepted, and the client
    // learns its peer is E, not S. The control differs from the attack in
    // both server identity fields (node id and certificate), so this test
    // does not isolate the certificate field; see
    // attacker_proof_naming_honest_server_node_id_only_* for the
    // single-field (node id) case.
    let naming_e = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &e,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let (mut control, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    let req = expect_sign(deliver(
        &mut control,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &e.wire,
            wire_sig(&e.sign(&naming_e)),
        )),
    ));
    let (_, outcome) = expect_client_authenticated(
        control.handle(AuthInput::Signature(c.sign(req.signing_bytes.as_slice()))),
    );
    assert_eq!(outcome.peer_node_id(), e.key.node_id());
}

// ADR-017 Testing obligations Negative "Unknown-key-share"; Field rationale "both node ids, fixed positions"; NodeId representation.
#[test]
fn attacker_proof_naming_honest_server_node_id_only_is_rejected_by_client() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let e = pki.enroll();
    // E's certificate in both the message and the transcript; only the
    // server_node_id field names S.
    let naming_s_id = transcript_raw(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c.id_text(),
        &s.id_text(),
        &CLIENT_NONCE,
        &SERVER_NONCE,
        &c.wire,
        &e.wire,
    );
    let naming_e = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &e,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_differ_only_within(&naming_s_id, &naming_e, SERVER_NODE_ID_SPAN);

    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut client,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &e.wire,
            wire_sig(&e.sign(&naming_s_id)),
        )),
    ));

    // Control: server_node_id names E: accepted.
    let (mut control, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    expect_sign(deliver(
        &mut control,
        AuthMessage::AuthResponse(response_msg(
            &SERVER_NONCE,
            &e.wire,
            wire_sig(&e.sign(&naming_e)),
        )),
    ));
}

// ADR-017 Testing obligations Negative "Unknown-key-share: substitute one identity"; Authentication flow "Signing key".
#[test]
fn attacker_certificate_with_honest_server_proof_is_rejected_by_client() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let e = pki.enroll();
    // A relay swaps S's certificate for E's and forwards S's honest proof.
    // Swapping the certificate changes the verification key, node id and
    // certificate together, so the rejection is attributed to the
    // substitution as a whole (the ADR row says only "rejected").
    let (_, _, honest) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let mut substituted = honest.clone();
    substituted.server_certificate = bb(&e.wire);

    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_auth_proof_invalid(deliver(&mut client, AuthMessage::AuthResponse(substituted)));

    // Control: the unmodified response (S's certificate) is accepted.
    let (mut control, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    expect_sign(deliver(&mut control, AuthMessage::AuthResponse(honest)));
}

// ADR-017 Testing obligations Negative "Unknown-key-share: substitute one identity -> rejected"; Field rationale (node ids, certificates): control differs in both identity fields; node id alone is isolated by attacker_proof_naming_honest_client_node_id_only_is_rejected_by_server.
#[test]
fn attacker_certificate_with_proof_naming_honest_client_is_rejected_by_server() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let e = pki.enroll();
    // E presents its own certificate in AUTH_INIT, then signs, with its own
    // key, a transcript naming C.
    let (mut server, _, _) =
        server_awaiting_confirm(&pki, &s, &e.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let naming_c = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_auth_proof_invalid(deliver(
        &mut server,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&e.sign(&naming_c)))),
    ));

    // Control: E signs a transcript naming E. Accepted, peer is E. The
    // control differs from the attack in both client identity fields (node
    // id and certificate), so this test does not isolate the certificate
    // field; see attacker_proof_naming_honest_client_node_id_only_* for the
    // single-field (node id) case.
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &e.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let naming_e = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &e,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let outcome = expect_server_authenticated(deliver(
        &mut control,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&e.sign(&naming_e)))),
    ));
    assert_eq!(outcome.peer_node_id(), e.key.node_id());
}

// ADR-017 Testing obligations Negative "Unknown-key-share"; Field rationale "both node ids, fixed positions"; NodeId representation.
#[test]
fn attacker_proof_naming_honest_client_node_id_only_is_rejected_by_server() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let e = pki.enroll();
    let naming_c_id = transcript_raw(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &c.id_text(),
        &s.id_text(),
        &CLIENT_NONCE,
        &SERVER_NONCE,
        &e.wire,
        &s.wire,
    );
    let naming_e = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &e,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    assert_differ_only_within(&naming_c_id, &naming_e, CLIENT_NODE_ID_SPAN);

    let (mut server, _, _) =
        server_awaiting_confirm(&pki, &s, &e.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    assert_auth_proof_invalid(deliver(
        &mut server,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&e.sign(&naming_c_id)))),
    ));

    // Control: client_node_id names E: accepted.
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &e.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    expect_server_authenticated(deliver(
        &mut control,
        AuthMessage::AuthConfirm(confirm_msg(wire_sig(&e.sign(&naming_e)))),
    ));
}

// ADR-017 Testing obligations Negative "Unknown-key-share: substitute one identity"; Authentication flow "Signing key".
#[test]
fn attacker_certificate_with_honest_client_proof_is_rejected_by_server() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let e = pki.enroll();
    // A relay swaps C's certificate for E's in AUTH_INIT, then forwards C's
    // honest proof (which names C).
    // Swapping the certificate changes the verification key, node id and
    // certificate together, so the rejection is attributed to the
    // substitution as a whole (the ADR row says only "rejected").
    let (mut server, _, _) =
        server_awaiting_confirm(&pki, &s, &e.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let honest_c = transcript(
        AUTH_ROLE_CLIENT,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &SERVER_NONCE,
    );
    let honest_proof = confirm_msg(wire_sig(&c.sign(&honest_c)));
    assert_auth_proof_invalid(deliver(
        &mut server,
        AuthMessage::AuthConfirm(honest_proof.clone()),
    ));

    // Control: AUTH_INIT carries C's certificate: the same proof is accepted.
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    let outcome = expect_server_authenticated(deliver(
        &mut control,
        AuthMessage::AuthConfirm(honest_proof),
    ));
    assert_eq!(outcome.peer_node_id(), c.key.node_id());
}

// ---------------------------------------------------------------------------
// 6. Out-of-order messages and nonce reuse (two-machine relay forms)
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Out-of-order message -> ProtocolViolation"; Negative "Out-of-order message; nonce reuse".
#[test]
fn own_auth_init_reflected_to_client_is_unexpected_input() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let (mut client, init) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_violation(
        deliver(&mut client, AuthMessage::AuthInit(init.clone())),
        unexpected(InputKind::AuthInit),
    );

    // Control: in the same state, the server's AUTH_RESPONSE is accepted.
    let (mut control, init2) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_eq!(init2, init);
    let (_, _, response) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    expect_sign(deliver(&mut control, AuthMessage::AuthResponse(response)));
}

// ADR-017 Failure behavior "Out-of-order message -> ProtocolViolation"; Negative "Out-of-order message; nonce reuse".
#[test]
fn own_auth_response_reflected_to_server_is_unexpected_input() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    let (mut server, _, response) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    assert_violation(
        deliver(&mut server, AuthMessage::AuthResponse(response.clone())),
        unexpected(InputKind::AuthResponse),
    );

    // Control: in the same state, the client's AUTH_CONFIRM is accepted.
    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    let req = expect_sign(deliver(&mut client, AuthMessage::AuthResponse(response)));
    let (confirm, _) = expect_client_authenticated(
        client.handle(AuthInput::Signature(c.sign(req.signing_bytes.as_slice()))),
    );
    let (mut control, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    expect_server_authenticated(deliver(&mut control, AuthMessage::AuthConfirm(confirm)));
}

// ADR-017 Failure behavior "Out-of-order message -> ProtocolViolation"; Authentication flow (M1, M2, M3 order).
#[test]
fn auth_confirm_before_auth_response_is_unexpected_input() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // A valid AUTH_CONFIRM for this exact session, harvested from a run with
    // identical inputs, delivered before AUTH_RESPONSE has been produced or
    // consumed.
    let run = honest_run(&pki, &c, &s, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);

    // Client awaiting AUTH_RESPONSE.
    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_violation(
        deliver(&mut client, AuthMessage::AuthConfirm(run.confirm.clone())),
        unexpected(InputKind::AuthConfirm),
    );
    // Server awaiting AUTH_INIT.
    let mut fresh = start_server(&pki, &s, &BINDING_A, &SERVER_NONCE);
    assert_violation(
        deliver(&mut fresh, AuthMessage::AuthConfirm(run.confirm.clone())),
        unexpected(InputKind::AuthConfirm),
    );
    // Server awaiting its own signature (AUTH_RESPONSE not yet sent).
    let mut signing = start_server(&pki, &s, &BINDING_A, &SERVER_NONCE);
    expect_sign(deliver(
        &mut signing,
        AuthMessage::AuthInit(run.init.clone()),
    ));
    assert_violation(
        deliver(&mut signing, AuthMessage::AuthConfirm(run.confirm.clone())),
        unexpected(InputKind::AuthConfirm),
    );

    // Controls: the expected input in each of those states is accepted.
    let (mut client_ok, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    expect_sign(deliver(
        &mut client_ok,
        AuthMessage::AuthResponse(run.response.clone()),
    ));
    let mut fresh_ok = start_server(&pki, &s, &BINDING_A, &SERVER_NONCE);
    expect_sign(deliver(&mut fresh_ok, AuthMessage::AuthInit(run.init)));
    let (mut server_ok, _, _) =
        server_awaiting_confirm(&pki, &s, &c.wire, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    expect_server_authenticated(deliver(
        &mut server_ok,
        AuthMessage::AuthConfirm(run.confirm),
    ));
}

// ADR-017 Failure behavior "message after completion -> ProtocolViolation"; INV-9.
#[test]
fn messages_replayed_after_completion_are_unexpected_input() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // The first delivery of each message inside `honest_run` is the control:
    // it was accepted. Replaying it after completion is not.
    let mut run = honest_run(&pki, &c, &s, &BINDING_A, &CLIENT_NONCE, &SERVER_NONCE);
    assert_violation(
        deliver(
            &mut run.client,
            AuthMessage::AuthResponse(run.response.clone()),
        ),
        unexpected(InputKind::AuthResponse),
    );
    assert_violation(
        deliver(
            &mut run.server,
            AuthMessage::AuthConfirm(run.confirm.clone()),
        ),
        unexpected(InputKind::AuthConfirm),
    );
    assert_violation(
        deliver(&mut run.server, AuthMessage::AuthInit(run.init.clone())),
        unexpected(InputKind::AuthInit),
    );
}

// ADR-017 Failure behavior "nonce reuse -> ProtocolViolation"; Field rationale (both nonces: freshness).
#[test]
fn relay_echoing_client_nonce_as_server_nonce_is_nonce_reuse() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // The relay echoes the client's nonce as server_nonce. The proof is a
    // valid S signature over exactly that transcript, so only the nonce
    // equality can reject it.
    let echoed = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &CLIENT_NONCE,
    );
    let (mut client, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    assert_violation(
        deliver(
            &mut client,
            AuthMessage::AuthResponse(response_msg(
                &CLIENT_NONCE,
                &s.wire,
                wire_sig(&s.sign(&echoed)),
            )),
        ),
        ViolationKind::NonceReuse,
    );

    // Control: a server_nonce that differs from the client nonce, signed the
    // same way: accepted.
    let fresh = transcript(
        AUTH_ROLE_SERVER,
        &BINDING_A,
        &c,
        &s,
        &CLIENT_NONCE,
        &OTHER_SERVER_NONCE,
    );
    let (mut control, _) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    expect_sign(deliver(
        &mut control,
        AuthMessage::AuthResponse(response_msg(
            &OTHER_SERVER_NONCE,
            &s.wire,
            wire_sig(&s.sign(&fresh)),
        )),
    ));
}

// ADR-017 Failure behavior "nonce reuse -> ProtocolViolation"; Field rationale (both nonces: freshness).
#[test]
fn relay_rewriting_client_nonce_to_server_nonce_is_nonce_reuse() {
    let pki = Pki::new();
    let c = pki.enroll();
    let s = pki.enroll();
    // An honest client's AUTH_INIT, rewritten in flight so client_nonce equals
    // the server's own nonce.
    let (_, honest_init) = start_client(&pki, &c, &BINDING_A, &CLIENT_NONCE);
    let mut rewritten = honest_init.clone();
    rewritten.client_nonce = bb(&SERVER_NONCE);

    let mut server = start_server(&pki, &s, &BINDING_A, &SERVER_NONCE);
    assert_violation(
        deliver(&mut server, AuthMessage::AuthInit(rewritten)),
        ViolationKind::NonceReuse,
    );

    // Control: the unmodified AUTH_INIT is accepted.
    let mut control = start_server(&pki, &s, &BINDING_A, &SERVER_NONCE);
    expect_sign(deliver(&mut control, AuthMessage::AuthInit(honest_init)));
}
