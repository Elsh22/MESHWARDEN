//! Server-path tests for `mw_session::machine::AuthMachine` (task T4, Slice 4d),
//! plus a full client-to-server run with both machines in memory.
//!
//! Every expected value comes from ADR-017: "Authentication flow", "Transition
//! points", "`AuthTranscriptV1`" (field list, "Exact-length validation",
//! "NodeId representation"), "v1 signature-list rules", "Certificate
//! validation ordering", "Algorithm handling" / "v1 validation rules",
//! "Session validity and expiry", "Failure behavior", and the Testing
//! obligations Negative table, plus the QUEUE "Decisions in force" for T3,
//! which apply to the server too. Certificates are real: signed by
//! `mw_identity::NodeCertificate::sign`, or hand-encoded from postcard first
//! principles (ADR-015) where `sign` refuses the field under attack. The hand
//! encoder is proven against `to_wire_bytes` by
//! `control_hand_encoded_certificate_matches_mw_identity_wire_bytes`.
//!
//! The server transitions only after `AUTH_CONFIRM` validates (ADR-017
//! "Transition points"), so a valid `AUTH_INIT` yields a `Sign` request, the
//! signature yields `Send(AuthResponse)`, and only a valid `AUTH_CONFIRM`
//! yields `Authenticated { final_message: None, .. }`.
//!
//! Every rejection is paired with a control that differs only in the attacked
//! field and reaches the next step.
//!
//! # Negative rows NOT covered here, and why
//!
//! These rows are unreachable through the machine's public input types. They
//! are recorded, not faked:
//!
//! - "Signature algorithm ≠ certificate key algorithm" (`UnsupportedAlgorithm`,
//!   v1 validation rule 3). `auth_algorithm` is fixed to Ed25519 (rule 1) and
//!   the certificate key algorithm is implicitly Ed25519 ("Legacy:
//!   `NodeCertificate.public_key` is untagged"), so any client proof code that
//!   differs from the key algorithm differs from `auth_algorithm` first and is
//!   reported under rule 2. Covered by
//!   `confirm_proof_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`.
//! - "Node id unparseable" and "Node id ≠ certificate subject"
//!   (`ProtocolViolation`). Node ids never travel on the wire; the machine
//!   takes both transcript node ids from certificate subjects (QUEUE Decisions
//!   in force, "T3 node ids").
//! - "Certificate exceeding `MAX_CERTIFICATE_WIRE_BYTES`" (`LimitExceeded`).
//!   `AuthInit.client_certificate` is `BoundedBytes<2048>`, so a 2049-byte
//!   certificate cannot be machine input. Pinned by
//!   `certificate_over_wire_bound_is_not_constructible_as_machine_input` in
//!   `tests/client.rs`.
//! - Exact-length 33 for `client_nonce`, `channel_binding`, and the local
//!   nonce. Those fields are `BoundedBytes<32>`. Pinned by
//!   `thirty_three_byte_nonce_is_not_constructible_as_machine_input` in
//!   `tests/client.rs`; the 31-byte rows are covered below.
//! - A client proof over `MAX_SIGNATURE_BYTES`: `WireSignature.signature` is
//!   `BoundedBytes<128>`, so it cannot be machine input either.
//! - Reflection, cross-session replay, MITM relay, role confusion, and
//!   unknown-key-share are T5 (adversarial matrix), not this file.

use mw_crypto::ed25519::PublicKey;
use mw_crypto::{AlgId, Signature, Signer, UnknownAlgorithmCode, Verifier};
use mw_identity::{CertificateFields, Keystore, MAX_CERT_LIFETIME_SECS, NodeCertificate, NodeId};
use mw_proto::{
    AUTH_ROLE_CLIENT, AUTH_ROLE_SERVER, AUTH_TRANSCRIPT_DOMAIN_V1, AuthConfirm, AuthInit,
    AuthResponse, AuthTranscriptV1, BoundedBytes, BoundedVec, MAX_CERT_CAPABILITIES,
    MAX_SIGNATURE_BYTES, WireSignature,
};
use mw_session::machine::{
    AlgorithmField, AlgorithmRejection, AuthError, AuthInput, AuthMachine, AuthMessage,
    AuthOutcome, AuthOutput, AuthStart, CertificateFault, ExactLengthField, InputKind,
    LocalCertificate, Role, SignRequest, ViolationKind,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

// Registry codes, docs/spec/algorithm-registry.md "Registry".
const ED25519: u16 = 0x0001;
// A known signature algorithm that is not Ed25519 (reserved, not implemented).
const ML_DSA_87: u16 = 0x0030;
// Outside every registry block; proven unknown by `control_fixture_algorithm_codes`.
const UNKNOWN_CODE: u16 = 0xFFFF;
const UNKNOWN_CODE_LOW: u16 = 0x00FF;

// ADR-017 AuthTranscriptV1: `auth_version` is 1.
const AUTH_VERSION_V1: u16 = 1;

const NOW: u64 = 1_800_000_000;
const CLIENT_FROM: u64 = NOW - 3_600;
const CLIENT_UNTIL: u64 = NOW + 7_200;
const SERVER_FROM: u64 = NOW - 1_800;
const SERVER_UNTIL: u64 = NOW + 5_400;
const POLICY: u64 = 3_600;

// Both certificates carry one known code and one unknown code, so each
// outcome must carry the raw, complete list (ADR-017 "Capability accessor
// discipline").
const SERVER_CAPS: [u16; 2] = [ED25519, UNKNOWN_CODE];
const CLIENT_CAPS: [u16; 2] = [UNKNOWN_CODE_LOW, ED25519];

// ---------------------------------------------------------------------------
// Postcard first-principles encoder (ADR-015), for certificates `sign` refuses
// ---------------------------------------------------------------------------

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn enc_varint(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    varint(v, &mut out);
    out
}

fn enc_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = enc_varint(b.len() as u64);
    out.extend_from_slice(b);
    out
}

fn enc_node_id(id: &NodeId) -> Vec<u8> {
    enc_bytes(id.to_string().as_bytes())
}

fn enc_caps(caps: &[u16]) -> Vec<u8> {
    let mut out = enc_varint(caps.len() as u64);
    for &c in caps {
        varint(u64::from(c), &mut out);
    }
    out
}

/// Certificate fields, unvalidated.
#[derive(Clone)]
struct Spec {
    subject: NodeId,
    public_key: Vec<u8>,
    capabilities: Vec<u16>,
    valid_from: u64,
    valid_until: u64,
    issuer: NodeId,
}

/// `certificate_signing_bytes` (ADR-017 "Certificate representations"):
/// subject, public_key, capabilities, valid_from, valid_until, issuer.
fn signing_form(s: &Spec) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(enc_node_id(&s.subject));
    out.extend(enc_bytes(&s.public_key));
    out.extend(enc_caps(&s.capabilities));
    out.extend(enc_varint(s.valid_from));
    out.extend(enc_varint(s.valid_until));
    out.extend(enc_node_id(&s.issuer));
    out
}

/// `certificate_wire_bytes`, one entry per field, in order: subject,
/// public_key, capabilities, valid_from, valid_until, issuer,
/// signature_algorithm, signature. Built independently of `signing_form`.
fn wire_fields(s: &Spec, sig_alg: u16, sig: &[u8]) -> Vec<Vec<u8>> {
    vec![
        enc_node_id(&s.subject),
        enc_bytes(&s.public_key),
        enc_caps(&s.capabilities),
        enc_varint(s.valid_from),
        enc_varint(s.valid_until),
        enc_node_id(&s.issuer),
        enc_varint(u64::from(sig_alg)),
        enc_bytes(sig),
    ]
}

fn wire_form(s: &Spec, sig_alg: u16, sig: &[u8]) -> Vec<u8> {
    wire_fields(s, sig_alg, sig).concat()
}

fn issuer_signature(s: &Spec, issuer: &Keystore) -> Signature {
    Signer::sign(issuer, &signing_form(s)).expect("issuer signs")
}

fn hand_signed_wire(s: &Spec, issuer: &Keystore) -> Vec<u8> {
    let sig = issuer_signature(s, issuer);
    wire_form(s, sig.alg.as_u16(), &sig.bytes)
}

fn spec_for(subject: &Keystore, issuer: &Keystore, caps: &[u16], from: u64, until: u64) -> Spec {
    Spec {
        subject: subject.node_id(),
        public_key: subject.public_key_bytes(),
        capabilities: caps.to_vec(),
        valid_from: from,
        valid_until: until,
        issuer: issuer.node_id(),
    }
}

fn signed_cert(
    subject: &Keystore,
    issuer: &Keystore,
    caps: &[u16],
    from: u64,
    until: u64,
) -> NodeCertificate {
    NodeCertificate::sign(
        CertificateFields {
            subject: subject.node_id(),
            public_key: subject.public_key_bytes(),
            capabilities: caps.to_vec(),
            valid_from: from,
            valid_until: until,
            issuer: issuer.node_id(),
        },
        issuer,
    )
    .expect("fixture certificate signs")
}

fn signed_wire(
    subject: &Keystore,
    issuer: &Keystore,
    caps: &[u16],
    from: u64,
    until: u64,
) -> Vec<u8> {
    signed_cert(subject, issuer, caps, from, until)
        .to_wire_bytes()
        .expect("fixture certificate encodes")
}

fn public_key(ks: &Keystore) -> PublicKey {
    PublicKey::from_bytes(&ks.public_key_bytes()).expect("keystore key is valid")
}

fn bb<const N: usize>(v: &[u8]) -> BoundedBytes<N> {
    BoundedBytes::<N>::from_slice(v).expect("fixture within bound")
}

fn wire_sig(sig: &Signature) -> WireSignature {
    WireSignature {
        algorithm: sig.alg.as_u16(),
        signature: bb(&sig.bytes),
    }
}

fn flip_first_byte(mut v: Vec<u8>) -> Vec<u8> {
    v[0] ^= 0x01;
    v
}

// ---------------------------------------------------------------------------
// Scenario: one server run against one client
// ---------------------------------------------------------------------------

struct Scenario {
    issuer: Keystore,
    rogue_issuer: Keystore,
    client: Keystore,
    server: Keystore,
    client_wire: Vec<u8>,
    server_wire: Vec<u8>,
    channel_binding: Vec<u8>,
    client_nonce: Vec<u8>,
    server_nonce: Vec<u8>,
    now: u64,
    policy: u64,
}

impl Scenario {
    fn new() -> Self {
        let issuer = Keystore::generate();
        let rogue_issuer = Keystore::generate();
        let client = Keystore::generate();
        let server = Keystore::generate();
        let client_wire = signed_wire(&client, &issuer, &CLIENT_CAPS, CLIENT_FROM, CLIENT_UNTIL);
        let server_wire = signed_wire(&server, &issuer, &SERVER_CAPS, SERVER_FROM, SERVER_UNTIL);
        Self {
            issuer,
            rogue_issuer,
            client,
            server,
            client_wire,
            server_wire,
            channel_binding: (0u8..32).collect(),
            client_nonce: vec![0xA1; 32],
            server_nonce: vec![0xB2; 32],
            now: NOW,
            policy: POLICY,
        }
    }

    fn client_spec(&self) -> Spec {
        spec_for(
            &self.client,
            &self.issuer,
            &CLIENT_CAPS,
            CLIENT_FROM,
            CLIENT_UNTIL,
        )
    }

    fn start_for(&self, local_wire: &[u8], local_nonce: &[u8]) -> AuthStart {
        AuthStart {
            local_certificate: LocalCertificate::from_wire_bytes(bb(local_wire))
                .expect("local certificate decodes"),
            issuer_public_key: public_key(&self.issuer),
            channel_binding: bb(&self.channel_binding),
            local_nonce: bb(local_nonce),
            now: self.now,
            policy_max_session_duration: self.policy,
        }
    }

    fn server_start(&self) -> AuthStart {
        self.start_for(&self.server_wire, &self.server_nonce)
    }

    fn client_start(&self) -> AuthStart {
        self.start_for(&self.client_wire, &self.client_nonce)
    }

    /// `AuthTranscriptV1` built independently of the machine.
    fn transcript(&self, role: u8) -> AuthTranscriptV1 {
        AuthTranscriptV1::new(
            AUTH_TRANSCRIPT_DOMAIN_V1.to_vec(),
            AUTH_VERSION_V1,
            ED25519,
            role,
            self.channel_binding.clone(),
            self.client.node_id().to_string().into_bytes(),
            self.server.node_id().to_string().into_bytes(),
            self.client_nonce.clone(),
            self.server_nonce.clone(),
            self.client_wire.clone(),
            self.server_wire.clone(),
        )
        .expect("fixture transcript is valid")
    }

    fn transcript_bytes(&self, role: u8) -> Vec<u8> {
        self.transcript(role)
            .to_signing_bytes()
            .expect("fixture transcript encodes")
    }

    /// The `AUTH_INIT` an honest client sends (ADR-017 M1).
    fn valid_init(&self) -> AuthInit {
        AuthInit {
            auth_version: AUTH_VERSION_V1,
            client_nonce: bb(&self.client_nonce),
            client_certificate: bb(&self.client_wire),
        }
    }

    fn started(&self) -> AuthMachine {
        start_server_ok(self.server_start())
    }

    fn on_init(&self, init: AuthInit) -> Result<AuthOutput, AuthError> {
        let mut m = self.started();
        m.handle(AuthInput::Message(AuthMessage::AuthInit(init)))
    }

    /// A server that accepted the valid `AUTH_INIT` and awaits its signature.
    fn awaiting_signature(&self) -> (AuthMachine, SignRequest) {
        let mut m = self.started();
        let out = m.handle(AuthInput::Message(AuthMessage::AuthInit(self.valid_init())));
        (m, expect_sign(out))
    }

    /// The server's own signature over the bytes it asked to sign.
    fn server_signs(&self, req: &SignRequest) -> Signature {
        Signer::sign(&self.server, req.signing_bytes.as_slice()).expect("server signs")
    }

    /// A server that has emitted `AUTH_RESPONSE` and awaits `AUTH_CONFIRM`.
    fn awaiting_confirm(&self) -> (AuthMachine, AuthResponse) {
        let (mut m, req) = self.awaiting_signature();
        let sig = self.server_signs(&req);
        let resp = expect_send_response(m.handle(AuthInput::Signature(sig)));
        (m, resp)
    }

    /// The client's proof: role Client transcript, signed with the client key.
    fn client_proof(&self) -> Signature {
        Signer::sign(&self.client, &self.transcript_bytes(AUTH_ROLE_CLIENT)).expect("client signs")
    }

    fn confirm_with(&self, sigs: Vec<WireSignature>) -> AuthConfirm {
        AuthConfirm {
            signatures: BoundedVec::new(sigs).expect("fixture list within bound"),
        }
    }

    fn valid_confirm(&self) -> AuthConfirm {
        self.confirm_with(vec![wire_sig(&self.client_proof())])
    }

    fn on_confirm(&self, confirm: AuthConfirm) -> Result<AuthOutput, AuthError> {
        let (mut m, _) = self.awaiting_confirm();
        m.handle(AuthInput::Message(AuthMessage::AuthConfirm(confirm)))
    }

    fn run_to_outcome(&self) -> AuthOutcome {
        expect_server_authenticated(self.on_confirm(self.valid_confirm()))
    }
}

fn start_server_ok(start: AuthStart) -> AuthMachine {
    match AuthMachine::start_server(start) {
        Ok(m) => m,
        Err(e) => panic!("expected start_server to succeed, got {e:?}"),
    }
}

fn start_server_err(start: AuthStart) -> AuthError {
    match AuthMachine::start_server(start) {
        Ok(_) => panic!("expected start_server to fail, but it succeeded"),
        Err(e) => e,
    }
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

/// ADR-017 "Transition points": the server sends nothing on success.
fn expect_server_authenticated(out: Result<AuthOutput, AuthError>) -> AuthOutcome {
    match out {
        Ok(AuthOutput::Authenticated {
            final_message: None,
            outcome,
        }) => outcome,
        Ok(other) => panic!("expected Authenticated {{ final_message: None, .. }}, got {other:?}"),
        Err(e) => panic!("expected Authenticated, got error {e:?}"),
    }
}

fn expect_err(out: Result<AuthOutput, AuthError>) -> AuthError {
    match out {
        Ok(o) => panic!("expected an error, got {o:?}"),
        Err(e) => e,
    }
}

fn assert_violation(err: AuthError, expected: ViolationKind) {
    match err {
        AuthError::ProtocolViolation(k) => assert_eq!(k, expected),
        other => panic!("expected ProtocolViolation({expected:?}), got {other:?}"),
    }
}

fn assert_algorithm(err: AuthError, expected: AlgorithmRejection) {
    match err {
        AuthError::UnsupportedAlgorithm(r) => assert_eq!(r, expected),
        other => panic!("expected UnsupportedAlgorithm({expected:?}), got {other:?}"),
    }
}

fn assert_cert_fault(err: AuthError, expected: CertificateFault) {
    match err {
        AuthError::PeerCertificateInvalid(f) => assert_eq!(f, expected),
        other => panic!("expected PeerCertificateInvalid({expected:?}), got {other:?}"),
    }
}

fn assert_not_valid_at(err: AuthError, expected_from: u64, expected_until: u64) {
    assert!(
        matches!(
            err,
            AuthError::PeerCertificateNotValidAt { now, valid_from, valid_until }
                if now == NOW && valid_from == expected_from && valid_until == expected_until
        ),
        "expected PeerCertificateNotValidAt {{ now: {NOW}, valid_from: {expected_from}, \
         valid_until: {expected_until} }}, got {err:?}"
    );
}

fn assert_auth_proof_invalid(err: AuthError) {
    assert!(
        matches!(err, AuthError::AuthProofInvalid),
        "expected AuthProofInvalid, got {err:?}"
    );
}

fn unexpected(received: InputKind) -> ViolationKind {
    ViolationKind::UnexpectedInput { received }
}

// ---------------------------------------------------------------------------
// Controls for fixtures
// ---------------------------------------------------------------------------

// ADR-017 Algorithm handling, Descriptive capability codes; control: fixture codes mean what the tests assume.
#[test]
fn control_fixture_algorithm_codes() {
    assert_eq!(AlgId::from_u16(ED25519), Ok(AlgId::Ed25519));
    assert_eq!(AlgId::from_u16(ML_DSA_87), Ok(AlgId::MlDsa87));
    assert_eq!(
        AlgId::from_u16(UNKNOWN_CODE),
        Err(UnknownAlgorithmCode { code: UNKNOWN_CODE })
    );
    assert_eq!(
        AlgId::from_u16(UNKNOWN_CODE_LOW),
        Err(UnknownAlgorithmCode {
            code: UNKNOWN_CODE_LOW
        })
    );
}

// ADR-017 Certificate representations; control: the hand encoder reproduces both byte forms.
#[test]
fn control_hand_encoded_certificate_matches_mw_identity_wire_bytes() {
    let sc = Scenario::new();
    let spec = sc.client_spec();
    let cert = signed_cert(
        &sc.client,
        &sc.issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        CLIENT_UNTIL,
    );
    public_key(&sc.issuer)
        .verify(&signing_form(&spec), &cert.signature)
        .expect("hand-encoded signing form is the form mw-identity signs");
    assert_eq!(
        wire_form(&spec, cert.signature.alg.as_u16(), &cert.signature.bytes),
        cert.to_wire_bytes().expect("encodes")
    );
    let hand = hand_signed_wire(&spec, &sc.issuer);
    NodeCertificate::from_wire_bytes(&hand)
        .expect("decodes")
        .verify(&public_key(&sc.issuer), NOW)
        .expect("verifies");
}

// ---------------------------------------------------------------------------
// Happy path, step by step
// ---------------------------------------------------------------------------

// ADR-017 Authentication flow (Mutual, What is signed); AuthTranscriptV1 role 0x02; v1 validation rule 1.
#[test]
fn valid_auth_init_yields_server_role_sign_request_over_independent_transcript() {
    let sc = Scenario::new();
    let req = expect_sign(sc.on_init(sc.valid_init()));
    assert_eq!(
        req,
        SignRequest {
            role: Role::Server,
            algorithm: AlgId::Ed25519,
            signing_bytes: bb(&sc.transcript_bytes(AUTH_ROLE_SERVER)),
        }
    );
}

// ADR-017 AuthTranscriptV1 field list and order; ADR-015 postcard. Byte fixture with control.
#[test]
fn server_signing_bytes_match_first_principles_postcard_layout() {
    let sc = Scenario::new();
    let req = expect_sign(sc.on_init(sc.valid_init()));

    let layout = |role: u8| -> Vec<u8> {
        let mut v = Vec::new();
        v.push(0x10); // domain length 16
        v.extend_from_slice(b"MESHWARDEN-AUTH\0");
        v.push(0x01); // auth_version 1 (varint)
        v.push(0x01); // auth_algorithm 0x0001 (varint)
        v.push(role); // role (raw u8)
        v.push(0x20); // channel_binding length 32
        v.extend_from_slice(&sc.channel_binding);
        v.push(0x22); // client_node_id length 34
        v.extend_from_slice(sc.client.node_id().to_string().as_bytes());
        v.push(0x22); // server_node_id length 34
        v.extend_from_slice(sc.server.node_id().to_string().as_bytes());
        v.push(0x20);
        v.extend_from_slice(&sc.client_nonce);
        v.push(0x20);
        v.extend_from_slice(&sc.server_nonce);
        v.extend(enc_bytes(&sc.client_wire));
        v.extend(enc_bytes(&sc.server_wire));
        v
    };

    // Control: the layout reproduces mw-proto's encoding for the client role,
    // so the fixture format is right.
    assert_eq!(layout(0x01), sc.transcript_bytes(AUTH_ROLE_CLIENT));
    // Obligation: the machine's server-role bytes are that layout with role 0x02.
    assert_eq!(req.signing_bytes.as_slice(), layout(0x02).as_slice());
}

// ADR-017 Authentication flow M2; Normative parsing rules rule 3 (exact octets); Transition points (server).
#[test]
fn server_signature_yields_auth_response_with_version_nonce_exact_certificate_and_one_signature() {
    let sc = Scenario::new();
    let (mut m, req) = sc.awaiting_signature();
    let sig = sc.server_signs(&req);
    let resp = expect_send_response(m.handle(AuthInput::Signature(sig.clone())));
    assert_eq!(
        resp,
        AuthResponse {
            auth_version: 1,
            server_nonce: bb(&sc.server_nonce),
            server_certificate: bb(&sc.server_wire),
            signatures: BoundedVec::new(vec![WireSignature {
                algorithm: ED25519,
                signature: bb(&sig.bytes),
            }])
            .unwrap(),
        }
    );
}

// ADR-017 Transition points (server, only after AUTH_CONFIRM validates); Division of responsibility; Session validity.
#[test]
fn valid_auth_confirm_yields_authenticated_with_no_final_message_and_verified_outcome() {
    let sc = Scenario::new();
    let outcome = sc.run_to_outcome();
    assert_eq!(outcome.peer_node_id(), sc.client.node_id());
    assert_eq!(outcome.capability_codes(), &CLIENT_CAPS);
    assert_eq!(outcome.authenticated_at(), NOW);
    // min(SERVER_UNTIL = NOW+5400, CLIENT_UNTIL = NOW+7200, NOW + 3600)
    assert_eq!(outcome.session_valid_until(), NOW + POLICY);
    assert_eq!(
        outcome,
        AuthOutcome::new_unverified_for_tests(
            sc.client.node_id(),
            BoundedVec::new(CLIENT_CAPS.to_vec()).unwrap(),
            NOW,
            NOW + POLICY,
        )
    );
}

// ---------------------------------------------------------------------------
// Session validity and expiry, observed from the server outcome
// ---------------------------------------------------------------------------

/// Server view: local = server certificate, peer = client certificate.
fn server_session_valid_until_for(local_until: u64, peer_until: u64, policy: u64) -> u64 {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(
        &sc.server,
        &sc.issuer,
        &SERVER_CAPS,
        SERVER_FROM,
        local_until,
    );
    sc.client_wire = signed_wire(
        &sc.client,
        &sc.issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        peer_until,
    );
    sc.policy = policy;
    sc.run_to_outcome().session_valid_until()
}

// ADR-017 Session validity and expiry; term 1 (local_certificate.valid_until, the server's) is the minimum.
#[test]
fn server_session_valid_until_is_local_certificate_valid_until_when_smallest() {
    assert_eq!(
        server_session_valid_until_for(NOW + 100, NOW + 200, 300),
        NOW + 100
    );
}

// ADR-017 Session validity and expiry; term 2 (peer_certificate.valid_until, the client's) is the minimum.
#[test]
fn server_session_valid_until_is_peer_certificate_valid_until_when_smallest() {
    assert_eq!(
        server_session_valid_until_for(NOW + 200, NOW + 100, 300),
        NOW + 100
    );
}

// ADR-017 Session validity and expiry; term 3 (authenticated_at + policy) is the minimum.
#[test]
fn server_session_valid_until_is_now_plus_policy_when_smallest() {
    assert_eq!(
        server_session_valid_until_for(NOW + 200, NOW + 300, 100),
        NOW + 100
    );
}

// ADR-017 Session validity and expiry; QUEUE decision: never wrap at u64::MAX.
#[test]
fn server_session_valid_until_with_u64_max_policy_does_not_wrap() {
    // NOW + u64::MAX wraps to NOW - 1, which would wrongly win the min.
    assert_eq!(
        server_session_valid_until_for(NOW + 200, NOW + 300, u64::MAX),
        NOW + 200
    );
}

// ---------------------------------------------------------------------------
// Constructor rows (start_server)
// ---------------------------------------------------------------------------

// ADR-017 Exact-length validation (channel_binding 32); Negative "Exact-length field with 31 or 33 bytes".
#[test]
fn server_channel_binding_of_31_bytes_is_exact_length_violation_at_start() {
    let sc = Scenario::new();
    let mut start = sc.server_start();
    start.channel_binding = bb(&sc.channel_binding[..31]);
    assert_violation(
        start_server_err(start),
        ViolationKind::ExactLength {
            field: ExactLengthField::ChannelBinding,
            expected: 32,
            actual: 31,
        },
    );
    start_server_ok(sc.server_start());
}

// ADR-017 Exact-length validation (server_nonce 32); the server's local nonce is server_nonce.
#[test]
fn server_local_nonce_of_31_bytes_is_server_nonce_exact_length_violation_at_start() {
    let sc = Scenario::new();
    let mut start = sc.server_start();
    start.local_nonce = bb(&sc.server_nonce[..31]);
    assert_violation(
        start_server_err(start),
        ViolationKind::ExactLength {
            field: ExactLengthField::ServerNonce,
            expected: 32,
            actual: 31,
        },
    );
    start_server_ok(sc.server_start());
}

// QUEUE "T3 local certificate check" (applies to the server). Not-yet-valid local certificate.
#[test]
fn server_local_certificate_not_yet_valid_fails_start_with_local_certificate_invalid() {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(&sc.server, &sc.issuer, &SERVER_CAPS, NOW + 1, NOW + 3_600);
    let err = start_server_err(sc.server_start());
    assert!(
        matches!(
            err,
            AuthError::LocalCertificateInvalid(mw_identity::Error::NotYetValid { valid_from, now })
                if valid_from == NOW + 1 && now == NOW
        ),
        "got {err:?}"
    );
    sc.server_wire = signed_wire(&sc.server, &sc.issuer, &SERVER_CAPS, NOW, NOW + 3_600);
    start_server_ok(sc.server_start());
}

// QUEUE "T3 local certificate check". Local certificate at exactly valid_until (exclusive).
#[test]
fn server_local_certificate_at_valid_until_fails_start_with_local_certificate_invalid() {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(&sc.server, &sc.issuer, &SERVER_CAPS, NOW - 3_600, NOW);
    let err = start_server_err(sc.server_start());
    assert!(
        matches!(
            err,
            AuthError::LocalCertificateInvalid(mw_identity::Error::Expired { valid_until, now })
                if valid_until == NOW && now == NOW
        ),
        "got {err:?}"
    );
    sc.server_wire = signed_wire(&sc.server, &sc.issuer, &SERVER_CAPS, NOW - 3_600, NOW + 1);
    start_server_ok(sc.server_start());
}

// QUEUE "T3 local certificate check". Local certificate from another issuer.
#[test]
fn server_local_certificate_from_wrong_issuer_fails_start_with_local_certificate_invalid() {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(
        &sc.server,
        &sc.rogue_issuer,
        &SERVER_CAPS,
        SERVER_FROM,
        SERVER_UNTIL,
    );
    let err = start_server_err(sc.server_start());
    assert!(
        matches!(
            err,
            AuthError::LocalCertificateInvalid(mw_identity::Error::IssuerKeyMismatch)
        ),
        "got {err:?}"
    );
    sc.server_wire = signed_wire(
        &sc.server,
        &sc.issuer,
        &SERVER_CAPS,
        SERVER_FROM,
        SERVER_UNTIL,
    );
    start_server_ok(sc.server_start());
}

// ---------------------------------------------------------------------------
// AUTH_INIT: version, exact length, nonce reuse
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Unsupported auth_version".
#[test]
fn unsupported_auth_version_in_init_is_unsupported_version() {
    let sc = Scenario::new();
    for v in [0u16, 2, u16::MAX] {
        let mut init = sc.valid_init();
        init.auth_version = v;
        let err = expect_err(sc.on_init(init));
        assert!(
            matches!(err, AuthError::UnsupportedVersion { received } if received == v),
            "auth_version {v}: expected UnsupportedVersion {{ received: {v} }}, got {err:?}"
        );
    }
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Exact-length validation (client_nonce 32); Negative "Exact-length field with 31 or 33 bytes".
#[test]
fn client_nonce_of_31_bytes_in_init_is_exact_length_violation() {
    let sc = Scenario::new();
    let mut init = sc.valid_init();
    init.client_nonce = bb(&sc.client_nonce[..31]);
    let err = expect_err(sc.on_init(init));
    assert_violation(
        err,
        ViolationKind::ExactLength {
            field: ExactLengthField::ClientNonce,
            expected: 32,
            actual: 31,
        },
    );
    // Control at the bound: 32 bytes.
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Failure behavior "nonce reuse"; Negative "Out-of-order message; nonce reuse".
#[test]
fn client_nonce_equal_to_server_local_nonce_is_nonce_reuse() {
    let mut sc = Scenario::new();
    sc.client_nonce = sc.server_nonce.clone();
    assert_violation(
        expect_err(sc.on_init(sc.valid_init())),
        ViolationKind::NonceReuse,
    );
    // Control: one byte different.
    sc.client_nonce[31] ^= 0x01;
    expect_sign(sc.on_init(sc.valid_init()));
}

// ---------------------------------------------------------------------------
// AUTH_INIT: client certificate validation (ADR-017 Certificate validation ordering)
// ---------------------------------------------------------------------------

fn client_cert_window(from: u64, until: u64) -> Scenario {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(&sc.client, &sc.issuer, &CLIENT_CAPS, from, until);
    sc
}

// ADR-017 Failure behavior "Certificate outside valid_from..valid_until"; before valid_from.
#[test]
fn client_certificate_not_yet_valid_is_not_valid_at() {
    let sc = client_cert_window(NOW + 1, NOW + 3_600);
    assert_not_valid_at(
        expect_err(sc.on_init(sc.valid_init())),
        NOW + 1,
        NOW + 3_600,
    );
    // Control: valid_from == now (inclusive).
    let sc = client_cert_window(NOW, NOW + 3_600);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Failure behavior "Certificate outside valid_from..valid_until"; now == valid_until (exclusive).
#[test]
fn client_certificate_at_exactly_valid_until_is_not_valid_at() {
    let sc = client_cert_window(NOW - 3_600, NOW);
    assert_not_valid_at(expect_err(sc.on_init(sc.valid_init())), NOW - 3_600, NOW);
    // Control: valid_until == now + 1.
    let sc = client_cert_window(NOW - 3_600, NOW + 1);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Negative "Wrong-but-valid issuer key -> IssuerKeyMismatch, not BadSignature".
#[test]
fn client_certificate_from_wrong_but_valid_issuer_is_issuer_key_mismatch() {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(
        &sc.client,
        &sc.rogue_issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        CLIENT_UNTIL,
    );
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::IssuerKeyMismatch,
    );
    // Control: same subject and window, trusted issuer.
    sc.client_wire = signed_wire(
        &sc.client,
        &sc.issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        CLIENT_UNTIL,
    );
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Certificate validation ordering: issuer mismatch is reported before temporal failure.
#[test]
fn expired_client_certificate_from_wrong_issuer_is_issuer_key_mismatch() {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(&sc.client, &sc.rogue_issuer, &CLIENT_CAPS, NOW - 3_600, NOW);
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::IssuerKeyMismatch,
    );
    // Control: the same expired certificate from the trusted issuer is a temporal failure.
    sc.client_wire = signed_wire(&sc.client, &sc.issuer, &CLIENT_CAPS, NOW - 3_600, NOW);
    assert_not_valid_at(expect_err(sc.on_init(sc.valid_init())), NOW - 3_600, NOW);
}

// ADR-017 Failure behavior "Certificate subject mismatch"; Negative "Subject mismatch".
#[test]
fn client_certificate_subject_not_derived_from_its_key_is_subject_key_mismatch() {
    let mut sc = Scenario::new();
    let mut spec = sc.client_spec();
    spec.subject = sc.rogue_issuer.node_id(); // a real NodeId, not the key's
    sc.client_wire = hand_signed_wire(&spec, &sc.issuer);
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::SubjectKeyMismatch,
    );
    // Control: the same hand-signed path with the correct subject.
    sc.client_wire = hand_signed_wire(&sc.client_spec(), &sc.issuer);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Failure behavior "Certificate signature invalid -> PeerCertificateInvalid(BadSignature)".
#[test]
fn tampered_client_certificate_signature_is_bad_signature() {
    let mut sc = Scenario::new();
    let spec = sc.client_spec();
    let sig = issuer_signature(&spec, &sc.issuer);
    sc.client_wire = wire_form(&spec, ED25519, &flip_first_byte(sig.bytes.clone()));
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::BadSignature,
    );
    // Control: the untampered signature.
    sc.client_wire = wire_form(&spec, ED25519, &sig.bytes);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Certificate validation ordering: "No temporal error is ever reported in preference to a cryptographic failure".
#[test]
fn expired_client_certificate_with_bad_signature_is_bad_signature() {
    let mut sc = Scenario::new();
    let mut spec = sc.client_spec();
    spec.valid_from = NOW - 3_600;
    spec.valid_until = NOW;
    let sig = issuer_signature(&spec, &sc.issuer);
    sc.client_wire = wire_form(&spec, ED25519, &flip_first_byte(sig.bytes.clone()));
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::BadSignature,
    );
    // Control: the same expired certificate with a good signature is a temporal failure.
    sc.client_wire = wire_form(&spec, ED25519, &sig.bytes);
    assert_not_valid_at(expect_err(sc.on_init(sc.valid_init())), NOW - 3_600, NOW);
}

// ADR-017 Legacy: public_key is untagged (well-formedness checked in verify); Negative row on non-Ed25519 public_key.
#[test]
fn client_certificate_with_malformed_subject_key_is_malformed_subject_public_key() {
    let mut sc = Scenario::new();
    let mut spec = sc.client_spec();
    spec.public_key = vec![0x11; 31]; // not a well-formed Ed25519 key
    spec.subject = NodeId::from_public_key_bytes(&spec.public_key); // self-consistent
    sc.client_wire = hand_signed_wire(&spec, &sc.issuer);
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::MalformedSubjectPublicKey,
    );
    // Control: the same hand path with the real 32-byte key.
    sc.client_wire = hand_signed_wire(&sc.client_spec(), &sc.issuer);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Certificate validation ordering: lifetime cap re-enforced in verify. Bound and bound + 1.
#[test]
fn client_certificate_lifetime_one_second_over_cap_is_lifetime_exceeds_maximum() {
    let mut sc = Scenario::new();
    let mut spec = sc.client_spec();
    spec.valid_from = NOW - 100;
    spec.valid_until = NOW - 100 + MAX_CERT_LIFETIME_SECS + 1;
    sc.client_wire = hand_signed_wire(&spec, &sc.issuer);
    assert_cert_fault(
        expect_err(sc.on_init(sc.valid_init())),
        CertificateFault::LifetimeExceedsMaximum {
            valid_from: NOW - 100,
            valid_until: NOW - 100 + MAX_CERT_LIFETIME_SECS + 1,
        },
    );
    // Control at the bound: exactly MAX_CERT_LIFETIME_SECS.
    spec.valid_until = NOW - 100 + MAX_CERT_LIFETIME_SECS;
    sc.client_wire = hand_signed_wire(&spec, &sc.issuer);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Failure behavior "capabilities exceeding MAX_CERT_CAPABILITIES -> LimitExceeded"; Negative "Certificate with 65 capabilities".
#[test]
fn client_certificate_with_65_capabilities_is_limit_exceeded() {
    let caps = |n: u16| -> Vec<u16> { (0..n).map(|i| 0x0100 + i).collect() };
    let mut sc = Scenario::new();
    let mut spec = sc.client_spec();
    spec.capabilities = caps(65);
    sc.client_wire = hand_signed_wire(&spec, &sc.issuer);
    let err = expect_err(sc.on_init(sc.valid_init()));
    assert!(
        matches!(
            err,
            AuthError::LimitExceeded {
                declared: 65,
                max: 64
            }
        ),
        "expected LimitExceeded {{ declared: 65, max: 64 }}, got {err:?}"
    );
    // Control at the bound: 64 capabilities, otherwise identical.
    assert_eq!(MAX_CERT_CAPABILITIES, 64);
    spec.capabilities = caps(64);
    sc.client_wire = hand_signed_wire(&spec, &sc.issuer);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Normative parsing rules rule 2; Negative "Non-canonical certificate encoding". Overlong-varint fixture.
#[test]
fn non_canonical_client_certificate_encoding_is_malformed_certificate() {
    let mut sc = Scenario::new();
    let spec = sc.client_spec();
    let sig = issuer_signature(&spec, &sc.issuer);
    let mut fields = wire_fields(&spec, ED25519, &sig.bytes);
    // valid_from (field 3) as an overlong varint: same value, one extra
    // continuation byte. Postcard accepts it; only the re-encode check rejects.
    let last = fields[3].len() - 1;
    fields[3][last] |= 0x80;
    fields[3].push(0x00);
    sc.client_wire = fields.concat();
    let err = expect_err(sc.on_init(sc.valid_init()));
    assert!(
        matches!(
            err,
            AuthError::MalformedCertificate(mw_identity::Error::NonCanonicalEncoding)
        ),
        "expected MalformedCertificate(NonCanonicalEncoding), got {err:?}"
    );
    // Control: canonical encoding of the same certificate.
    sc.client_wire = wire_form(&spec, ED25519, &sig.bytes);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Normative parsing rules rule 1 (strict decode, reject trailing bytes).
#[test]
fn client_certificate_with_trailing_byte_is_malformed_certificate() {
    let mut sc = Scenario::new();
    let good = sc.client_wire.clone();
    let mut bad = good.clone();
    bad.push(0x00);
    sc.client_wire = bad;
    let err = expect_err(sc.on_init(sc.valid_init()));
    assert!(
        matches!(
            err,
            AuthError::MalformedCertificate(mw_identity::Error::Wire(
                mw_proto::Error::TrailingBytes { remaining: 1 }
            ))
        ),
        "expected MalformedCertificate(Wire(TrailingBytes {{ remaining: 1 }})), got {err:?}"
    );
    sc.client_wire = good;
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Descriptive capability codes: acted-upon codes (certificate signature algorithm) -> UnsupportedAlgorithm.
#[test]
fn unknown_client_certificate_signature_algorithm_code_is_unsupported_algorithm() {
    let mut sc = Scenario::new();
    let spec = sc.client_spec();
    let sig = issuer_signature(&spec, &sc.issuer);
    sc.client_wire = wire_form(&spec, UNKNOWN_CODE_LOW, &sig.bytes);
    assert_algorithm(
        expect_err(sc.on_init(sc.valid_init())),
        AlgorithmRejection::UnknownCode {
            field: AlgorithmField::CertificateSignature,
            code: UNKNOWN_CODE_LOW,
        },
    );
    // Control: Ed25519 code, same signature bytes.
    sc.client_wire = wire_form(&spec, ED25519, &sig.bytes);
    expect_sign(sc.on_init(sc.valid_init()));
}

// ---------------------------------------------------------------------------
// AUTH_CONFIRM: v1 signature-list rules and the client proof
// ---------------------------------------------------------------------------

// ADR-017 v1 signature-list rules, "Empty list"; Negative "Empty signature list".
#[test]
fn empty_confirm_signature_list_is_protocol_violation() {
    let sc = Scenario::new();
    assert_violation(
        expect_err(sc.on_confirm(sc.confirm_with(vec![]))),
        ViolationKind::EmptySignatureList,
    );
    // Control: exactly one valid signature.
    expect_server_authenticated(sc.on_confirm(sc.valid_confirm()));
}

// ADR-017 v1 signature-list rules, "More than one signature"; Negative "Two signatures".
#[test]
fn two_confirm_signatures_with_distinct_codes_is_protocol_violation() {
    let sc = Scenario::new();
    let proof = wire_sig(&sc.client_proof());
    let second = WireSignature {
        algorithm: ML_DSA_87,
        signature: bb(&[0x33; 64]),
    };
    assert_violation(
        expect_err(sc.on_confirm(sc.confirm_with(vec![proof.clone(), second]))),
        ViolationKind::MultipleSignatures { count: 2 },
    );
    // Control: the same list without the second entry.
    expect_server_authenticated(sc.on_confirm(sc.confirm_with(vec![proof])));
}

// ADR-017 v1 signature-list rules, "Duplicate algorithm codes"; Negative row of the same name.
#[test]
fn duplicate_confirm_signature_algorithm_codes_is_protocol_violation() {
    let sc = Scenario::new();
    let proof = wire_sig(&sc.client_proof());
    assert_violation(
        expect_err(sc.on_confirm(sc.confirm_with(vec![proof.clone(), proof.clone()]))),
        ViolationKind::DuplicateSignatureAlgorithm { code: ED25519 },
    );
    expect_server_authenticated(sc.on_confirm(sc.confirm_with(vec![proof])));
}

// ADR-017 v1 signature-list rules, "Unknown / unmapped algorithm code"; Negative "Unknown signature algorithm code".
#[test]
fn unknown_confirm_proof_algorithm_code_is_unsupported_algorithm() {
    let sc = Scenario::new();
    let mut proof = wire_sig(&sc.client_proof());
    proof.algorithm = UNKNOWN_CODE;
    assert_algorithm(
        expect_err(sc.on_confirm(sc.confirm_with(vec![proof]))),
        AlgorithmRejection::UnknownCode {
            field: AlgorithmField::ProofSignature,
            code: UNKNOWN_CODE,
        },
    );
    expect_server_authenticated(sc.on_confirm(sc.valid_confirm()));
}

// ADR-017 v1 validation rule 2; Negative "Signature algorithm ≠ auth_algorithm".
#[test]
fn confirm_proof_algorithm_other_than_auth_algorithm_is_unsupported_algorithm() {
    let sc = Scenario::new();
    let mut proof = wire_sig(&sc.client_proof());
    proof.algorithm = ML_DSA_87;
    assert_algorithm(
        expect_err(sc.on_confirm(sc.confirm_with(vec![proof]))),
        AlgorithmRejection::NotAuthAlgorithm {
            code: ML_DSA_87,
            auth_algorithm: ED25519,
        },
    );
    expect_server_authenticated(sc.on_confirm(sc.valid_confirm()));
}

// ADR-017 v1 signature-list rules, "Signature fails verification"; Negative "Tampered proof signature".
#[test]
fn tampered_confirm_proof_is_auth_proof_invalid() {
    let sc = Scenario::new();
    let proof = sc.client_proof();
    let tampered = WireSignature {
        algorithm: ED25519,
        signature: bb(&flip_first_byte(proof.bytes.clone())),
    };
    assert_auth_proof_invalid(expect_err(sc.on_confirm(sc.confirm_with(vec![tampered]))));
    expect_server_authenticated(sc.on_confirm(sc.confirm_with(vec![wire_sig(&proof)])));
}

// ADR-017 Authentication flow "Signing key": the client proof must be by the client certificate's key.
#[test]
fn confirm_proof_signed_by_key_other_than_client_certificate_key_is_auth_proof_invalid() {
    let sc = Scenario::new();
    let bytes = sc.transcript_bytes(AUTH_ROLE_CLIENT);
    // An outside key, and the server's own key (a real key in this session).
    for wrong_key in [&sc.rogue_issuer, &sc.server] {
        let wrong = Signer::sign(wrong_key, &bytes).unwrap();
        assert_auth_proof_invalid(expect_err(
            sc.on_confirm(sc.confirm_with(vec![wire_sig(&wrong)])),
        ));
    }
    // Control: same bytes, client key.
    let right = Signer::sign(&sc.client, &bytes).unwrap();
    expect_server_authenticated(sc.on_confirm(sc.confirm_with(vec![wire_sig(&right)])));
}

// ADR-017 Authentication flow "Mutual: identical field values"; Field rationale "both nonces" (freshness).
#[test]
fn confirm_proof_over_role_client_transcript_with_other_server_nonce_is_auth_proof_invalid() {
    let sc = Scenario::new();
    // Role Client, signed by the client key, every field as in this run
    // except server_nonce, which differs from the nonce this server sent.
    let mut other_nonce = sc.server_nonce.clone();
    other_nonce[0] ^= 0x01;
    let stale_bytes = AuthTranscriptV1::new(
        AUTH_TRANSCRIPT_DOMAIN_V1.to_vec(),
        AUTH_VERSION_V1,
        ED25519,
        AUTH_ROLE_CLIENT,
        sc.channel_binding.clone(),
        sc.client.node_id().to_string().into_bytes(),
        sc.server.node_id().to_string().into_bytes(),
        sc.client_nonce.clone(),
        other_nonce,
        sc.client_wire.clone(),
        sc.server_wire.clone(),
    )
    .unwrap()
    .to_signing_bytes()
    .unwrap();
    let stale = Signer::sign(&sc.client, &stale_bytes).unwrap();
    assert_auth_proof_invalid(expect_err(
        sc.on_confirm(sc.confirm_with(vec![wire_sig(&stale)])),
    ));
    // Control: the same construction with this run's server_nonce.
    let fresh_bytes = AuthTranscriptV1::new(
        AUTH_TRANSCRIPT_DOMAIN_V1.to_vec(),
        AUTH_VERSION_V1,
        ED25519,
        AUTH_ROLE_CLIENT,
        sc.channel_binding.clone(),
        sc.client.node_id().to_string().into_bytes(),
        sc.server.node_id().to_string().into_bytes(),
        sc.client_nonce.clone(),
        sc.server_nonce.clone(),
        sc.client_wire.clone(),
        sc.server_wire.clone(),
    )
    .unwrap()
    .to_signing_bytes()
    .unwrap();
    let fresh = Signer::sign(&sc.client, &fresh_bytes).unwrap();
    expect_server_authenticated(sc.on_confirm(sc.confirm_with(vec![wire_sig(&fresh)])));
}

// ---------------------------------------------------------------------------
// The server's own signature (local signature rows)
// ---------------------------------------------------------------------------

// ADR-017 v1 validation rule 2: the server's own proof algorithm must equal auth_algorithm.
#[test]
fn server_local_signature_with_algorithm_other_than_auth_algorithm_is_unsupported_algorithm() {
    let sc = Scenario::new();
    let (mut m, req) = sc.awaiting_signature();
    let good = sc.server_signs(&req);
    let relabeled = Signature {
        alg: AlgId::MlDsa87,
        bytes: good.bytes.clone(),
    };
    assert_algorithm(
        expect_err(m.handle(AuthInput::Signature(relabeled))),
        AlgorithmRejection::NotAuthAlgorithm {
            code: ML_DSA_87,
            auth_algorithm: ED25519,
        },
    );
    // Control: the same signature bytes tagged Ed25519 yield AUTH_RESPONSE.
    let (mut m, req2) = sc.awaiting_signature();
    assert_eq!(req2.signing_bytes, req.signing_bytes);
    expect_send_response(m.handle(AuthInput::Signature(good)));
}

// ADR-017 MAX_SIGNATURE_BYTES (128); Failure behavior "Any size or count bound exceeded". Bound + 1.
#[test]
fn server_local_signature_of_129_bytes_is_limit_exceeded() {
    let sc = Scenario::new();
    let (mut m, _) = sc.awaiting_signature();
    let err = expect_err(m.handle(AuthInput::Signature(Signature {
        alg: AlgId::Ed25519,
        bytes: vec![0x5A; MAX_SIGNATURE_BYTES + 1],
    })));
    assert!(
        matches!(
            err,
            AuthError::LimitExceeded {
                declared: 129,
                max: 128
            }
        ),
        "expected LimitExceeded {{ declared: 129, max: 128 }}, got {err:?}"
    );
}

// ADR-017 MAX_SIGNATURE_BYTES (128); bound edge: exactly 128 bytes is not a bound violation.
#[test]
fn server_local_signature_at_max_signature_bytes_is_not_limit_exceeded() {
    // The ADR does not say whether the machine checks its own signature
    // beyond the bound, so only the bound outcome is asserted.
    let sc = Scenario::new();
    let (mut m, _) = sc.awaiting_signature();
    let out = m.handle(AuthInput::Signature(Signature {
        alg: AlgId::Ed25519,
        bytes: vec![0x5A; MAX_SIGNATURE_BYTES],
    }));
    if let Err(AuthError::LimitExceeded { declared, max }) = out {
        panic!(
            "128-byte local signature reported LimitExceeded {{ declared: {declared}, max: {max} }}"
        );
    }
}

// ---------------------------------------------------------------------------
// Input order and terminal states
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Out-of-order message"; server awaiting AUTH_INIT.
#[test]
fn out_of_order_inputs_before_auth_init_are_unexpected_input() {
    let sc = Scenario::new();
    let (_, resp) = sc.awaiting_confirm();
    let cases: Vec<(AuthInput, InputKind)> = vec![
        (
            AuthInput::Message(AuthMessage::AuthConfirm(sc.valid_confirm())),
            InputKind::AuthConfirm,
        ),
        (
            AuthInput::Message(AuthMessage::AuthResponse(resp)),
            InputKind::AuthResponse,
        ),
        (
            AuthInput::Signature(sc.client_proof()),
            InputKind::Signature,
        ),
    ];
    for (input, kind) in cases {
        let mut m = sc.started();
        assert_violation(expect_err(m.handle(input)), unexpected(kind));
    }
    // Control: a fresh server accepts AUTH_INIT.
    expect_sign(sc.on_init(sc.valid_init()));
}

// ADR-017 Failure behavior "Out-of-order message"; server awaiting its own signature.
#[test]
fn messages_while_awaiting_server_signature_are_unexpected_input() {
    let sc = Scenario::new();
    let (_, resp) = sc.awaiting_confirm();
    let cases: Vec<(AuthInput, InputKind)> = vec![
        (
            AuthInput::Message(AuthMessage::AuthInit(sc.valid_init())),
            InputKind::AuthInit,
        ),
        (
            AuthInput::Message(AuthMessage::AuthConfirm(sc.valid_confirm())),
            InputKind::AuthConfirm,
        ),
        (
            AuthInput::Message(AuthMessage::AuthResponse(resp)),
            InputKind::AuthResponse,
        ),
    ];
    for (input, kind) in cases {
        let (mut m, _) = sc.awaiting_signature();
        assert_violation(expect_err(m.handle(input)), unexpected(kind));
    }
    // Control: in that state the signature is accepted.
    let (mut m, req) = sc.awaiting_signature();
    expect_send_response(m.handle(AuthInput::Signature(sc.server_signs(&req))));
}

// ADR-017 Failure behavior "Out-of-order message"; server awaiting AUTH_CONFIRM.
#[test]
fn inputs_other_than_auth_confirm_after_auth_response_are_unexpected_input() {
    let sc = Scenario::new();
    let (_, req) = sc.awaiting_signature();
    let (_, resp) = sc.awaiting_confirm();
    let cases: Vec<(AuthInput, InputKind)> = vec![
        (
            AuthInput::Message(AuthMessage::AuthInit(sc.valid_init())),
            InputKind::AuthInit,
        ),
        (
            AuthInput::Message(AuthMessage::AuthResponse(resp)),
            InputKind::AuthResponse,
        ),
        (
            AuthInput::Signature(sc.server_signs(&req)),
            InputKind::Signature,
        ),
    ];
    for (input, kind) in cases {
        let (mut m, _) = sc.awaiting_confirm();
        assert_violation(expect_err(m.handle(input)), unexpected(kind));
    }
    expect_server_authenticated(sc.on_confirm(sc.valid_confirm()));
}

// ADR-017 Failure behavior "message after completion".
#[test]
fn inputs_after_server_authenticated_are_unexpected_input() {
    let sc = Scenario::new();
    let (mut m, _) = sc.awaiting_confirm();
    expect_server_authenticated(m.handle(AuthInput::Message(AuthMessage::AuthConfirm(
        sc.valid_confirm(),
    ))));
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthConfirm(
            sc.valid_confirm(),
        )))),
        unexpected(InputKind::AuthConfirm),
    );
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthInit(sc.valid_init())))),
        unexpected(InputKind::AuthInit),
    );
    assert_violation(
        expect_err(m.handle(AuthInput::Signature(sc.client_proof()))),
        unexpected(InputKind::Signature),
    );
}

// ADR-017 Failure behavior "Fail closed ... no partial state"; INV-9. A rejected AUTH_INIT is terminal.
#[test]
fn valid_auth_init_after_rejected_auth_init_is_unexpected_input() {
    let sc = Scenario::new();
    let mut m = sc.started();
    let mut bad = sc.valid_init();
    bad.auth_version = 2;
    assert!(matches!(
        m.handle(AuthInput::Message(AuthMessage::AuthInit(bad))),
        Err(AuthError::UnsupportedVersion { received: 2 })
    ));
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthInit(sc.valid_init())))),
        unexpected(InputKind::AuthInit),
    );
}

// ADR-017 Failure behavior; INV-9. An out-of-order input before AUTH_INIT is terminal.
#[test]
fn valid_auth_init_after_out_of_order_input_is_unexpected_input() {
    let sc = Scenario::new();
    let mut m = sc.started();
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthConfirm(
            sc.valid_confirm(),
        )))),
        unexpected(InputKind::AuthConfirm),
    );
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthInit(sc.valid_init())))),
        unexpected(InputKind::AuthInit),
    );
}

// ADR-017 Failure behavior; INV-9. A rejected server signature is terminal.
#[test]
fn correct_server_signature_after_rejected_signature_is_unexpected_input() {
    let sc = Scenario::new();
    let (mut m, req) = sc.awaiting_signature();
    assert!(matches!(
        m.handle(AuthInput::Signature(Signature {
            alg: AlgId::Ed25519,
            bytes: vec![0; 129],
        })),
        Err(AuthError::LimitExceeded {
            declared: 129,
            max: 128
        })
    ));
    assert_violation(
        expect_err(m.handle(AuthInput::Signature(sc.server_signs(&req)))),
        unexpected(InputKind::Signature),
    );
}

// ADR-017 Failure behavior; INV-9; Transition points. A rejected AUTH_CONFIRM is terminal: no retry.
#[test]
fn valid_auth_confirm_after_rejected_auth_confirm_is_unexpected_input() {
    let sc = Scenario::new();
    let (mut m, _) = sc.awaiting_confirm();
    let tampered = WireSignature {
        algorithm: ED25519,
        signature: bb(&flip_first_byte(sc.client_proof().bytes)),
    };
    assert_auth_proof_invalid(expect_err(m.handle(AuthInput::Message(
        AuthMessage::AuthConfirm(sc.confirm_with(vec![tampered])),
    ))));
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthConfirm(
            sc.valid_confirm(),
        )))),
        unexpected(InputKind::AuthConfirm),
    );
}

// ---------------------------------------------------------------------------
// Full in-memory run: client machine <-> server machine
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Positive "Mutual authentication succeeds ... correct peer NodeId and capabilities"
// (machine level); Authentication flow; Transition points; Session validity.
#[test]
fn full_client_server_run_yields_matching_peer_node_ids_and_capability_sets() {
    let mut sc = Scenario::new();
    // Policy larger than both certificate terms, so session_valid_until must
    // come from the certificates: min(NOW+7200, NOW+5400) = SERVER_UNTIL.
    sc.policy = 10_000;

    // Each machine has its own keystore and only its own certificate; they
    // share the channel binding and the issuer public key.
    let (mut client, first) = match AuthMachine::start_client(sc.client_start()) {
        Ok(pair) => pair,
        Err(e) => panic!("start_client failed: {e:?}"),
    };
    let mut server = start_server_ok(sc.server_start());

    // M1: client -> server.
    let init = match first {
        AuthOutput::Send(AuthMessage::AuthInit(init)) => init,
        other => panic!("expected Send(AuthInit), got {other:?}"),
    };
    let server_req = expect_sign(server.handle(AuthInput::Message(AuthMessage::AuthInit(init))));
    assert_eq!(server_req.role, Role::Server);
    let server_sig = Signer::sign(&sc.server, server_req.signing_bytes.as_slice()).unwrap();

    // M2: server -> client.
    let resp = expect_send_response(server.handle(AuthInput::Signature(server_sig)));
    let client_req =
        expect_sign(client.handle(AuthInput::Message(AuthMessage::AuthResponse(resp))));
    assert_eq!(client_req.role, Role::Client);

    // "Mutual": both signatures cover identical field values, differing only
    // in role. The role byte sits at offset 19 (1 + 16 domain, version, algorithm).
    let mut swapped = client_req.signing_bytes.as_slice().to_vec();
    assert_eq!(swapped[19], 0x01);
    swapped[19] = 0x02;
    assert_eq!(swapped.as_slice(), server_req.signing_bytes.as_slice());

    let client_sig = Signer::sign(&sc.client, client_req.signing_bytes.as_slice()).unwrap();
    let (confirm, client_outcome) = match client.handle(AuthInput::Signature(client_sig)) {
        Ok(AuthOutput::Authenticated {
            final_message: Some(confirm),
            outcome,
        }) => (confirm, outcome),
        Ok(other) => panic!("expected client Authenticated with AUTH_CONFIRM, got {other:?}"),
        Err(e) => panic!("client failed: {e:?}"),
    };

    // M3: the client's final_message is exactly what the server consumes.
    let server_outcome = expect_server_authenticated(
        server.handle(AuthInput::Message(AuthMessage::AuthConfirm(confirm))),
    );

    assert_eq!(client_outcome.peer_node_id(), sc.server.node_id());
    assert_eq!(client_outcome.capability_codes(), &SERVER_CAPS);
    assert_eq!(server_outcome.peer_node_id(), sc.client.node_id());
    assert_eq!(server_outcome.capability_codes(), &CLIENT_CAPS);
    assert_eq!(client_outcome.authenticated_at(), NOW);
    assert_eq!(server_outcome.authenticated_at(), NOW);
    assert_eq!(client_outcome.session_valid_until(), SERVER_UNTIL);
    assert_eq!(server_outcome.session_valid_until(), SERVER_UNTIL);
}
