//! Client-path tests for `mw_session::machine::AuthMachine` (task T3, Slice 4c).
//!
//! Every expected value comes from ADR-017: "Authentication flow", "Transition
//! points", "`AuthTranscriptV1`" (field list, "Exact-length validation",
//! "NodeId representation"), "v1 signature-list rules", "Certificate
//! validation ordering", "Algorithm handling" / "v1 validation rules",
//! "Session validity and expiry", "Failure behavior", and the Testing
//! obligations Negative table. Certificates are real: signed by
//! `mw_identity::NodeCertificate::sign`, or hand-encoded from postcard first
//! principles (ADR-015) where `sign` refuses the field under attack. The
//! hand encoder is proven against `to_wire_bytes` by
//! `control_hand_encoded_certificate_matches_mw_identity_wire_bytes`.
//!
//! Every rejection is paired with a control that differs only in the attacked
//! field and reaches the next step (a `SignRequest`).
//!
//! # Negative rows NOT covered here, and why
//!
//! These rows are unreachable through the machine's public input types. They
//! are recorded, not faked:
//!
//! - "Signature algorithm ≠ certificate key algorithm" (`UnsupportedAlgorithm`,
//!   v1 validation rule 3). In v1 `auth_algorithm` is fixed to Ed25519 (rule 1)
//!   and the certificate key algorithm is implicitly Ed25519 ("Legacy:
//!   `NodeCertificate.public_key` is untagged"). Any proof code that differs
//!   from the key algorithm therefore differs from `auth_algorithm` first and
//!   is reported under rule 2 (`NotAuthAlgorithm`), which
//!   `proof_signature_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`
//!   covers.
//! - "Node id unparseable" and "Node id ≠ certificate subject"
//!   (`ProtocolViolation`). Node ids never travel on the wire; the machine
//!   takes both transcript node ids from certificate subjects (QUEUE Decisions
//!   in force, "T3 node ids"), so no input can make them unparseable or
//!   different from the subject.
//! - "Certificate exceeding `MAX_CERTIFICATE_WIRE_BYTES`" (`LimitExceeded`).
//!   `AuthResponse.server_certificate` is `BoundedBytes<2048>`, so a 2049-byte
//!   certificate cannot be constructed as machine input; the bound belongs to
//!   the driver's message decode. `certificate_over_wire_bound_is_not_constructible_as_machine_input`
//!   pins that fact.
//! - Exact-length 33 for `server_nonce`, `channel_binding`, and the local nonce.
//!   Those fields are `BoundedBytes<32>`, so 33 bytes cannot be constructed.
//!   `thirty_three_byte_nonce_is_not_constructible_as_machine_input` pins that;
//!   the 31-byte rows are covered below.
//! - Reflection, cross-session replay, MITM relay, role confusion, and
//!   unknown-key-share are T5 (adversarial matrix), not this file.

use mw_crypto::ed25519::PublicKey;
use mw_crypto::{AlgId, Signature, Signer, UnknownAlgorithmCode, Verifier};
use mw_identity::{CertificateFields, Keystore, MAX_CERT_LIFETIME_SECS, NodeCertificate, NodeId};
use mw_proto::{
    AUTH_ROLE_CLIENT, AUTH_ROLE_SERVER, AUTH_TRANSCRIPT_DOMAIN_V1, AuthConfirm, AuthInit,
    AuthResponse, AuthTranscriptV1, BoundedBytes, BoundedVec, MAX_CERT_CAPABILITIES,
    MAX_CERTIFICATE_WIRE_BYTES, MAX_SIGNATURE_BYTES, WireSignature,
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

// Server capabilities: one known code and one unknown, so the outcome must
// carry the raw, complete list (ADR-017 "Capability accessor discipline").
const SERVER_CAPS: [u16; 2] = [ED25519, UNKNOWN_CODE];
const CLIENT_CAPS: [u16; 1] = [ED25519];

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
// Scenario: one client run against one server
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

    fn server_spec(&self) -> Spec {
        spec_for(
            &self.server,
            &self.issuer,
            &SERVER_CAPS,
            SERVER_FROM,
            SERVER_UNTIL,
        )
    }

    fn auth_start(&self) -> AuthStart {
        AuthStart {
            local_certificate: LocalCertificate::from_wire_bytes(bb(&self.client_wire))
                .expect("local certificate decodes"),
            issuer_public_key: public_key(&self.issuer),
            channel_binding: bb(&self.channel_binding),
            local_nonce: bb(&self.client_nonce),
            now: self.now,
            policy_max_session_duration: self.policy,
        }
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

    /// The server's proof: role Server transcript, signed with the server key.
    fn server_proof(&self) -> Signature {
        Signer::sign(&self.server, &self.transcript_bytes(AUTH_ROLE_SERVER)).expect("server signs")
    }

    fn response_with(&self, sigs: Vec<WireSignature>) -> AuthResponse {
        AuthResponse {
            auth_version: AUTH_VERSION_V1,
            server_nonce: bb(&self.server_nonce),
            server_certificate: bb(&self.server_wire),
            signatures: BoundedVec::new(sigs).expect("fixture list within bound"),
        }
    }

    fn valid_response(&self) -> AuthResponse {
        self.response_with(vec![wire_sig(&self.server_proof())])
    }

    fn started(&self) -> AuthMachine {
        start_ok(self.auth_start()).0
    }

    fn respond(&self, response: AuthResponse) -> Result<AuthOutput, AuthError> {
        let mut m = self.started();
        m.handle(AuthInput::Message(AuthMessage::AuthResponse(response)))
    }

    /// A machine that has accepted the valid response and awaits the signature.
    fn awaiting_signature(&self) -> (AuthMachine, SignRequest) {
        let mut m = self.started();
        let out = m.handle(AuthInput::Message(AuthMessage::AuthResponse(
            self.valid_response(),
        )));
        (m, expect_sign(out))
    }

    fn run_to_outcome(&self) -> (Option<AuthConfirm>, AuthOutcome, Signature) {
        let (mut m, req) = self.awaiting_signature();
        let sig = Signer::sign(&self.client, req.signing_bytes.as_slice()).expect("client signs");
        match m.handle(AuthInput::Signature(sig.clone())) {
            Ok(AuthOutput::Authenticated {
                final_message,
                outcome,
            }) => (final_message, outcome, sig),
            Ok(other) => panic!("expected Authenticated, got {other:?}"),
            Err(e) => panic!("expected Authenticated, got error {e:?}"),
        }
    }
}

fn start_ok(start: AuthStart) -> (AuthMachine, AuthInit) {
    match AuthMachine::start_client(start) {
        Ok((m, AuthOutput::Send(AuthMessage::AuthInit(init)))) => (m, init),
        Ok((_, other)) => panic!("expected Send(AuthInit), got {other:?}"),
        Err(e) => panic!("expected start to succeed, got {e:?}"),
    }
}

fn start_err(start: AuthStart) -> AuthError {
    match AuthMachine::start_client(start) {
        Ok((_, out)) => panic!("expected start to fail, but it produced {out:?}"),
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
    let spec = sc.server_spec();
    let cert = signed_cert(
        &sc.server,
        &sc.issuer,
        &SERVER_CAPS,
        SERVER_FROM,
        SERVER_UNTIL,
    );
    // Signing form: the issuer's signature from `sign` verifies over it.
    public_key(&sc.issuer)
        .verify(&signing_form(&spec), &cert.signature)
        .expect("hand-encoded signing form is the form mw-identity signs");
    // Wire form: byte-identical to `to_wire_bytes`.
    assert_eq!(
        wire_form(&spec, cert.signature.alg.as_u16(), &cert.signature.bytes),
        cert.to_wire_bytes().expect("encodes")
    );
    // And a hand-signed wire certificate decodes and verifies.
    let hand = hand_signed_wire(&spec, &sc.issuer);
    NodeCertificate::from_wire_bytes(&hand)
        .expect("decodes")
        .verify(&public_key(&sc.issuer), NOW)
        .expect("verifies");
}

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------

// ADR-017 Authentication flow, M1 AUTH_INIT; Normative parsing rules rule 3.
#[test]
fn client_auth_init_carries_version_1_local_nonce_and_exact_local_certificate_octets() {
    let sc = Scenario::new();
    let (_, init) = start_ok(sc.auth_start());
    assert_eq!(
        init,
        AuthInit {
            auth_version: 1,
            client_nonce: bb(&sc.client_nonce),
            client_certificate: bb(&sc.client_wire),
        }
    );
}

// ADR-017 Authentication flow (What is signed, Mutual); AuthTranscriptV1; v1 validation rule 1.
#[test]
fn valid_response_yields_client_role_sign_request_over_independent_transcript() {
    let sc = Scenario::new();
    let req = expect_sign(sc.respond(sc.valid_response()));
    assert_eq!(
        req,
        SignRequest {
            role: Role::Client,
            algorithm: AlgId::Ed25519,
            signing_bytes: bb(&sc.transcript_bytes(AUTH_ROLE_CLIENT)),
        }
    );
}

// ADR-017 AuthTranscriptV1 field list and order; ADR-015 postcard. Byte fixture with control.
#[test]
fn client_signing_bytes_match_first_principles_postcard_layout() {
    let sc = Scenario::new();
    let req = expect_sign(sc.respond(sc.valid_response()));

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

    // Control: the layout reproduces mw-proto's encoding for the server role,
    // so the fixture format is right.
    assert_eq!(layout(0x02), sc.transcript_bytes(AUTH_ROLE_SERVER));
    // Obligation: the machine's client-role bytes are that layout with role 0x01.
    assert_eq!(req.signing_bytes.as_slice(), layout(0x01).as_slice());
}

// ADR-017 Transition points (client), Division of responsibility (AuthOutcome), Session validity.
#[test]
fn client_signature_yields_auth_confirm_and_verified_outcome() {
    let sc = Scenario::new();
    let (confirm, outcome, sig) = sc.run_to_outcome();

    assert_eq!(
        confirm,
        Some(AuthConfirm {
            signatures: BoundedVec::new(vec![WireSignature {
                algorithm: ED25519,
                signature: bb(&sig.bytes),
            }])
            .unwrap(),
        })
    );
    assert_eq!(outcome.peer_node_id(), sc.server.node_id());
    assert_eq!(outcome.capability_codes(), &SERVER_CAPS);
    assert_eq!(outcome.authenticated_at(), NOW);
    // min(CLIENT_UNTIL = NOW+7200, SERVER_UNTIL = NOW+5400, NOW + 3600)
    assert_eq!(outcome.session_valid_until(), NOW + POLICY);
    assert_eq!(
        outcome,
        AuthOutcome::new_unverified_for_tests(
            sc.server.node_id(),
            BoundedVec::new(SERVER_CAPS.to_vec()).unwrap(),
            NOW,
            NOW + POLICY,
        )
    );
}

// ---------------------------------------------------------------------------
// Session validity and expiry: each term as the minimum
// ---------------------------------------------------------------------------

fn session_valid_until_for(client_until: u64, server_until: u64, policy: u64) -> u64 {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(
        &sc.client,
        &sc.issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        client_until,
    );
    sc.server_wire = signed_wire(
        &sc.server,
        &sc.issuer,
        &SERVER_CAPS,
        SERVER_FROM,
        server_until,
    );
    sc.policy = policy;
    sc.run_to_outcome().1.session_valid_until()
}

// ADR-017 Session validity and expiry; term 1 (local valid_until) is the minimum.
#[test]
fn session_valid_until_is_local_certificate_valid_until_when_smallest() {
    assert_eq!(
        session_valid_until_for(NOW + 100, NOW + 200, 300),
        NOW + 100
    );
}

// ADR-017 Session validity and expiry; term 2 (peer valid_until) is the minimum.
#[test]
fn session_valid_until_is_peer_certificate_valid_until_when_smallest() {
    assert_eq!(
        session_valid_until_for(NOW + 200, NOW + 100, 300),
        NOW + 100
    );
}

// ADR-017 Session validity and expiry; term 3 (authenticated_at + policy) is the minimum.
#[test]
fn session_valid_until_is_now_plus_policy_when_smallest() {
    assert_eq!(
        session_valid_until_for(NOW + 200, NOW + 300, 100),
        NOW + 100
    );
}

// ADR-017 Session validity and expiry; QUEUE decision: never wrap at u64::MAX.
#[test]
fn session_valid_until_with_u64_max_policy_does_not_wrap() {
    // NOW + u64::MAX overflows. Wrapping would give NOW - 1, which is smaller
    // than both certificate terms and would wrongly win the min.
    assert_eq!(
        session_valid_until_for(NOW + 200, NOW + 300, u64::MAX),
        NOW + 200
    );
}

// ---------------------------------------------------------------------------
// v1 signature-list rules
// ---------------------------------------------------------------------------

// ADR-017 v1 signature-list rules, "Empty list"; Negative row "Empty signature list".
#[test]
fn empty_proof_signature_list_is_protocol_violation() {
    let sc = Scenario::new();
    let err = expect_err(sc.respond(sc.response_with(vec![])));
    assert_violation(err, ViolationKind::EmptySignatureList);
    // Control: exactly one valid signature.
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 v1 signature-list rules, "More than one signature"; Negative row "Two signatures".
#[test]
fn two_proof_signatures_with_distinct_codes_is_protocol_violation() {
    let sc = Scenario::new();
    let proof = wire_sig(&sc.server_proof());
    let second = WireSignature {
        algorithm: ML_DSA_87,
        signature: bb(&[0x33; 64]),
    };
    let err = expect_err(sc.respond(sc.response_with(vec![proof.clone(), second])));
    assert_violation(err, ViolationKind::MultipleSignatures { count: 2 });
    // Control: the same list without the second entry.
    expect_sign(sc.respond(sc.response_with(vec![proof])));
}

// ADR-017 v1 signature-list rules, "Duplicate algorithm codes"; Negative row of the same name.
#[test]
fn duplicate_proof_signature_algorithm_codes_is_protocol_violation() {
    let sc = Scenario::new();
    let proof = wire_sig(&sc.server_proof());
    let err = expect_err(sc.respond(sc.response_with(vec![proof.clone(), proof.clone()])));
    assert_violation(
        err,
        ViolationKind::DuplicateSignatureAlgorithm { code: ED25519 },
    );
    expect_sign(sc.respond(sc.response_with(vec![proof])));
}

// ADR-017 v1 signature-list rules, "Unknown / unmapped algorithm code"; Negative "Unknown signature algorithm code".
#[test]
fn unknown_proof_signature_algorithm_code_is_unsupported_algorithm() {
    let sc = Scenario::new();
    let mut proof = wire_sig(&sc.server_proof());
    proof.algorithm = UNKNOWN_CODE;
    let err = expect_err(sc.respond(sc.response_with(vec![proof])));
    assert_algorithm(
        err,
        AlgorithmRejection::UnknownCode {
            field: AlgorithmField::ProofSignature,
            code: UNKNOWN_CODE,
        },
    );
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 v1 validation rule 2; Negative row "Signature algorithm ≠ auth_algorithm".
#[test]
fn proof_signature_algorithm_other_than_auth_algorithm_is_unsupported_algorithm() {
    let sc = Scenario::new();
    let mut proof = wire_sig(&sc.server_proof());
    proof.algorithm = ML_DSA_87;
    let err = expect_err(sc.respond(sc.response_with(vec![proof])));
    assert_algorithm(
        err,
        AlgorithmRejection::NotAuthAlgorithm {
            code: ML_DSA_87,
            auth_algorithm: ED25519,
        },
    );
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 v1 signature-list rules, "Signature fails verification"; Negative "Tampered proof signature".
#[test]
fn tampered_proof_signature_is_auth_proof_invalid() {
    let sc = Scenario::new();
    let proof = sc.server_proof();
    let tampered = WireSignature {
        algorithm: ED25519,
        signature: bb(&flip_first_byte(proof.bytes.clone())),
    };
    let err = expect_err(sc.respond(sc.response_with(vec![tampered])));
    assert!(
        matches!(err, AuthError::AuthProofInvalid),
        "expected AuthProofInvalid, got {err:?}"
    );
    expect_sign(sc.respond(sc.response_with(vec![wire_sig(&proof)])));
}

// ADR-017 Authentication flow "Signing key": proof must be by the server certificate's key.
#[test]
fn proof_signed_by_key_other_than_server_certificate_key_is_auth_proof_invalid() {
    let sc = Scenario::new();
    let wrong = Signer::sign(&sc.rogue_issuer, &sc.transcript_bytes(AUTH_ROLE_SERVER)).unwrap();
    let err = expect_err(sc.respond(sc.response_with(vec![wire_sig(&wrong)])));
    assert!(
        matches!(err, AuthError::AuthProofInvalid),
        "expected AuthProofInvalid, got {err:?}"
    );
    expect_sign(sc.respond(sc.valid_response()));
}

// ---------------------------------------------------------------------------
// auth_version, exact lengths, nonce reuse
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Unsupported auth_version"; Relationship to WireVersion.major.
#[test]
fn unsupported_auth_version_in_response_is_unsupported_version() {
    let sc = Scenario::new();
    for v in [0u16, 2, u16::MAX] {
        let mut resp = sc.valid_response();
        resp.auth_version = v;
        let err = expect_err(sc.respond(resp));
        assert!(
            matches!(err, AuthError::UnsupportedVersion { received } if received == v),
            "auth_version {v}: expected UnsupportedVersion {{ received: {v} }}, got {err:?}"
        );
    }
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Exact-length validation (server_nonce 32); Negative "Exact-length field with 31 or 33 bytes".
#[test]
fn server_nonce_of_31_bytes_is_exact_length_violation() {
    let sc = Scenario::new();
    let mut resp = sc.valid_response();
    resp.server_nonce = bb(&sc.server_nonce[..31]);
    let err = expect_err(sc.respond(resp));
    assert_violation(
        err,
        ViolationKind::ExactLength {
            field: ExactLengthField::ServerNonce,
            expected: 32,
            actual: 31,
        },
    );
    // Control at the bound: 32 bytes.
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Exact-length validation (channel_binding 32); Negative "Exact-length field with 31 or 33 bytes".
#[test]
fn channel_binding_of_31_bytes_is_exact_length_violation_at_start() {
    let sc = Scenario::new();
    let mut start = sc.auth_start();
    start.channel_binding = bb(&sc.channel_binding[..31]);
    assert_violation(
        start_err(start),
        ViolationKind::ExactLength {
            field: ExactLengthField::ChannelBinding,
            expected: 32,
            actual: 31,
        },
    );
    start_ok(sc.auth_start());
}

// ADR-017 Exact-length validation (client_nonce 32); Negative "Exact-length field with 31 or 33 bytes".
#[test]
fn local_nonce_of_31_bytes_is_client_nonce_exact_length_violation_at_start() {
    let sc = Scenario::new();
    let mut start = sc.auth_start();
    start.local_nonce = bb(&sc.client_nonce[..31]);
    assert_violation(
        start_err(start),
        ViolationKind::ExactLength {
            field: ExactLengthField::ClientNonce,
            expected: 32,
            actual: 31,
        },
    );
    start_ok(sc.auth_start());
}

// ADR-017 Exact-length validation, 33-byte case: not constructible as machine input.
#[test]
fn thirty_three_byte_nonce_is_not_constructible_as_machine_input() {
    assert_eq!(
        BoundedBytes::<32>::new(vec![0u8; 33]),
        Err(mw_proto::Error::BoundExceeded {
            declared: 33,
            max: 32
        })
    );
    assert!(BoundedBytes::<32>::new(vec![0u8; 32]).is_ok_and(|b| b.len() == 32));
}

// ADR-017 Negative "Certificate exceeding MAX_CERTIFICATE_WIRE_BYTES": bound sits before the machine.
#[test]
fn certificate_over_wire_bound_is_not_constructible_as_machine_input() {
    assert_eq!(
        BoundedBytes::<MAX_CERTIFICATE_WIRE_BYTES>::new(vec![0u8; MAX_CERTIFICATE_WIRE_BYTES + 1]),
        Err(mw_proto::Error::BoundExceeded {
            declared: 2049,
            max: 2048
        })
    );
    assert!(
        BoundedBytes::<MAX_CERTIFICATE_WIRE_BYTES>::new(vec![0u8; 2048])
            .is_ok_and(|b| b.len() == 2048)
    );
}

// ADR-017 Failure behavior "nonce reuse"; Negative "Out-of-order message; nonce reuse".
#[test]
fn server_nonce_equal_to_client_nonce_is_nonce_reuse() {
    let mut sc = Scenario::new();
    sc.server_nonce = sc.client_nonce.clone();
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_violation(err, ViolationKind::NonceReuse);
    // Control: one byte different.
    let mut sc2 = Scenario::new();
    sc2.server_nonce = sc2.client_nonce.clone();
    sc2.server_nonce[31] ^= 0x01;
    expect_sign(sc2.respond(sc2.valid_response()));
}

// ---------------------------------------------------------------------------
// Peer certificate validation (ADR-017 Certificate validation ordering)
// ---------------------------------------------------------------------------

fn server_cert_window(from: u64, until: u64) -> Scenario {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(&sc.server, &sc.issuer, &SERVER_CAPS, from, until);
    sc
}

// ADR-017 Failure behavior "Certificate outside valid_from..valid_until"; Negative row of that name. Before valid_from.
#[test]
fn peer_certificate_not_yet_valid_is_not_valid_at() {
    let sc = server_cert_window(NOW + 1, NOW + 3_600);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert!(
        matches!(
            err,
            AuthError::PeerCertificateNotValidAt { now, valid_from, valid_until }
                if now == NOW && valid_from == NOW + 1 && valid_until == NOW + 3_600
        ),
        "got {err:?}"
    );
    // Control: valid_from == now (inclusive).
    let sc = server_cert_window(NOW, NOW + 3_600);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Failure behavior "Certificate outside valid_from..valid_until"; valid_until exclusive, now == valid_until.
#[test]
fn peer_certificate_at_exactly_valid_until_is_not_valid_at() {
    let sc = server_cert_window(NOW - 3_600, NOW);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert!(
        matches!(
            err,
            AuthError::PeerCertificateNotValidAt { now, valid_from, valid_until }
                if now == NOW && valid_from == NOW - 3_600 && valid_until == NOW
        ),
        "got {err:?}"
    );
    // Control: valid_until == now + 1.
    let sc = server_cert_window(NOW - 3_600, NOW + 1);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Negative "Wrong-but-valid issuer key -> IssuerKeyMismatch, not BadSignature".
#[test]
fn peer_certificate_from_wrong_but_valid_issuer_is_issuer_key_mismatch() {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(
        &sc.server,
        &sc.rogue_issuer,
        &SERVER_CAPS,
        SERVER_FROM,
        SERVER_UNTIL,
    );
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(err, CertificateFault::IssuerKeyMismatch);
    // Control: same subject and window, trusted issuer.
    let sc = Scenario::new();
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Certificate validation ordering: issuer mismatch is reported before temporal failure.
#[test]
fn expired_peer_certificate_from_wrong_issuer_is_issuer_key_mismatch() {
    let mut sc = Scenario::new();
    sc.server_wire = signed_wire(&sc.server, &sc.rogue_issuer, &SERVER_CAPS, NOW - 3_600, NOW);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(err, CertificateFault::IssuerKeyMismatch);
    // Control: the same expired certificate from the trusted issuer is a temporal failure.
    sc.server_wire = signed_wire(&sc.server, &sc.issuer, &SERVER_CAPS, NOW - 3_600, NOW);
    assert_not_valid_at(
        expect_err(sc.respond(sc.valid_response())),
        NOW - 3_600,
        NOW,
    );
}

// ADR-017 Failure behavior "Certificate subject mismatch"; Negative "Subject mismatch".
#[test]
fn peer_certificate_subject_not_derived_from_its_key_is_subject_key_mismatch() {
    let mut sc = Scenario::new();
    let mut spec = sc.server_spec();
    spec.subject = sc.rogue_issuer.node_id(); // a real NodeId, not the key's
    sc.server_wire = hand_signed_wire(&spec, &sc.issuer);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(err, CertificateFault::SubjectKeyMismatch);
    // Control: the same hand-signed path with the correct subject.
    sc.server_wire = hand_signed_wire(&sc.server_spec(), &sc.issuer);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Failure behavior "Certificate signature invalid -> PeerCertificateInvalid(BadSignature)".
#[test]
fn tampered_peer_certificate_signature_is_bad_signature() {
    let mut sc = Scenario::new();
    let spec = sc.server_spec();
    let sig = issuer_signature(&spec, &sc.issuer);
    sc.server_wire = wire_form(&spec, ED25519, &flip_first_byte(sig.bytes.clone()));
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(err, CertificateFault::BadSignature);
    // Control: the untampered signature.
    sc.server_wire = wire_form(&spec, ED25519, &sig.bytes);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Certificate validation ordering: "No temporal error is ever reported in preference to a cryptographic failure".
#[test]
fn expired_peer_certificate_with_bad_signature_is_bad_signature() {
    let mut sc = Scenario::new();
    let mut spec = sc.server_spec();
    spec.valid_from = NOW - 3_600;
    spec.valid_until = NOW;
    let sig = issuer_signature(&spec, &sc.issuer);
    sc.server_wire = wire_form(&spec, ED25519, &flip_first_byte(sig.bytes.clone()));
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(err, CertificateFault::BadSignature);
    // Control: the same expired certificate with a good signature is a temporal failure.
    sc.server_wire = wire_form(&spec, ED25519, &sig.bytes);
    assert_not_valid_at(
        expect_err(sc.respond(sc.valid_response())),
        NOW - 3_600,
        NOW,
    );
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

// ADR-017 Legacy: public_key is untagged (well-formedness checked in verify); Negative row on non-Ed25519 public_key.
#[test]
fn peer_certificate_with_malformed_subject_key_is_malformed_subject_public_key() {
    let mut sc = Scenario::new();
    let mut spec = sc.server_spec();
    spec.public_key = vec![0x11; 31]; // not a well-formed Ed25519 key
    spec.subject = NodeId::from_public_key_bytes(&spec.public_key); // self-consistent
    sc.server_wire = hand_signed_wire(&spec, &sc.issuer);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(err, CertificateFault::MalformedSubjectPublicKey);
    // Control: the same hand path with the real 32-byte key.
    sc.server_wire = hand_signed_wire(&sc.server_spec(), &sc.issuer);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Certificate validation ordering: lifetime cap re-enforced in verify. Bound and bound + 1.
#[test]
fn peer_certificate_lifetime_one_second_over_cap_is_lifetime_exceeds_maximum() {
    let mut sc = Scenario::new();
    let mut spec = sc.server_spec();
    spec.valid_from = NOW - 100;
    spec.valid_until = NOW - 100 + MAX_CERT_LIFETIME_SECS + 1;
    sc.server_wire = hand_signed_wire(&spec, &sc.issuer);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_cert_fault(
        err,
        CertificateFault::LifetimeExceedsMaximum {
            valid_from: NOW - 100,
            valid_until: NOW - 100 + MAX_CERT_LIFETIME_SECS + 1,
        },
    );
    // Control at the bound: exactly MAX_CERT_LIFETIME_SECS.
    spec.valid_until = NOW - 100 + MAX_CERT_LIFETIME_SECS;
    sc.server_wire = hand_signed_wire(&spec, &sc.issuer);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Failure behavior "capabilities exceeding MAX_CERT_CAPABILITIES -> LimitExceeded"; Negative "Certificate with 65 capabilities".
#[test]
fn peer_certificate_with_65_capabilities_is_limit_exceeded() {
    let caps = |n: u16| -> Vec<u16> { (0..n).map(|i| 0x0100 + i).collect() };
    let mut sc = Scenario::new();
    let mut spec = sc.server_spec();
    spec.capabilities = caps(65);
    sc.server_wire = hand_signed_wire(&spec, &sc.issuer);
    let err = expect_err(sc.respond(sc.valid_response()));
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
    sc.server_wire = hand_signed_wire(&spec, &sc.issuer);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Normative parsing rules rule 2; Negative "Non-canonical certificate encoding". Overlong-varint fixture.
#[test]
fn non_canonical_peer_certificate_encoding_is_malformed_certificate() {
    let mut sc = Scenario::new();
    let spec = sc.server_spec();
    let sig = issuer_signature(&spec, &sc.issuer);
    let mut fields = wire_fields(&spec, ED25519, &sig.bytes);
    // valid_from (field 3) as an overlong varint: same value, one extra
    // continuation byte. Postcard accepts it; only the re-encode check rejects.
    let last = fields[3].len() - 1;
    fields[3][last] |= 0x80;
    fields[3].push(0x00);
    sc.server_wire = fields.concat();
    let err = expect_err(sc.respond(sc.valid_response()));
    assert!(
        matches!(
            err,
            AuthError::MalformedCertificate(mw_identity::Error::NonCanonicalEncoding)
        ),
        "expected MalformedCertificate(NonCanonicalEncoding), got {err:?}"
    );
    // Control: canonical encoding of the same certificate.
    sc.server_wire = wire_form(&spec, ED25519, &sig.bytes);
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Normative parsing rules rule 1 (strict decode, reject trailing bytes).
#[test]
fn peer_certificate_with_trailing_byte_is_malformed_certificate() {
    let mut sc = Scenario::new();
    let good = sc.server_wire.clone();
    let mut bad = good.clone();
    bad.push(0x00);
    sc.server_wire = bad;
    let err = expect_err(sc.respond(sc.valid_response()));
    assert!(
        matches!(
            err,
            AuthError::MalformedCertificate(mw_identity::Error::Wire(
                mw_proto::Error::TrailingBytes { remaining: 1 }
            ))
        ),
        "expected MalformedCertificate(Wire(TrailingBytes {{ remaining: 1 }})), got {err:?}"
    );
    sc.server_wire = good;
    expect_sign(sc.respond(sc.valid_response()));
}

// ADR-017 Descriptive capability codes: acted-upon codes (certificate signature algorithm) -> UnsupportedAlgorithm.
#[test]
fn unknown_peer_certificate_signature_algorithm_code_is_unsupported_algorithm() {
    let mut sc = Scenario::new();
    let spec = sc.server_spec();
    let sig = issuer_signature(&spec, &sc.issuer);
    sc.server_wire = wire_form(&spec, UNKNOWN_CODE_LOW, &sig.bytes);
    let err = expect_err(sc.respond(sc.valid_response()));
    assert_algorithm(
        err,
        AlgorithmRejection::UnknownCode {
            field: AlgorithmField::CertificateSignature,
            code: UNKNOWN_CODE_LOW,
        },
    );
    // Control: Ed25519 code, same signature bytes.
    sc.server_wire = wire_form(&spec, ED25519, &sig.bytes);
    expect_sign(sc.respond(sc.valid_response()));
}

// ---------------------------------------------------------------------------
// Local certificate (QUEUE decisions "T3 local certificate", "T3 local certificate check")
// ---------------------------------------------------------------------------

// QUEUE "T3 local certificate check"; ADR-017 INV-9. Not-yet-valid local certificate; no AUTH_INIT.
#[test]
fn local_certificate_not_yet_valid_fails_start_with_local_certificate_invalid() {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(&sc.client, &sc.issuer, &CLIENT_CAPS, NOW + 1, NOW + 3_600);
    let err = start_err(sc.auth_start());
    assert!(
        matches!(
            err,
            AuthError::LocalCertificateInvalid(mw_identity::Error::NotYetValid { valid_from, now })
                if valid_from == NOW + 1 && now == NOW
        ),
        "got {err:?}"
    );
    sc.client_wire = signed_wire(&sc.client, &sc.issuer, &CLIENT_CAPS, NOW, NOW + 3_600);
    start_ok(sc.auth_start());
}

// QUEUE "T3 local certificate check". Local certificate at exactly valid_until; no AUTH_INIT.
#[test]
fn local_certificate_at_valid_until_fails_start_with_local_certificate_invalid() {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(&sc.client, &sc.issuer, &CLIENT_CAPS, NOW - 3_600, NOW);
    let err = start_err(sc.auth_start());
    assert!(
        matches!(
            err,
            AuthError::LocalCertificateInvalid(mw_identity::Error::Expired { valid_until, now })
                if valid_until == NOW && now == NOW
        ),
        "got {err:?}"
    );
    sc.client_wire = signed_wire(&sc.client, &sc.issuer, &CLIENT_CAPS, NOW - 3_600, NOW + 1);
    start_ok(sc.auth_start());
}

// QUEUE "T3 local certificate check". Local certificate from another issuer; no AUTH_INIT.
#[test]
fn local_certificate_from_wrong_issuer_fails_start_with_local_certificate_invalid() {
    let mut sc = Scenario::new();
    sc.client_wire = signed_wire(
        &sc.client,
        &sc.rogue_issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        CLIENT_UNTIL,
    );
    let err = start_err(sc.auth_start());
    assert!(
        matches!(
            err,
            AuthError::LocalCertificateInvalid(mw_identity::Error::IssuerKeyMismatch)
        ),
        "got {err:?}"
    );
    sc.client_wire = signed_wire(
        &sc.client,
        &sc.issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        CLIENT_UNTIL,
    );
    start_ok(sc.auth_start());
}

// QUEUE "T3 local certificate": decode failure is mw-identity's error, before any machine exists.
#[test]
fn non_canonical_local_certificate_is_rejected_by_local_certificate_constructor() {
    let sc = Scenario::new();
    let spec = spec_for(
        &sc.client,
        &sc.issuer,
        &CLIENT_CAPS,
        CLIENT_FROM,
        CLIENT_UNTIL,
    );
    let sig = issuer_signature(&spec, &sc.issuer);
    let mut fields = wire_fields(&spec, ED25519, &sig.bytes);
    let last = fields[3].len() - 1;
    fields[3][last] |= 0x80;
    fields[3].push(0x00);
    let err = LocalCertificate::from_wire_bytes(bb(&fields.concat())).expect_err("non-canonical");
    assert!(
        matches!(err, mw_identity::Error::NonCanonicalEncoding),
        "got {err:?}"
    );
    let ok = LocalCertificate::from_wire_bytes(bb(&wire_form(&spec, ED25519, &sig.bytes)))
        .expect("canonical decodes");
    assert_eq!(ok.subject(), sc.client.node_id());
    assert_eq!(ok.valid_until(), CLIENT_UNTIL);
}

// ---------------------------------------------------------------------------
// Local signature bound
// ---------------------------------------------------------------------------

// ADR-017 MAX_SIGNATURE_BYTES (128) applies to proof signatures; Failure behavior "Any size or count bound exceeded". Bound + 1.
#[test]
fn local_signature_of_129_bytes_is_limit_exceeded() {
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
fn local_signature_at_max_signature_bytes_is_not_limit_exceeded() {
    // The ADR does not say whether the machine checks its own signature
    // beyond the bound, so only the bound outcome is asserted here.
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

// ADR-017 v1 validation rule 2: the proof signature's algorithm must equal auth_algorithm (client's own proof).
#[test]
fn local_signature_with_algorithm_other_than_auth_algorithm_is_unsupported_algorithm() {
    let sc = Scenario::new();
    let (mut m, req) = sc.awaiting_signature();
    let good = Signer::sign(&sc.client, req.signing_bytes.as_slice()).expect("client signs");
    // Same bytes, only the algorithm tag changed to a known non-Ed25519 code.
    let relabeled = Signature {
        alg: AlgId::MlDsa87,
        bytes: good.bytes.clone(),
    };
    let err = expect_err(m.handle(AuthInput::Signature(relabeled)));
    assert_algorithm(
        err,
        AlgorithmRejection::NotAuthAlgorithm {
            code: ML_DSA_87,
            auth_algorithm: ED25519,
        },
    );
    // Control: the same signature tagged Ed25519 completes authentication.
    let (mut m, req) = sc.awaiting_signature();
    // Deterministic transcript: the second run asks to sign the same bytes.
    assert_eq!(
        req.signing_bytes.as_slice(),
        sc.transcript_bytes(AUTH_ROLE_CLIENT).as_slice()
    );
    match m.handle(AuthInput::Signature(good)) {
        Ok(AuthOutput::Authenticated {
            final_message: Some(_),
            ..
        }) => {}
        Ok(other) => panic!("expected Authenticated, got {other:?}"),
        Err(e) => panic!("expected Authenticated, got error {e:?}"),
    }
}

// ---------------------------------------------------------------------------
// Input order and terminal states
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Out-of-order message"; client awaiting AUTH_RESPONSE.
#[test]
fn out_of_order_inputs_before_response_are_unexpected_input() {
    let sc = Scenario::new();
    let (_, init) = start_ok(sc.auth_start());
    let cases: Vec<(AuthInput, InputKind)> = vec![
        (
            AuthInput::Signature(sc.server_proof()),
            InputKind::Signature,
        ),
        (
            AuthInput::Message(AuthMessage::AuthInit(init)),
            InputKind::AuthInit,
        ),
        (
            AuthInput::Message(AuthMessage::AuthConfirm(AuthConfirm {
                signatures: BoundedVec::new(vec![wire_sig(&sc.server_proof())]).unwrap(),
            })),
            InputKind::AuthConfirm,
        ),
    ];
    for (input, kind) in cases {
        let mut m = sc.started();
        assert_violation(expect_err(m.handle(input)), unexpected(kind));
    }
}

// ADR-017 Failure behavior "Out-of-order message"; client awaiting its own signature.
#[test]
fn second_response_while_awaiting_signature_is_unexpected_input() {
    let sc = Scenario::new();
    let (mut m, _) = sc.awaiting_signature();
    let err = expect_err(m.handle(AuthInput::Message(AuthMessage::AuthResponse(
        sc.valid_response(),
    ))));
    assert_violation(err, unexpected(InputKind::AuthResponse));
}

// ADR-017 Failure behavior "message after completion".
#[test]
fn inputs_after_authenticated_are_unexpected_input() {
    let sc = Scenario::new();
    let (mut m, req) = sc.awaiting_signature();
    let sig = Signer::sign(&sc.client, req.signing_bytes.as_slice()).unwrap();
    match m.handle(AuthInput::Signature(sig.clone())) {
        Ok(AuthOutput::Authenticated { .. }) => {}
        Ok(other) => panic!("expected Authenticated, got {other:?}"),
        Err(e) => panic!("expected Authenticated, got {e:?}"),
    }
    assert_violation(
        expect_err(m.handle(AuthInput::Signature(sig))),
        unexpected(InputKind::Signature),
    );
    assert_violation(
        expect_err(m.handle(AuthInput::Message(AuthMessage::AuthResponse(
            sc.valid_response(),
        )))),
        unexpected(InputKind::AuthResponse),
    );
}

// ADR-017 Failure behavior "Fail closed ... no partial state"; INV-9. A rejected response is terminal.
#[test]
fn valid_response_after_rejected_response_is_unexpected_input() {
    let sc = Scenario::new();
    let mut m = sc.started();
    let mut bad = sc.valid_response();
    bad.auth_version = 2;
    assert!(matches!(
        m.handle(AuthInput::Message(AuthMessage::AuthResponse(bad))),
        Err(AuthError::UnsupportedVersion { received: 2 })
    ));
    let err = expect_err(m.handle(AuthInput::Message(AuthMessage::AuthResponse(
        sc.valid_response(),
    ))));
    assert_violation(err, unexpected(InputKind::AuthResponse));
}

// ADR-017 Failure behavior; INV-9. An out-of-order input is terminal too.
#[test]
fn valid_response_after_out_of_order_input_is_unexpected_input() {
    let sc = Scenario::new();
    let mut m = sc.started();
    assert_violation(
        expect_err(m.handle(AuthInput::Signature(sc.server_proof()))),
        unexpected(InputKind::Signature),
    );
    let err = expect_err(m.handle(AuthInput::Message(AuthMessage::AuthResponse(
        sc.valid_response(),
    ))));
    assert_violation(err, unexpected(InputKind::AuthResponse));
}

// ADR-017 Failure behavior; INV-9. An oversized local signature is terminal; a correct one is then refused.
#[test]
fn correct_signature_after_rejected_signature_is_unexpected_input() {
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
    let sig = Signer::sign(&sc.client, req.signing_bytes.as_slice()).unwrap();
    assert_violation(
        expect_err(m.handle(AuthInput::Signature(sig))),
        unexpected(InputKind::Signature),
    );
}
