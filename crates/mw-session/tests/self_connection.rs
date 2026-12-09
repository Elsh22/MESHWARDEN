//! `SelfConnection` tests for `mw_session::machine::AuthMachine` (task T10,
//! Slice 5a).
//!
//! ADR-017 "Division of responsibility", machine bullet (Rev 7): the machine
//! rejects a peer whose certificate subject equals the local certificate
//! subject. ADR-017 "Failure behavior" row "Peer certificate subject equals
//! local certificate subject (Rev 7) | `SelfConnection`". Testing obligations,
//! Negative row "Peer certificate subject equals local subject (Rev 7) |
//! `SelfConnection`".
//!
//! Every attack is a real, validly issued certificate (same trusted issuer,
//! subject derived from its key, valid at `now`) with a correctly signed
//! proof, so the subject is the only thing wrong with it. Each attack has a
//! control that is built identically except that the peer certificate is for
//! a different subject key; the control reaches the next step (`Sign`).
//! Nonces are distinct in every case so nonce reuse cannot fire.
//!
//! Ordering against certificate verification. ops/loop/QUEUE.md T10
//! (maintainer-written) places the check "after peer certificate
//! verification", and ADR-017 "Division of responsibility" applies the
//! subject comparison to a verified peer certificate. So a same-subject peer
//! certificate that fails verification reports the verification failure
//! (`BadSignature`, `IssuerKeyMismatch`, `PeerCertificateNotValidAt`), not
//! `SelfConnection`. The "Ordering" tests below pin that on both roles. Each
//! has a control that differs only in the corrupted property and gives
//! `SelfConnection`.
//!
//! Not asserted: whether the client reports `SelfConnection` before it
//! verifies the server's proof (same-subject certificate plus a tampered
//! proof). Neither ADR-017 nor the QUEUE T10 text orders the subject check
//! against proof verification, so that question needs the maintainer. On the
//! server, the proof arrives in a later message (AUTH_CONFIRM), so the check
//! comes before the proof by protocol structure; the server tests above
//! reject at AUTH_INIT.

use mw_crypto::ed25519::PublicKey;
use mw_crypto::{Signature, Signer};
use mw_identity::{CertificateFields, Keystore, NodeCertificate};
use mw_proto::{
    AUTH_ROLE_SERVER, AUTH_TRANSCRIPT_DOMAIN_V1, AuthInit, AuthResponse, AuthTranscriptV1,
    BoundedBytes, BoundedVec, WireSignature,
};
use mw_session::machine::{
    AuthError, AuthInput, AuthMachine, AuthMessage, AuthOutput, AuthStart, CertificateFault,
    LocalCertificate, Role, SignRequest,
};

// Registry code, docs/spec/algorithm-registry.md "Registry".
const ED25519: u16 = 0x0001;
// ADR-017 AuthTranscriptV1: `auth_version` is 1.
const AUTH_VERSION_V1: u16 = 1;

const NOW: u64 = 1_800_000_000;
const POLICY: u64 = 3_600;

// The local certificate's window and capabilities.
const LOCAL_FROM: u64 = NOW - 3_600;
const LOCAL_UNTIL: u64 = NOW + 7_200;
const LOCAL_CAPS: [u16; 1] = [ED25519];

// A second, distinct certificate window and capability list.
const OTHER_FROM: u64 = NOW - 600;
const OTHER_UNTIL: u64 = NOW + 1_200;
const OTHER_CAPS: [u16; 2] = [ED25519, 0x0100];

const CLIENT_NONCE: [u8; 32] = [0xA1; 32];
const SERVER_NONCE: [u8; 32] = [0xB2; 32];

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn signed_wire(
    subject: &Keystore,
    issuer: &Keystore,
    caps: &[u16],
    from: u64,
    until: u64,
) -> Vec<u8> {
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

fn channel_binding() -> Vec<u8> {
    (0u8..32).collect()
}

fn start(local_wire: &[u8], issuer: &Keystore, local_nonce: &[u8]) -> AuthStart {
    AuthStart {
        local_certificate: LocalCertificate::from_wire_bytes(bb(local_wire))
            .expect("local certificate decodes"),
        issuer_public_key: public_key(issuer),
        channel_binding: bb(&channel_binding()),
        local_nonce: bb(local_nonce),
        now: NOW,
        policy_max_session_duration: POLICY,
    }
}

/// The server-role proof an honest holder of `server_key` would send, built
/// independently of the machine (ADR-017 `AuthTranscriptV1`).
fn server_proof(
    client_key: &Keystore,
    client_wire: &[u8],
    server_key: &Keystore,
    server_wire: &[u8],
) -> Signature {
    let bytes = AuthTranscriptV1::new(
        AUTH_TRANSCRIPT_DOMAIN_V1.to_vec(),
        AUTH_VERSION_V1,
        ED25519,
        AUTH_ROLE_SERVER,
        channel_binding(),
        client_key.node_id().to_string().into_bytes(),
        server_key.node_id().to_string().into_bytes(),
        CLIENT_NONCE.to_vec(),
        SERVER_NONCE.to_vec(),
        client_wire.to_vec(),
        server_wire.to_vec(),
    )
    .expect("fixture transcript is valid")
    .to_signing_bytes()
    .expect("fixture transcript encodes");
    Signer::sign(server_key, &bytes).expect("server key signs")
}

/// Client side: local certificate `local_wire` for `local`; the peer sends an
/// AUTH_RESPONSE carrying `peer_wire` and a valid proof by `peer`.
fn client_receives(
    issuer: &Keystore,
    local: &Keystore,
    local_wire: &[u8],
    peer: &Keystore,
    peer_wire: &[u8],
) -> Result<AuthOutput, AuthError> {
    let (mut m, out) =
        AuthMachine::start_client(start(local_wire, issuer, &CLIENT_NONCE)).expect("client starts");
    assert!(
        matches!(out, AuthOutput::Send(AuthMessage::AuthInit(_))),
        "expected Send(AuthInit), got {out:?}"
    );
    let proof = server_proof(local, local_wire, peer, peer_wire);
    let response = AuthResponse {
        auth_version: AUTH_VERSION_V1,
        server_nonce: bb(&SERVER_NONCE),
        server_certificate: bb(peer_wire),
        signatures: BoundedVec::new(vec![wire_sig(&proof)]).expect("one signature"),
    };
    m.handle(AuthInput::Message(AuthMessage::AuthResponse(response)))
}

/// Server side: local certificate `local_wire`; the peer sends an AUTH_INIT
/// carrying `peer_wire`.
fn server_receives(
    issuer: &Keystore,
    local_wire: &[u8],
    peer_wire: &[u8],
) -> Result<AuthOutput, AuthError> {
    let mut m =
        AuthMachine::start_server(start(local_wire, issuer, &SERVER_NONCE)).expect("server starts");
    let init = AuthInit {
        auth_version: AUTH_VERSION_V1,
        client_nonce: bb(&CLIENT_NONCE),
        client_certificate: bb(peer_wire),
    };
    m.handle(AuthInput::Message(AuthMessage::AuthInit(init)))
}

fn expect_sign(out: Result<AuthOutput, AuthError>, role: Role) -> SignRequest {
    match out {
        Ok(AuthOutput::Sign(req)) => {
            assert_eq!(req.role, role);
            req
        }
        Ok(other) => panic!("expected Sign, got {other:?}"),
        Err(e) => panic!("expected Sign, got error {e:?}"),
    }
}

fn assert_self_connection(out: Result<AuthOutput, AuthError>) {
    match out {
        Err(e) => assert!(
            matches!(e, AuthError::SelfConnection),
            "expected SelfConnection, got {e:?}"
        ),
        Ok(o) => panic!("expected SelfConnection, got {o:?}"),
    }
}

// ---------------------------------------------------------------------------
// Fixture controls
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior row SelfConnection; control: the self certificates are validly issued and verify at now.
#[test]
fn control_self_connection_fixtures_are_validly_issued_and_valid_at_now() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    for (caps, from, until) in [
        (&LOCAL_CAPS[..], LOCAL_FROM, LOCAL_UNTIL),
        (&OTHER_CAPS[..], OTHER_FROM, OTHER_UNTIL),
    ] {
        let wire = signed_wire(&local, &issuer, caps, from, until);
        let cert = NodeCertificate::from_wire_bytes(&wire).expect("decodes");
        cert.verify(&public_key(&issuer), NOW)
            .expect("verifies at NOW");
        assert_eq!(cert.subject, local.node_id());
    }
    // The distinct-certificate variant really is a different certificate.
    assert_ne!(
        signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL),
        signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL)
    );
    // Nonces are distinct, so nonce reuse cannot be what fires.
    assert_ne!(CLIENT_NONCE, SERVER_NONCE);
}

// ---------------------------------------------------------------------------
// Client role
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Peer certificate subject equals local certificate subject (Rev 7)"; Negative row "Peer certificate subject equals local subject". Client, identical certificate.
#[test]
fn client_peer_certificate_identical_to_local_certificate_is_self_connection() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let other = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    // Attack: the server presents the client's own certificate, proof signed by that key.
    let attack = client_receives(&issuer, &local, &local_wire, &local, &local_wire);
    assert_self_connection(attack);

    // Control: same caps and window, different subject key.
    let other_wire = signed_wire(&other, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let ok = client_receives(&issuer, &local, &local_wire, &other, &other_wire);
    expect_sign(ok, Role::Client);
}

// ADR-017 Failure behavior "Peer certificate subject equals local certificate subject (Rev 7)"; Negative row of that name. Client, distinct certificate, same subject key.
#[test]
fn client_peer_certificate_with_local_subject_but_different_window_and_caps_is_self_connection() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let other = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    // Attack: a second certificate for the client's subject key, distinct octets.
    let same_subject_wire = signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_ne!(same_subject_wire, local_wire);
    let attack = client_receives(&issuer, &local, &local_wire, &local, &same_subject_wire);
    assert_self_connection(attack);

    // Control: identical construction, different subject key.
    let other_wire = signed_wire(&other, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    let ok = client_receives(&issuer, &local, &local_wire, &other, &other_wire);
    expect_sign(ok, Role::Client);
}

// ---------------------------------------------------------------------------
// Server role
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Peer certificate subject equals local certificate subject (Rev 7)"; Negative row of that name. Server, identical certificate.
#[test]
fn server_peer_certificate_identical_to_local_certificate_is_self_connection() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let other = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    // Attack: the client presents the server's own certificate.
    let attack = server_receives(&issuer, &local_wire, &local_wire);
    assert_self_connection(attack);

    // Control: same caps and window, different subject key.
    let other_wire = signed_wire(&other, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let ok = server_receives(&issuer, &local_wire, &other_wire);
    expect_sign(ok, Role::Server);
}

// ADR-017 Failure behavior "Peer certificate subject equals local certificate subject (Rev 7)"; Negative row of that name. Server, distinct certificate, same subject key.
#[test]
fn server_peer_certificate_with_local_subject_but_different_window_and_caps_is_self_connection() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let other = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    let same_subject_wire = signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_ne!(same_subject_wire, local_wire);
    let attack = server_receives(&issuer, &local_wire, &same_subject_wire);
    assert_self_connection(attack);

    let other_wire = signed_wire(&other, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    let ok = server_receives(&issuer, &local_wire, &other_wire);
    expect_sign(ok, Role::Server);
}

// ---------------------------------------------------------------------------
// Fail closed
// ---------------------------------------------------------------------------

// ADR-017 INV-9 / Failure behavior "Fail closed": after SelfConnection the server machine accepts nothing further.
#[test]
fn server_input_after_self_connection_is_not_accepted() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let other = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let other_wire = signed_wire(&other, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    let mut m = AuthMachine::start_server(start(&local_wire, &issuer, &SERVER_NONCE))
        .expect("server starts");
    let init = |wire: &[u8]| AuthInit {
        auth_version: AUTH_VERSION_V1,
        client_nonce: bb(&CLIENT_NONCE),
        client_certificate: bb(wire),
    };
    assert_self_connection(m.handle(AuthInput::Message(AuthMessage::AuthInit(init(&local_wire)))));
    // The same honest AUTH_INIT that the control above accepts is now refused.
    let after = m.handle(AuthInput::Message(AuthMessage::AuthInit(init(&other_wire))));
    assert!(
        matches!(
            after,
            Err(AuthError::ProtocolViolation(
                mw_session::machine::ViolationKind::UnexpectedInput {
                    received: mw_session::machine::InputKind::AuthInit
                }
            ))
        ),
        "expected ProtocolViolation(UnexpectedInput {{ received: AuthInit }}), got {after:?}"
    );
}

// ---------------------------------------------------------------------------
// Ordering: certificate verification precedes the subject comparison
// (QUEUE T10 "after peer certificate verification"; ADR-017 Division of
// responsibility machine bullet; Certificate validation ordering)
// ---------------------------------------------------------------------------

/// A certificate for `subject` signed by `issuer`, with the first byte of
/// the issuer signature flipped. All other fields are unchanged.
fn corrupted_signature_wire(
    subject: &Keystore,
    issuer: &Keystore,
    caps: &[u16],
    from: u64,
    until: u64,
) -> Vec<u8> {
    let mut cert = NodeCertificate::sign(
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
    .expect("fixture certificate signs");
    cert.signature.bytes[0] ^= 0x01;
    cert.to_wire_bytes()
        .expect("corrupted certificate still encodes")
}

/// Client: the peer certificate is `peer_wire` for the local subject, with a
/// correctly signed proof by the local key over it.
fn client_receives_self(
    issuer: &Keystore,
    local: &Keystore,
    local_wire: &[u8],
    peer_wire: &[u8],
) -> Result<AuthOutput, AuthError> {
    client_receives(issuer, local, local_wire, local, peer_wire)
}

fn assert_cert_fault(out: Result<AuthOutput, AuthError>, expected: CertificateFault) {
    match out {
        Err(AuthError::PeerCertificateInvalid(f)) => assert_eq!(f, expected),
        Err(other) => panic!("expected PeerCertificateInvalid({expected:?}), got {other:?}"),
        Ok(o) => panic!("expected PeerCertificateInvalid({expected:?}), got {o:?}"),
    }
}

fn assert_not_valid_at(out: Result<AuthOutput, AuthError>, from: u64, until: u64) {
    match out {
        Err(e) => assert!(
            matches!(
                e,
                AuthError::PeerCertificateNotValidAt { now, valid_from, valid_until }
                    if now == NOW && valid_from == from && valid_until == until
            ),
            "expected PeerCertificateNotValidAt {{ now: {NOW}, valid_from: {from}, \
             valid_until: {until} }}, got {e:?}"
        ),
        Ok(o) => panic!("expected PeerCertificateNotValidAt, got {o:?}"),
    }
}

// Expired at NOW: valid_until is exclusive, so valid_until == NOW is expired.
const EXPIRED_FROM: u64 = NOW - 3_600;
const EXPIRED_UNTIL: u64 = NOW;
// Not yet valid at NOW.
const FUTURE_FROM: u64 = NOW + 1;
const FUTURE_UNTIL: u64 = NOW + 3_600;

// Fixture control: the corrupted certificate decodes, keeps the local subject, and fails only the signature.
#[test]
fn control_corrupted_signature_fixture_fails_verify_with_bad_signature() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let wire = corrupted_signature_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let cert = NodeCertificate::from_wire_bytes(&wire).expect("decodes");
    assert_eq!(cert.subject, local.node_id());
    let err = cert
        .verify(&public_key(&issuer), NOW)
        .expect_err("corrupted signature must not verify");
    assert!(
        matches!(err, mw_identity::Error::BadSignature(_)),
        "expected BadSignature, got {err:?}"
    );
    // The uncorrupted original differs and verifies.
    let good = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    assert_ne!(wire, good);
    NodeCertificate::from_wire_bytes(&good)
        .expect("decodes")
        .verify(&public_key(&issuer), NOW)
        .expect("verifies");
}

// ADR-017 Failure behavior "Certificate signature invalid -> PeerCertificateInvalid(BadSignature)"; QUEUE T10 "after peer certificate verification". Server.
#[test]
fn server_same_subject_certificate_with_bad_issuer_signature_is_bad_signature_not_self_connection()
{
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let bad = corrupted_signature_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_cert_fault(
        server_receives(&issuer, &local_wire, &bad),
        CertificateFault::BadSignature,
    );
    // Control: the same certificate, uncorrupted.
    let good = signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_self_connection(server_receives(&issuer, &local_wire, &good));
}

// ADR-017 Failure behavior "Certificate signature invalid -> PeerCertificateInvalid(BadSignature)"; QUEUE T10 "after peer certificate verification". Client.
#[test]
fn client_same_subject_certificate_with_bad_issuer_signature_is_bad_signature_not_self_connection()
{
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let bad = corrupted_signature_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_cert_fault(
        client_receives_self(&issuer, &local, &local_wire, &bad),
        CertificateFault::BadSignature,
    );
    let good = signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_self_connection(client_receives_self(&issuer, &local, &local_wire, &good));
}

// ADR-017 Negative "Wrong-but-valid issuer key -> IssuerKeyMismatch"; QUEUE T10 "after peer certificate verification". Server.
#[test]
fn server_same_subject_certificate_from_wrong_issuer_is_issuer_key_mismatch_not_self_connection() {
    let issuer = Keystore::generate();
    let rogue = Keystore::generate();
    let local = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let bad = signed_wire(&local, &rogue, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_cert_fault(
        server_receives(&issuer, &local_wire, &bad),
        CertificateFault::IssuerKeyMismatch,
    );
    // Control: the same certificate from the trusted issuer.
    let good = signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_self_connection(server_receives(&issuer, &local_wire, &good));
}

// ADR-017 Negative "Wrong-but-valid issuer key -> IssuerKeyMismatch"; QUEUE T10 "after peer certificate verification". Client.
#[test]
fn client_same_subject_certificate_from_wrong_issuer_is_issuer_key_mismatch_not_self_connection() {
    let issuer = Keystore::generate();
    let rogue = Keystore::generate();
    let local = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);
    let bad = signed_wire(&local, &rogue, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_cert_fault(
        client_receives_self(&issuer, &local, &local_wire, &bad),
        CertificateFault::IssuerKeyMismatch,
    );
    let good = signed_wire(&local, &issuer, &OTHER_CAPS, OTHER_FROM, OTHER_UNTIL);
    assert_self_connection(client_receives_self(&issuer, &local, &local_wire, &good));
}

// ADR-017 Failure behavior "Certificate outside valid_from..valid_until -> PeerCertificateNotValidAt"; QUEUE T10 "after peer certificate verification". Server, expired and not yet valid.
#[test]
fn server_same_subject_certificate_not_valid_at_now_is_not_valid_at_not_self_connection() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    let expired = signed_wire(&local, &issuer, &OTHER_CAPS, EXPIRED_FROM, EXPIRED_UNTIL);
    assert_not_valid_at(
        server_receives(&issuer, &local_wire, &expired),
        EXPIRED_FROM,
        EXPIRED_UNTIL,
    );
    let future = signed_wire(&local, &issuer, &OTHER_CAPS, FUTURE_FROM, FUTURE_UNTIL);
    assert_not_valid_at(
        server_receives(&issuer, &local_wire, &future),
        FUTURE_FROM,
        FUTURE_UNTIL,
    );
    // Controls at the edges: valid_until == NOW + 1 and valid_from == NOW are valid at NOW.
    let edge_until = signed_wire(
        &local,
        &issuer,
        &OTHER_CAPS,
        EXPIRED_FROM,
        EXPIRED_UNTIL + 1,
    );
    assert_self_connection(server_receives(&issuer, &local_wire, &edge_until));
    let edge_from = signed_wire(&local, &issuer, &OTHER_CAPS, FUTURE_FROM - 1, FUTURE_UNTIL);
    assert_self_connection(server_receives(&issuer, &local_wire, &edge_from));
}

// ADR-017 Failure behavior "Certificate outside valid_from..valid_until -> PeerCertificateNotValidAt"; QUEUE T10 "after peer certificate verification". Client, expired and not yet valid.
#[test]
fn client_same_subject_certificate_not_valid_at_now_is_not_valid_at_not_self_connection() {
    let issuer = Keystore::generate();
    let local = Keystore::generate();
    let local_wire = signed_wire(&local, &issuer, &LOCAL_CAPS, LOCAL_FROM, LOCAL_UNTIL);

    let expired = signed_wire(&local, &issuer, &OTHER_CAPS, EXPIRED_FROM, EXPIRED_UNTIL);
    assert_not_valid_at(
        client_receives_self(&issuer, &local, &local_wire, &expired),
        EXPIRED_FROM,
        EXPIRED_UNTIL,
    );
    let future = signed_wire(&local, &issuer, &OTHER_CAPS, FUTURE_FROM, FUTURE_UNTIL);
    assert_not_valid_at(
        client_receives_self(&issuer, &local, &local_wire, &future),
        FUTURE_FROM,
        FUTURE_UNTIL,
    );
    let edge_until = signed_wire(
        &local,
        &issuer,
        &OTHER_CAPS,
        EXPIRED_FROM,
        EXPIRED_UNTIL + 1,
    );
    assert_self_connection(client_receives_self(
        &issuer,
        &local,
        &local_wire,
        &edge_until,
    ));
    let edge_from = signed_wire(&local, &issuer, &OTHER_CAPS, FUTURE_FROM - 1, FUTURE_UNTIL);
    assert_self_connection(client_receives_self(
        &issuer,
        &local,
        &local_wire,
        &edge_from,
    ));
}
