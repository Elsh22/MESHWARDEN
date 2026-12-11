//! `AuthenticatedSession` tests (task T13, Slice 5d).
//!
//! Sources: ADR-017 INV-5, INV-12, "Application frames after `AUTH_CONFIRM`"
//! (server obligations 1 to 4), "`Hello` in v1 sessions", "Session validity
//! and expiry", "Enforcement without an ambient clock", "What this
//! guarantees", "Failure behavior"; `ops/loop/QUEUE.md` "Decisions in force"
//! (T13 option C, post-authentication frame bound).
//!
//! Every test runs real TLS 1.3 over `tokio::io::duplex` with real mesh
//! certificates. The peer of the driver under test is hand-rolled (its own
//! `AuthMachine`, real channel binding, frames written by hand), so the test
//! controls exactly which bytes are on the wire and when.
//!
//! All tests run on tokio paused time. Every `recv_frame` is wrapped in a
//! virtual-time timeout, so a session that waits for bytes that never come
//! (for example a payload after a header it should have judged alone) fails
//! the test instead of hanging. No test sleeps in real time.
//!
//! INV-5 ("No public constructor") is structural: `AuthenticatedSession` has
//! private fields and only a `pub(super)` constructor, so no code in this
//! file could build one without the driver. Every session below comes from
//! `authenticate_client` or `authenticate_server`. A compile-fail check would
//! need trybuild, which is not a dependency.

use core::convert::Infallible;
use core::time::Duration;

use mw_crypto::Signer;
use mw_crypto::ed25519::PublicKey;
use mw_identity::{CertificateFields, Keystore, NodeCertificate};
use mw_proto::{
    AuthConfirm, AuthInit, AuthResponse, BoundedBytes, BoundedVec, Frame, Hello, MAX_PAYLOAD_LEN,
    MessageType, WireSignature, WireVersion,
};
use mw_session::driver::{
    AuthenticatedSession, DriverConfig, DriverError, SessionError, authenticate_client,
    authenticate_server,
};
use mw_session::machine::{
    AuthError, AuthInput, AuthMachine, AuthMessage, AuthOutcome, AuthOutput, AuthStart,
    LocalCertificate,
};
use mw_transport::{HardenedServerConfig, accept, client_config, connect};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

// Registry codes, docs/spec/algorithm-registry.md "Registry".
const ED25519: u16 = 0x0001;

// docs/spec/wire-registry.md "Assignments".
const CODE_INVALID: u16 = 0x0000;
const CODE_HELLO: u16 = 0x0001;
const CODE_AUTH_INIT: u16 = 0x0002;
const CODE_AUTH_RESPONSE: u16 = 0x0003;
const CODE_AUTH_CONFIRM: u16 = 0x0004;
const CODE_NEXT_UNASSIGNED: u16 = 0x0005;
const CODE_LAST: u16 = 0xFFFF;

const NOW: u64 = 1_800_000_000;
const POLICY: u64 = 3_600;
const TIMEOUT: Duration = Duration::from_secs(10);

const FROM: u64 = NOW - 3_600;
const UNTIL: u64 = NOW + 7_200;
const CLIENT_CAPS: [u16; 1] = [ED25519];
const SERVER_CAPS: [u16; 2] = [ED25519, 0x0100];

/// ADR-017 "Session validity and expiry" for the default fixture:
/// min(UNTIL, UNTIL, NOW + POLICY) = NOW + POLICY.
const SVU: u64 = NOW + POLICY;

const RAW_CLIENT_NONCE: [u8; 32] = [0xA1; 32];
const RAW_SERVER_NONCE: [u8; 32] = [0xB2; 32];

/// Virtual-time bound on any single session call that should not wait.
const WAIT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Fixtures: certificates and configuration
// ---------------------------------------------------------------------------

struct Node {
    ks: Keystore,
    wire: Vec<u8>,
}

struct Mesh {
    issuer: Keystore,
    client: Node,
    server: Node,
}

fn node_until(issuer: &Keystore, caps: &[u16], until: u64) -> Node {
    let ks = Keystore::generate();
    let wire = NodeCertificate::sign(
        CertificateFields {
            subject: ks.node_id(),
            public_key: ks.public_key_bytes(),
            capabilities: caps.to_vec(),
            valid_from: FROM,
            valid_until: until,
            issuer: issuer.node_id(),
        },
        issuer,
    )
    .expect("fixture certificate signs")
    .to_wire_bytes()
    .expect("fixture certificate encodes");
    Node { ks, wire }
}

fn mesh_with_client_until(client_until: u64) -> Mesh {
    let issuer = Keystore::generate();
    let client = node_until(&issuer, &CLIENT_CAPS, client_until);
    let server = node_until(&issuer, &SERVER_CAPS, UNTIL);
    Mesh {
        issuer,
        client,
        server,
    }
}

fn mesh() -> Mesh {
    mesh_with_client_until(UNTIL)
}

fn public_key(ks: &Keystore) -> PublicKey {
    PublicKey::from_bytes(&ks.public_key_bytes()).expect("keystore key is valid")
}

fn bb<const N: usize>(v: &[u8]) -> BoundedBytes<N> {
    BoundedBytes::<N>::from_slice(v).expect("fixture within bound")
}

fn local_cert(wire: &[u8]) -> LocalCertificate {
    LocalCertificate::from_wire_bytes(bb(wire)).expect("local certificate decodes")
}

fn config<'k>(n: &'k Node, issuer: &Keystore) -> DriverConfig<'k> {
    DriverConfig {
        keystore: &n.ks,
        local_certificate: local_cert(&n.wire),
        issuer_public_key: public_key(issuer),
        policy_max_session_duration: POLICY,
        handshake_timeout: TIMEOUT,
    }
}

fn tls_parts() -> (DuplexStream, DuplexStream, HardenedServerConfig) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (cert, key) = mw_transport::devcert::generate().expect("throwaway cert generates");
    let server_cfg = mw_transport::server_config(cert, key).expect("server config builds");
    (client_io, server_io, server_cfg)
}

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").expect("valid name")
}

// ---------------------------------------------------------------------------
// Fixtures: framing
// ---------------------------------------------------------------------------

/// `u16 version_major`, `u16 message_code`, `u32 payload_len`, big-endian.
/// Pinned by `control_hand_built_frames_match_frame_encode_and_literals`.
fn header(version: u16, code: u16, len: u32) -> [u8; 8] {
    let v = version.to_be_bytes();
    let c = code.to_be_bytes();
    let l = len.to_be_bytes();
    [v[0], v[1], c[0], c[1], l[0], l[1], l[2], l[3]]
}

fn frame(code: u16, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("fixture payload fits u32");
    let mut out = header(1, code, len).to_vec();
    out.extend_from_slice(payload);
    out
}

fn hello_payload() -> Vec<u8> {
    Hello::new(vec![ED25519])
        .expect("hello builds")
        .to_bytes()
        .expect("hello encodes")
}

fn max_payload_u32() -> u32 {
    u32::try_from(MAX_PAYLOAD_LEN).expect("MAX_PAYLOAD_LEN fits u32")
}

async fn send<S: AsyncWrite + Unpin>(s: &mut S, bytes: &[u8]) {
    s.write_all(bytes).await.expect("raw peer write");
    s.flush().await.expect("raw peer flush");
}

async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> ([u8; 8], Vec<u8>) {
    let mut h = [0u8; 8];
    s.read_exact(&mut h).await.expect("raw peer reads header");
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    assert!(len <= 64 * 1024, "peer declared {len} bytes");
    let mut p = vec![0u8; len];
    s.read_exact(&mut p).await.expect("raw peer reads payload");
    (h, p)
}

#[track_caller]
fn expect_code(h: &[u8; 8], code: u16) {
    assert_eq!(&h[0..4], &header(1, code, 0)[0..4], "header {h:02x?}");
}

/// The peer sees the connection closed and receives no byte (ADR-017
/// "Failure behavior": fail closed, no error information on the wire).
async fn assert_closed<S: AsyncRead + Unpin>(s: &mut S) {
    let mut buf = [0u8; 64];
    match s.read(&mut buf).await {
        Ok(0) => {}
        Ok(n) => panic!(
            "peer received {n} bytes, expected closure with nothing sent: {:02x?}",
            &buf[..n]
        ),
        Err(e) => assert_eq!(
            e.kind(),
            std::io::ErrorKind::UnexpectedEof,
            "expected EOF, got {e:?}"
        ),
    }
}

// ---------------------------------------------------------------------------
// Fixtures: hand-rolled peers
// ---------------------------------------------------------------------------

fn start(n: &Node, issuer: &Keystore, binding: BoundedBytes<32>, nonce: &[u8]) -> AuthStart {
    AuthStart {
        local_certificate: local_cert(&n.wire),
        issuer_public_key: public_key(issuer),
        channel_binding: binding,
        local_nonce: bb(nonce),
        now: NOW,
        policy_max_session_duration: POLICY,
    }
}

fn sign(ks: &Keystore, out: Result<AuthOutput, AuthError>) -> AuthInput {
    match out {
        Ok(AuthOutput::Sign(req)) => AuthInput::Signature(
            Signer::sign(ks, req.signing_bytes.as_slice()).expect("raw peer signs"),
        ),
        other => panic!("expected Sign, got {other:?}"),
    }
}

/// How the raw client writes its AUTH_CONFIRM.
#[derive(Clone, Copy)]
enum Confirm {
    Honest,
    /// One bit of the proof signature flipped: ADR-017 "Failure behavior"
    /// "Proof signature invalid -> AuthProofInvalid".
    BadSignature,
}

fn tamper(c: &AuthConfirm) -> AuthConfirm {
    let s = &c.signatures.as_slice()[0];
    let mut sig = s.signature.as_slice().to_vec();
    sig[0] ^= 0x01;
    let out = AuthConfirm {
        signatures: BoundedVec::new(vec![WireSignature {
            algorithm: s.algorithm,
            signature: bb(&sig),
        }])
        .expect("one signature"),
    };
    assert_ne!(&out, c, "tampering changed the message");
    out
}

/// Driver server against a raw client. The raw client runs an honest flow,
/// and in ONE write sends its AUTH_CONFIRM (honest or tampered) followed by
/// `trailing`. Returns the driver result and the raw client's TLS stream.
async fn server_session(
    m: &Mesh,
    confirm: Confirm,
    trailing: Vec<u8>,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    impl AsyncRead + AsyncWrite + Unpin,
) {
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.server, &m.issuer);
    let peer = async move {
        let mut s = connect(client_config(), localhost(), client_io)
            .await
            .expect("raw client TLS handshake completes");
        let binding = s
            .channel_binding()
            .expect("client exporter available")
            .into_bounded_bytes();
        let (mut cm, out) =
            AuthMachine::start_client(start(&m.client, &m.issuer, binding, &RAW_CLIENT_NONCE))
                .expect("raw client starts");
        let init = match out {
            AuthOutput::Send(AuthMessage::AuthInit(i)) => i,
            other => panic!("expected Send(AuthInit), got {other:?}"),
        };
        send(
            &mut s,
            &frame(CODE_AUTH_INIT, &init.to_bytes().expect("encodes")),
        )
        .await;
        let (h, p) = read_frame(&mut s).await;
        expect_code(&h, CODE_AUTH_RESPONSE);
        let resp = AuthResponse::from_bytes(&p).expect("AUTH_RESPONSE decodes");
        let sig = sign(
            &m.client.ks,
            cm.handle(AuthInput::Message(AuthMessage::AuthResponse(resp))),
        );
        let honest = match cm.handle(sig) {
            Ok(AuthOutput::Authenticated {
                final_message: Some(c),
                ..
            }) => c,
            other => panic!("expected Authenticated with AUTH_CONFIRM, got {other:?}"),
        };
        let c = match confirm {
            Confirm::Honest => honest,
            Confirm::BadSignature => tamper(&honest),
        };
        let mut out = frame(CODE_AUTH_CONFIRM, &c.to_bytes().expect("encodes"));
        out.extend_from_slice(&trailing);
        send(&mut s, &out).await;
        s
    };
    tokio::join!(
        authenticate_server(
            &cfg,
            accept(server_tls, server_io),
            |s| s.channel_binding(),
            NOW
        ),
        peer
    )
}

/// Driver client against a raw server that runs an honest flow and validates
/// the client's AUTH_CONFIRM. Returns the driver result and the raw server's
/// TLS stream.
async fn client_session(
    m: &Mesh,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    impl AsyncRead + AsyncWrite + Unpin,
) {
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.client, &m.issuer);
    let peer = async move {
        let mut s = accept(server_tls, server_io)
            .await
            .expect("raw server TLS handshake completes");
        let binding = s
            .channel_binding()
            .expect("server exporter available")
            .into_bounded_bytes();
        let mut sm =
            AuthMachine::start_server(start(&m.server, &m.issuer, binding, &RAW_SERVER_NONCE))
                .expect("raw server starts");
        let (h, p) = read_frame(&mut s).await;
        expect_code(&h, CODE_AUTH_INIT);
        let init = AuthInit::from_bytes(&p).expect("AUTH_INIT decodes");
        let sig = sign(
            &m.server.ks,
            sm.handle(AuthInput::Message(AuthMessage::AuthInit(init))),
        );
        let resp = match sm.handle(sig) {
            Ok(AuthOutput::Send(AuthMessage::AuthResponse(r))) => r,
            other => panic!("expected Send(AuthResponse), got {other:?}"),
        };
        send(
            &mut s,
            &frame(CODE_AUTH_RESPONSE, &resp.to_bytes().expect("encodes")),
        )
        .await;
        let (h, p) = read_frame(&mut s).await;
        expect_code(&h, CODE_AUTH_CONFIRM);
        let confirm = AuthConfirm::from_bytes(&p).expect("AUTH_CONFIRM decodes");
        match sm.handle(AuthInput::Message(AuthMessage::AuthConfirm(confirm))) {
            Ok(AuthOutput::Authenticated {
                final_message: None,
                outcome,
            }) => assert_eq!(outcome.peer_node_id(), m.client.ks.node_id()),
            other => panic!("raw server: expected Authenticated, got {other:?}"),
        }
        s
    };
    tokio::join!(
        authenticate_client(
            &cfg,
            connect(client_config(), localhost(), client_io),
            |s| s.channel_binding(),
            NOW
        ),
        peer
    )
}

/// Both sides are the driver.
async fn honest_pair(
    m: &Mesh,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
) {
    let (client_io, server_io, server_tls) = tls_parts();
    let ccfg = config(&m.client, &m.issuer);
    let scfg = config(&m.server, &m.issuer);
    tokio::join!(
        authenticate_client(
            &ccfg,
            connect(client_config(), localhost(), client_io),
            |s| s.channel_binding(),
            NOW,
        ),
        authenticate_server(
            &scfg,
            accept(server_tls, server_io),
            |s| s.channel_binding(),
            NOW,
        )
    )
}

/// An authenticated server session and the raw client's stream, nothing
/// trailing AUTH_CONFIRM.
async fn server_ok(
    m: &Mesh,
    trailing: Vec<u8>,
) -> (
    AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>,
    impl AsyncRead + AsyncWrite + Unpin,
) {
    let (r, peer) = server_session(m, Confirm::Honest, trailing).await;
    (expect_ok(r), peer)
}

// ---------------------------------------------------------------------------
// Result assertions
// ---------------------------------------------------------------------------

#[track_caller]
fn expect_ok<S>(r: Result<AuthenticatedSession<S>, DriverError>) -> AuthenticatedSession<S> {
    match r {
        Ok(s) => s,
        Err(e) => panic!("expected an authenticated session, got {e:?}"),
    }
}

#[track_caller]
fn expect_driver_err<S>(r: Result<AuthenticatedSession<S>, DriverError>) -> DriverError {
    match r {
        Ok(s) => panic!("expected a driver error, got success {s:?}"),
        Err(e) => e,
    }
}

#[track_caller]
fn err_of<T: core::fmt::Debug>(r: Result<T, SessionError>) -> SessionError {
    match r {
        Ok(v) => panic!("expected a session error, got Ok({v:?})"),
        Err(e) => e,
    }
}

/// `recv_frame` bounded in virtual time: a call that blocks on bytes that
/// never arrive fails here instead of hanging.
async fn recv<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut AuthenticatedSession<S>,
    now: u64,
) -> SessionError {
    let r: Result<Result<Infallible, SessionError>, _> =
        tokio::time::timeout(WAIT, s.recv_frame(now)).await;
    match r {
        Ok(Ok(never)) => match never {},
        Ok(Err(e)) => e,
        Err(_) => panic!("recv_frame(now = {now}) still waiting after {WAIT:?}"),
    }
}

async fn send_frame<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut AuthenticatedSession<S>,
    now: u64,
    code: u16,
    payload: Vec<u8>,
) -> Result<(), SessionError> {
    match tokio::time::timeout(WAIT, s.send_frame(now, code, payload)).await {
        Ok(r) => r,
        Err(_) => {
            panic!("send_frame(now = {now}, code = {code:#06x}) still waiting after {WAIT:?}")
        }
    }
}

#[track_caller]
fn assert_expired(e: SessionError, want_now: u64, want_svu: u64) {
    match e {
        SessionError::SessionExpired {
            now,
            session_valid_until,
        } => assert_eq!((now, session_valid_until), (want_now, want_svu)),
        other => panic!(
            "expected SessionExpired {{ now: {want_now}, session_valid_until: {want_svu} }}, \
             got {other:?}"
        ),
    }
}

#[track_caller]
fn assert_unknown(e: SessionError, want: u16) {
    match e {
        SessionError::UnknownMessageType { code } => assert_eq!(code, want),
        other => panic!("expected UnknownMessageType {{ code: {want:#06x} }}, got {other:?}"),
    }
}

#[track_caller]
fn assert_violation(e: SessionError, want: MessageType) {
    match e {
        SessionError::ProtocolViolation { received } => assert_eq!(received, want),
        other => panic!("expected ProtocolViolation {{ received: {want:?} }}, got {other:?}"),
    }
}

#[track_caller]
fn assert_limit(e: SessionError, want_declared: usize, want_max: usize) {
    match e {
        SessionError::LimitExceeded { declared, max } => {
            assert_eq!((declared, max), (want_declared, want_max))
        }
        other => panic!(
            "expected LimitExceeded {{ declared: {want_declared}, max: {want_max} }}, got {other:?}"
        ),
    }
}

#[track_caller]
fn assert_not_sendable(e: SessionError, want: u16) {
    match e {
        SessionError::CodeNotSendable { code } => assert_eq!(code, want),
        other => panic!("expected CodeNotSendable {{ code: {want:#06x} }}, got {other:?}"),
    }
}

#[track_caller]
fn assert_session_closed_err(e: SessionError) {
    assert!(
        matches!(e, SessionError::SessionClosed),
        "expected SessionClosed, got {e:?}"
    );
}

/// ADR-017 "Failure behavior" "Fail closed, always": after a failure the
/// peer sees closure with nothing sent, and every later operation with an
/// unexpired `now` is `SessionClosed` and writes nothing.
async fn assert_session_closed<S, P>(s: &mut AuthenticatedSession<S>, peer: &mut P)
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + Unpin,
{
    assert_closed(peer).await;
    assert_session_closed_err(err_of(s.peer_identity(NOW)));
    assert_session_closed_err(recv(s, NOW).await);
    assert_session_closed_err(err_of(
        send_frame(s, NOW, CODE_NEXT_UNASSIGNED, vec![0xAB]).await,
    ));
    assert_closed(peer).await;
}

/// The raw peer reads exactly `want.len()` bytes and they equal `want`.
async fn assert_peer_reads<P: AsyncRead + Unpin>(peer: &mut P, want: &[u8]) {
    let mut got = vec![0u8; want.len()];
    peer.read_exact(&mut got)
        .await
        .expect("peer reads the frame");
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------
// Fixture controls
// ---------------------------------------------------------------------------

// wire-registry.md frame layout; QUEUE "Post-authentication frame bound": fixture control for every hand-built header and frame below.
#[test]
fn control_hand_built_frames_match_frame_encode_and_literals() {
    assert_eq!(MAX_PAYLOAD_LEN, 16 * 1024 * 1024);
    assert_eq!(
        header(1, CODE_NEXT_UNASSIGNED, max_payload_u32()),
        [0x00, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        header(1, CODE_NEXT_UNASSIGNED, max_payload_u32() + 1),
        [0x00, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01]
    );
    assert_eq!(
        header(2, CODE_NEXT_UNASSIGNED, u32::MAX),
        [0x00, 0x02, 0x00, 0x05, 0xFF, 0xFF, 0xFF, 0xFF]
    );
    assert_eq!(
        frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD]),
        [0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x02, 0xAB, 0xCD]
    );
    for code in [
        CODE_INVALID,
        CODE_HELLO,
        CODE_AUTH_INIT,
        CODE_AUTH_RESPONSE,
        CODE_AUTH_CONFIRM,
        CODE_NEXT_UNASSIGNED,
        CODE_LAST,
    ] {
        let payload = vec![0x5A; 3];
        let encoded = Frame {
            version: WireVersion::V1,
            message_type: code,
            payload: payload.clone(),
        }
        .encode()
        .expect("frame encodes");
        assert_eq!(frame(code, &payload), encoded, "code {code:#06x}");
    }
}

// ADR-017 "Session validity and expiry": session_valid_until = min(local valid_until, peer valid_until, authenticated_at + policy). Policy arm, both sides.
#[tokio::test(start_paused = true)]
async fn session_valid_until_is_authenticated_at_plus_policy_when_policy_is_smallest() {
    let m = mesh();
    let (c, s) = honest_pair(&m).await;
    let (mut c, mut s) = (expect_ok(c), expect_ok(s));
    for (sess, peer) in [(&mut c as &mut dyn PeerId, &m.server), (&mut s, &m.client)] {
        let (id, at, until) = sess.facts();
        assert_eq!(id, peer.ks.node_id());
        assert_eq!(at, NOW);
        assert_eq!(until, SVU);
    }
}

// ADR-017 "Session validity and expiry": certificate arms. The client certificate ends at NOW + 100: local arm on the client, peer arm on the server; expiry at exactly that second, not one before.
#[tokio::test(start_paused = true)]
async fn session_valid_until_is_the_earliest_certificate_valid_until() {
    let short = NOW + 100;
    let m = mesh_with_client_until(short);
    let (c, s) = honest_pair(&m).await;
    let (mut c, mut s) = (expect_ok(c), expect_ok(s));
    for sess in [&mut c as &mut dyn PeerId, &mut s] {
        let (_, _, until) = sess.facts();
        assert_eq!(until, short);
        sess.passes_at(short - 1);
        sess.expires_at(short);
    }
}

/// Object-safe view of a session's identity checks, so client and server
/// sessions (different stream types) share one loop.
trait PeerId {
    fn facts(&mut self) -> (mw_identity::NodeId, u64, u64);
    fn passes_at(&mut self, now: u64);
    fn expires_at(&mut self, now: u64);
}

impl<S: AsyncRead + AsyncWrite + Unpin> PeerId for AuthenticatedSession<S> {
    #[track_caller]
    fn facts(&mut self) -> (mw_identity::NodeId, u64, u64) {
        let o: &AuthOutcome = match self.peer_identity(NOW) {
            Ok(o) => o,
            Err(e) => panic!("peer_identity at NOW failed: {e:?}"),
        };
        (
            o.peer_node_id(),
            o.authenticated_at(),
            o.session_valid_until(),
        )
    }
    #[track_caller]
    fn passes_at(&mut self, now: u64) {
        if let Err(e) = self.peer_identity(now) {
            panic!("peer_identity({now}) failed: {e:?}");
        }
    }
    #[track_caller]
    /// `peer_identity` with `now` equal to the expected `session_valid_until`.
    fn expires_at(&mut self, session_valid_until: u64) {
        assert_expired(
            err_of(self.peer_identity(session_valid_until)),
            session_valid_until,
            session_valid_until,
        );
    }
}

// ---------------------------------------------------------------------------
// 1. Expiry: all three operations
// ---------------------------------------------------------------------------

// ADR-017 "Enforcement without an ambient clock" items 1-2; Failure behavior "Operation with now >= session_valid_until -> SessionExpired". peer_identity at exactly session_valid_until.
#[tokio::test(start_paused = true)]
async fn peer_identity_at_session_valid_until_is_session_expired_and_closes() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    assert_expired(err_of(s.peer_identity(SVU)), SVU, SVU);
    assert_session_closed(&mut s, &mut peer).await;
    // Expired stays expired, closed or not ("Each returns SessionExpired if now >= session_valid_until").
    assert_expired(err_of(s.peer_identity(SVU + 1)), SVU + 1, SVU);
    assert_expired(err_of(s.peer_identity(u64::MAX)), u64::MAX, SVU);
}

// ADR-017 "Enforcement without an ambient clock" item 2 (strict >=); control for the test above: one second before session_valid_until passes.
#[tokio::test(start_paused = true)]
async fn peer_identity_one_second_before_session_valid_until_succeeds() {
    let m = mesh();
    let (mut s, _peer) = server_ok(&m, Vec::new()).await;
    let o = match s.peer_identity(SVU - 1) {
        Ok(o) => o,
        Err(e) => panic!("peer_identity(SVU - 1) failed: {e:?}"),
    };
    assert_eq!(o.peer_node_id(), m.client.ks.node_id());
    assert_eq!(o.session_valid_until(), SVU);
    // Still open: a second query succeeds with the same identity.
    match s.peer_identity(SVU - 1) {
        Ok(o) => assert_eq!(o.peer_node_id(), m.client.ks.node_id()),
        Err(e) => panic!("second peer_identity(SVU - 1) failed: {e:?}"),
    }
}

// ADR-017 "Enforcement without an ambient clock" items 1-2 ("performing no work"). send_frame at exactly session_valid_until writes nothing and closes.
#[tokio::test(start_paused = true)]
async fn send_frame_at_session_valid_until_is_session_expired_writes_nothing_and_closes() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    assert_expired(
        err_of(send_frame(&mut s, SVU, CODE_NEXT_UNASSIGNED, vec![0xAB, 0xCD]).await),
        SVU,
        SVU,
    );
    // assert_session_closed first reads the peer: EOF with zero bytes.
    assert_session_closed(&mut s, &mut peer).await;
}

// ADR-017 "Enforcement without an ambient clock" item 2; control: one second before, the exact frame reaches the peer.
#[tokio::test(start_paused = true)]
async fn send_frame_one_second_before_session_valid_until_delivers_the_exact_frame() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send_frame(&mut s, SVU - 1, CODE_NEXT_UNASSIGNED, vec![0xAB, 0xCD])
        .await
        .expect("send_frame one second before expiry succeeds");
    assert_peer_reads(
        &mut peer,
        &[0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x02, 0xAB, 0xCD],
    )
    .await;
}

// ADR-017 "Enforcement without an ambient clock" items 1-2; obligation 2 (buffered bytes). recv_frame at exactly session_valid_until does not interpret the frame already buffered or on the wire, and closes.
#[tokio::test(start_paused = true)]
async fn recv_frame_at_session_valid_until_is_session_expired_without_reading_and_closes() {
    let m = mesh();
    let f = frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD]);

    // A frame coalesced after AUTH_CONFIRM is already buffered in the session.
    let (mut s, mut peer) = server_ok(&m, f.clone()).await;
    assert_eq!(s.buffered_for_tests(), &f[..]);
    // Interpreting it would give UnknownMessageType; expiry comes first.
    assert_expired(recv(&mut s, SVU).await, SVU, SVU);
    // The buffered frame was dropped unprocessed: the next call is
    // SessionClosed, not UnknownMessageType.
    assert_session_closed(&mut s, &mut peer).await;

    // A frame the peer wrote after authentication, waiting on the wire.
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send(&mut peer, &f).await;
    assert_expired(recv(&mut s, SVU).await, SVU, SVU);
    assert_session_closed(&mut s, &mut peer).await;

    // Nothing available at all: returns at once instead of blocking on a read.
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    assert_expired(recv(&mut s, SVU).await, SVU, SVU);
    assert_session_closed(&mut s, &mut peer).await;
}

// ADR-017 "Enforcement without an ambient clock" item 2; control: one second before, recv_frame reads and judges the peer's frame (T13 option C: 0x0005 is UnknownMessageType).
#[tokio::test(start_paused = true)]
async fn recv_frame_one_second_before_session_valid_until_reads_the_frame() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send(&mut peer, &frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD])).await;
    assert_unknown(recv(&mut s, SVU - 1).await, CODE_NEXT_UNASSIGNED);
    assert_session_closed(&mut s, &mut peer).await;
}

// ---------------------------------------------------------------------------
// 2. INV-12 and obligation 4: frames trailing AUTH_CONFIRM
// ---------------------------------------------------------------------------

// ADR-017 INV-12; "Application frames after AUTH_CONFIRM" obligations 1 and 4. A 0x0005 frame coalesced after an AUTH_CONFIRM with a bad proof is never processed.
#[tokio::test(start_paused = true)]
async fn frame_coalesced_after_invalid_auth_confirm_is_never_processed() {
    let m = mesh();
    // If the trailing frame were interpreted first, the error would be
    // UnknownMessageType (0x0005) or ProtocolViolation (HELLO), not the proof failure.
    for trailing in [
        frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD]),
        frame(CODE_HELLO, &hello_payload()),
    ] {
        let (r, mut peer) = server_session(&m, Confirm::BadSignature, trailing).await;
        let e = expect_driver_err(r);
        assert!(
            matches!(e, DriverError::Auth(AuthError::AuthProofInvalid)),
            "expected Auth(AuthProofInvalid), got {e:?}"
        );
        assert_closed(&mut peer).await;
    }
}

// ADR-017 INV-12; obligations 1-3; control for the test above: the same 0x0005 frame after a valid AUTH_CONFIRM is buffered uninterpreted and judged by the first recv_frame.
#[tokio::test(start_paused = true)]
async fn frame_coalesced_after_valid_auth_confirm_is_processed_by_first_recv_frame() {
    let m = mesh();
    let f = frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD]);
    let (r, mut peer) = server_session(&m, Confirm::Honest, f.clone()).await;
    let mut s = expect_ok(r);
    assert_eq!(s.buffered_for_tests(), &f[..]);
    assert_unknown(recv(&mut s, NOW).await, CODE_NEXT_UNASSIGNED);
    assert_session_closed(&mut s, &mut peer).await;
}

// ---------------------------------------------------------------------------
// 3. Post-authentication frame bound and header check order
// ---------------------------------------------------------------------------

// QUEUE "Post-authentication frame bound"; ADR-017 "Bounds-before-allocation". Header at exactly MAX_PAYLOAD_LEN, no payload sent: passes the bound and is judged on the code without waiting for the payload.
#[tokio::test(start_paused = true)]
async fn recv_frame_declared_length_at_max_payload_len_passes_the_bound() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send(
        &mut peer,
        &header(1, CODE_NEXT_UNASSIGNED, max_payload_u32()),
    )
    .await;
    assert_unknown(recv(&mut s, NOW).await, CODE_NEXT_UNASSIGNED);
    assert_session_closed(&mut s, &mut peer).await;
}

// QUEUE "Post-authentication frame bound": MAX_PAYLOAD_LEN + 1 is LimitExceeded from the header alone (no payload sent), before allocation.
#[tokio::test(start_paused = true)]
async fn recv_frame_declared_length_over_max_payload_len_is_limit_exceeded() {
    let m = mesh();
    for len in [max_payload_u32() + 1, u32::MAX] {
        let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
        send(&mut peer, &header(1, CODE_NEXT_UNASSIGNED, len)).await;
        assert_limit(recv(&mut s, NOW).await, len as usize, MAX_PAYLOAD_LEN);
        assert_session_closed(&mut s, &mut peer).await;
    }
    // The same oversized header coalesced after AUTH_CONFIRM (read from the buffer).
    let (mut s, mut peer) = server_ok(
        &m,
        header(1, CODE_NEXT_UNASSIGNED, max_payload_u32() + 1).to_vec(),
    )
    .await;
    assert_limit(
        recv(&mut s, NOW).await,
        MAX_PAYLOAD_LEN + 1,
        MAX_PAYLOAD_LEN,
    );
    assert_session_closed(&mut s, &mut peer).await;
}

// wire-registry.md "Validation precedence" step 1 (wire major first); T13 plan header order major, length, code. Unsupported major with an oversized length is UnsupportedWireVersion.
#[tokio::test(start_paused = true)]
async fn recv_frame_checks_wire_major_before_declared_length() {
    let m = mesh();
    for (major, len) in [(2u16, u32::MAX), (2, max_payload_u32() + 1), (0, 0)] {
        let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
        send(&mut peer, &header(major, CODE_NEXT_UNASSIGNED, len)).await;
        match recv(&mut s, NOW).await {
            SessionError::UnsupportedWireVersion { major: got } => assert_eq!(got, major),
            other => panic!("expected UnsupportedWireVersion {{ major: {major} }}, got {other:?}"),
        }
        assert_session_closed(&mut s, &mut peer).await;
    }
    // Control: the same oversized header with major 1 is judged on length.
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send(&mut peer, &header(1, CODE_NEXT_UNASSIGNED, u32::MAX)).await;
    assert_limit(recv(&mut s, NOW).await, u32::MAX as usize, MAX_PAYLOAD_LEN);
    assert_session_closed(&mut s, &mut peer).await;
}

// QUEUE "Post-authentication frame bound" with T13 option C: length precedes code (otherwise the bound is unobservable). An oversized HELLO header is LimitExceeded; control: HELLO at length 0 is ProtocolViolation.
#[tokio::test(start_paused = true)]
async fn recv_frame_checks_declared_length_before_message_code() {
    let m = mesh();
    for code in [CODE_HELLO, CODE_INVALID, CODE_AUTH_CONFIRM] {
        let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
        send(&mut peer, &header(1, code, max_payload_u32() + 1)).await;
        assert_limit(
            recv(&mut s, NOW).await,
            MAX_PAYLOAD_LEN + 1,
            MAX_PAYLOAD_LEN,
        );
        assert_session_closed(&mut s, &mut peer).await;
    }
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send(&mut peer, &header(1, CODE_HELLO, 0)).await;
    assert_violation(recv(&mut s, NOW).await, MessageType::Hello);
    assert_session_closed(&mut s, &mut peer).await;
}

// ---------------------------------------------------------------------------
// 4. HELLO, AUTH_* and unknown codes after authentication
// ---------------------------------------------------------------------------

// ADR-017 "Hello in v1 sessions" ("not after authentication completes"); Failure behavior "any HELLO in a v1 session -> ProtocolViolation". HELLO written after the session exists.
#[tokio::test(start_paused = true)]
async fn hello_after_authentication_is_protocol_violation_and_closes() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send(&mut peer, &frame(CODE_HELLO, &hello_payload())).await;
    assert_violation(recv(&mut s, NOW).await, MessageType::Hello);
    assert_session_closed(&mut s, &mut peer).await;
}

// ADR-017 "Hello in v1 sessions"; obligation 2. HELLO coalesced in the same write right after AUTH_CONFIRM (T12 leaves it buffered) is ProtocolViolation at the first recv_frame.
#[tokio::test(start_paused = true)]
async fn hello_coalesced_after_auth_confirm_is_protocol_violation_and_closes() {
    let m = mesh();
    let hello = frame(CODE_HELLO, &hello_payload());
    let (mut s, mut peer) = server_ok(&m, hello.clone()).await;
    assert_eq!(s.buffered_for_tests(), &hello[..]);
    assert_violation(recv(&mut s, NOW).await, MessageType::Hello);
    assert_session_closed(&mut s, &mut peer).await;
}

// ADR-017 Failure behavior "Out-of-order message; message after completion" and "Known message code in the wrong phase -> ProtocolViolation". AUTH_INIT, AUTH_RESPONSE, AUTH_CONFIRM after authentication.
#[tokio::test(start_paused = true)]
async fn auth_codes_after_authentication_are_protocol_violation_and_close() {
    let m = mesh();
    for (code, received) in [
        (CODE_AUTH_INIT, MessageType::AuthInit),
        (CODE_AUTH_RESPONSE, MessageType::AuthResponse),
        (CODE_AUTH_CONFIRM, MessageType::AuthConfirm),
    ] {
        let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
        send(&mut peer, &frame(code, &[0x5A; 3])).await;
        assert_violation(recv(&mut s, NOW).await, received);
        assert_session_closed(&mut s, &mut peer).await;
    }
}

// ADR-017 Failure behavior "Unknown message code -> UnknownMessageType"; wire-registry allocation rules 3-4; QUEUE T13 option C. 0x0000 and unallocated codes after authentication.
#[tokio::test(start_paused = true)]
async fn code_zero_and_unallocated_codes_after_authentication_are_unknown_message_type() {
    let m = mesh();
    for code in [CODE_INVALID, CODE_NEXT_UNASSIGNED, CODE_LAST] {
        let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
        send(&mut peer, &frame(code, &[0x5A; 3])).await;
        assert_unknown(recv(&mut s, NOW).await, code);
        assert_session_closed(&mut s, &mut peer).await;
    }
}

// ---------------------------------------------------------------------------
// 6. send_frame refusals
// ---------------------------------------------------------------------------

// ADR-017 "Hello in v1 sessions" ("Official drivers never send Hello"), wire-registry rule 3 (0x0000), "message after completion" (AUTH_*): refused with nothing written, and the session closes. Control: 0x0005 is written.
#[tokio::test(start_paused = true)]
async fn send_frame_with_code_zero_hello_or_auth_codes_is_code_not_sendable_and_writes_nothing() {
    let m = mesh();
    for code in [
        CODE_INVALID,
        CODE_HELLO,
        CODE_AUTH_INIT,
        CODE_AUTH_RESPONSE,
        CODE_AUTH_CONFIRM,
    ] {
        let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
        assert_not_sendable(
            err_of(send_frame(&mut s, NOW, code, vec![0xAB, 0xCD]).await),
            code,
        );
        assert_session_closed(&mut s, &mut peer).await;
    }
    // Control: same payload, code 0x0005.
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    send_frame(&mut s, NOW, CODE_NEXT_UNASSIGNED, vec![0xAB, 0xCD])
        .await
        .expect("0x0005 is sendable");
    assert_peer_reads(&mut peer, &frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD])).await;
}

// QUEUE "Post-authentication frame bound"; Failure behavior "Any size or count bound exceeded -> LimitExceeded". Outbound payload of MAX_PAYLOAD_LEN + 1: refused, nothing written, closed.
#[tokio::test(start_paused = true)]
async fn send_frame_payload_over_max_payload_len_is_limit_exceeded_and_writes_nothing() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    assert_limit(
        err_of(
            send_frame(
                &mut s,
                NOW,
                CODE_NEXT_UNASSIGNED,
                vec![0x5A; MAX_PAYLOAD_LEN + 1],
            )
            .await,
        ),
        MAX_PAYLOAD_LEN + 1,
        MAX_PAYLOAD_LEN,
    );
    assert_session_closed(&mut s, &mut peer).await;
}

// QUEUE "Post-authentication frame bound"; control at the bound: a MAX_PAYLOAD_LEN payload is sent whole, header first.
#[tokio::test(start_paused = true)]
async fn send_frame_payload_at_max_payload_len_is_sent() {
    let m = mesh();
    let (mut s, mut peer) = server_ok(&m, Vec::new()).await;
    let (sent, got) = tokio::join!(
        s.send_frame(NOW, CODE_NEXT_UNASSIGNED, vec![0x5A; MAX_PAYLOAD_LEN]),
        async {
            let mut h = [0u8; 8];
            peer.read_exact(&mut h).await.expect("header");
            let mut p = vec![0u8; MAX_PAYLOAD_LEN];
            peer.read_exact(&mut p).await.expect("payload");
            (h, p)
        }
    );
    sent.expect("send_frame at MAX_PAYLOAD_LEN succeeds");
    let (h, p) = got;
    assert_eq!(h, [0x00, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(p.len(), MAX_PAYLOAD_LEN);
    assert!(p.iter().all(|&b| b == 0x5A), "payload bytes differ");
}

// ---------------------------------------------------------------------------
// 7. Client side
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Unknown message code" and "any HELLO in a v1 session"; QUEUE T13 option C. The client session judges frames from the server by the same rules and closes.
#[tokio::test(start_paused = true)]
async fn client_session_rejects_post_authentication_frames_by_the_same_rules() {
    let m = mesh();
    let (r, mut peer) = client_session(&m).await;
    let mut c = expect_ok(r);
    let id = match c.peer_identity(NOW) {
        Ok(o) => o.peer_node_id(),
        Err(e) => panic!("client peer_identity failed: {e:?}"),
    };
    assert_eq!(id, m.server.ks.node_id());
    send(&mut peer, &frame(CODE_NEXT_UNASSIGNED, &[0xAB, 0xCD])).await;
    assert_unknown(recv(&mut c, NOW).await, CODE_NEXT_UNASSIGNED);
    assert_session_closed(&mut c, &mut peer).await;

    let (r, mut peer) = client_session(&m).await;
    let mut c = expect_ok(r);
    send(&mut peer, &frame(CODE_HELLO, &hello_payload())).await;
    assert_violation(recv(&mut c, NOW).await, MessageType::Hello);
    assert_session_closed(&mut c, &mut peer).await;
}

// ADR-017 "Enforcement without an ambient clock" item 2; client side of expiry: at session_valid_until expired and closed, one second before the server reads the exact frame.
#[tokio::test(start_paused = true)]
async fn client_session_expiry_at_session_valid_until_and_pass_one_second_before() {
    let m = mesh();
    let (r, mut peer) = client_session(&m).await;
    let mut c = expect_ok(r);
    assert_expired(
        err_of(send_frame(&mut c, SVU, CODE_NEXT_UNASSIGNED, vec![0x01]).await),
        SVU,
        SVU,
    );
    assert_session_closed(&mut c, &mut peer).await;

    let (r, mut peer) = client_session(&m).await;
    let mut c = expect_ok(r);
    send_frame(&mut c, SVU - 1, CODE_NEXT_UNASSIGNED, vec![0x01])
        .await
        .expect("client send one second before expiry succeeds");
    assert_peer_reads(
        &mut peer,
        &[0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x01],
    )
    .await;
}
