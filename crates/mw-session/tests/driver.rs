//! Driver handshake tests for `mw_session::driver` (task T12, Slice 5c).
//!
//! Every test runs real TLS 1.3 (`mw_transport::connect` / `accept` with the
//! throwaway `devcert`) over `tokio::io::duplex`, with real mesh certificates
//! issued through `mw_identity::NodeCertificate::sign`.
//!
//! Adversarial peers are hand-rolled: a raw client or raw server runs its own
//! `AuthMachine` with the real channel binding of its TLS stream, signs with
//! its `Keystore`, and frames by hand. Each attack replaces one part of an
//! honest flight; its control writes the honest flight and succeeds.
//!
//! All tests run on tokio paused time with a 10 s handshake timeout. A driver
//! that waits for bytes that never come (for example a payload after a
//! header it should have rejected from the length prefix alone) therefore
//! returns `HandshakeTimeout` instead of hanging, and the test fails on the
//! variant. No test sleeps in real time.
//!
//! Frame layout pinned by `control_hand_built_frame_header_matches_frame_encode_and_literal`:
//! `u16 version_major`, `u16 message_code`, `u32 payload_len`, big-endian.
//! Message payload layout (postcard) pinned by the `control_hand_encoded_*`
//! tests against `to_bytes` and byte literals.

use core::time::Duration;
use std::cell::Cell;
use std::rc::Rc;

use mw_crypto::Signer;
use mw_crypto::ed25519::PublicKey;
use mw_identity::{CertificateFields, Keystore, NodeCertificate};
use mw_proto::{
    AuthConfirm, AuthInit, AuthResponse, BoundedBytes, BoundedVec, Error as ProtoError, Frame,
    Hello, MAX_AUTH_CONFIRM_BYTES, MAX_AUTH_INIT_BYTES, MAX_AUTH_RESPONSE_BYTES,
    MAX_CERTIFICATE_WIRE_BYTES, MessageType, WireSignature, WireVersion,
};
use mw_session::driver::{
    AuthenticatedSession, DriverConfig, DriverError, MAX_PREAUTH_UNPROCESSED_BYTES,
    authenticate_client, authenticate_server,
};
use mw_session::machine::{
    AuthError, AuthInput, AuthMachine, AuthMessage, AuthOutcome, AuthOutput, AuthStart,
    ExactLengthField, LocalCertificate, ViolationKind,
};
use mw_transport::{ChannelBinding, HardenedServerConfig, accept, client_config, connect};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;

// Registry codes, docs/spec/algorithm-registry.md "Registry".
const ED25519: u16 = 0x0001;

// docs/spec/wire-registry.md "Assignments".
const CODE_INVALID: u16 = 0x0000;
const CODE_HELLO: u16 = 0x0001;
const CODE_AUTH_INIT: u16 = 0x0002;
const CODE_AUTH_RESPONSE: u16 = 0x0003;
const CODE_AUTH_CONFIRM: u16 = 0x0004;
const CODE_NEXT_UNASSIGNED: u16 = 0x0005;

const NOW: u64 = 1_800_000_000;
const POLICY: u64 = 3_600;
// ADR-017 "Division of responsibility", driver: demo default 10 s.
const TIMEOUT: Duration = Duration::from_secs(10);

const FROM: u64 = NOW - 3_600;
const UNTIL: u64 = NOW + 7_200;
const CLIENT_CAPS: [u16; 1] = [ED25519];
const SERVER_CAPS: [u16; 2] = [ED25519, 0x0100];

// Nonces of the hand-rolled peers. The driver's own nonce is random.
const RAW_CLIENT_NONCE: [u8; 32] = [0xA1; 32];
const RAW_SERVER_NONCE: [u8; 32] = [0xB2; 32];

const PAD: u8 = 0xEE;

// ---------------------------------------------------------------------------
// Fixtures: certificates and configuration
// ---------------------------------------------------------------------------

struct Node {
    ks: Keystore,
    wire: Vec<u8>,
    caps: Vec<u16>,
}

struct Mesh {
    issuer: Keystore,
    client: Node,
    server: Node,
}

fn node(issuer: &Keystore, caps: &[u16]) -> Node {
    let ks = Keystore::generate();
    let wire = NodeCertificate::sign(
        CertificateFields {
            subject: ks.node_id(),
            public_key: ks.public_key_bytes(),
            capabilities: caps.to_vec(),
            valid_from: FROM,
            valid_until: UNTIL,
            issuer: issuer.node_id(),
        },
        issuer,
    )
    .expect("fixture certificate signs")
    .to_wire_bytes()
    .expect("fixture certificate encodes");
    Node {
        ks,
        wire,
        caps: caps.to_vec(),
    }
}

fn mesh() -> Mesh {
    let issuer = Keystore::generate();
    let client = node(&issuer, &CLIENT_CAPS);
    let server = node(&issuer, &SERVER_CAPS);
    Mesh {
        issuer,
        client,
        server,
    }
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

/// A fresh duplex and a hardened TLS server configuration with a throwaway
/// certificate: `(client_io, server_io, server_cfg)`. The TLS handshakes are
/// run by the driver (it takes the `connect` / `accept` future) or by a raw
/// peer.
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
// Fixtures: framing and hand encoding
// ---------------------------------------------------------------------------

fn header(version: u16, code: u16, len: u32) -> [u8; 8] {
    let v = version.to_be_bytes();
    let c = code.to_be_bytes();
    let l = len.to_be_bytes();
    [v[0], v[1], c[0], c[1], l[0], l[1], l[2], l[3]]
}

/// A v1 frame: header with the exact payload length, then the payload.
fn frame(code: u16, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("fixture payload fits u32");
    let mut out = header(1, code, len).to_vec();
    out.extend_from_slice(payload);
    out
}

/// Unsigned LEB128, the postcard varint.
fn varint(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn enc_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = varint(b.len());
    out.extend_from_slice(b);
    out
}

/// Postcard `AuthInit` built by hand, so nonce and certificate lengths can
/// break the bounds `AuthInit::to_bytes` enforces.
fn encode_auth_init(version: u16, nonce: &[u8], cert: &[u8]) -> Vec<u8> {
    let mut out = varint(usize::from(version));
    out.extend(enc_bytes(nonce));
    out.extend(enc_bytes(cert));
    out
}

/// Postcard `AuthResponse` built by hand.
fn encode_auth_response(
    version: u16,
    nonce: &[u8],
    cert: &[u8],
    sigs: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let mut out = varint(usize::from(version));
    out.extend(enc_bytes(nonce));
    out.extend(enc_bytes(cert));
    out.extend(varint(sigs.len()));
    for (alg, sig) in sigs {
        out.extend(varint(usize::from(*alg)));
        out.extend(enc_bytes(sig));
    }
    out
}

fn sigs_of(list: &BoundedVec<WireSignature, 4>) -> Vec<(u16, Vec<u8>)> {
    list.as_slice()
        .iter()
        .map(|s| (s.algorithm, s.signature.as_slice().to_vec()))
        .collect()
}

fn hello_payload() -> Vec<u8> {
    Hello::new(vec![ED25519])
        .expect("hello builds")
        .to_bytes()
        .expect("hello encodes")
}

async fn send<S: AsyncWrite + Unpin>(s: &mut S, bytes: &[u8]) -> Result<(), String> {
    s.write_all(bytes)
        .await
        .map_err(|e| format!("write: {e}"))?;
    s.flush().await.map_err(|e| format!("flush: {e}"))
}

async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> Result<([u8; 8], Vec<u8>), String> {
    let mut h = [0u8; 8];
    s.read_exact(&mut h)
        .await
        .map_err(|e| format!("read header: {e}"))?;
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if len > 64 * 1024 {
        return Err(format!("peer declared {len} bytes"));
    }
    let mut p = vec![0u8; len];
    s.read_exact(&mut p)
        .await
        .map_err(|e| format!("read payload: {e}"))?;
    Ok((h, p))
}

fn expect_code(h: &[u8; 8], code: u16) -> Result<(), String> {
    let got = u16::from_be_bytes([h[2], h[3]]);
    if h[0..2] != [0x00, 0x01] || got != code {
        return Err(format!("expected v1 code {code:#06x}, got header {h:02x?}"));
    }
    Ok(())
}

/// After a driver failure the connection is closed and nothing explaining
/// the failure was sent (ADR-017 "Failure behavior": fail closed, no error
/// information on the wire).
async fn assert_closed<S: AsyncRead + Unpin>(s: &mut S) {
    let mut buf = [0u8; 64];
    match s.read(&mut buf).await {
        Ok(0) => {}
        Ok(n) => panic!(
            "peer received {n} bytes after the failure: {:02x?}",
            &buf[..n]
        ),
        Err(e) => assert_eq!(
            e.kind(),
            std::io::ErrorKind::UnexpectedEof,
            "expected EOF after the failure, got {e:?}"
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

fn sign(ks: &Keystore, out: Result<AuthOutput, AuthError>) -> Result<AuthInput, String> {
    match out {
        Ok(AuthOutput::Sign(req)) => Signer::sign(ks, req.signing_bytes.as_slice())
            .map(AuthInput::Signature)
            .map_err(|e| format!("sign: {e:?}")),
        other => Err(format!("expected Sign, got {other:?}")),
    }
}

/// Raw client: honest AUTH_RESPONSE in, honest AUTH_CONFIRM out.
fn client_confirm(
    m: &mut AuthMachine,
    ks: &Keystore,
    resp: AuthResponse,
) -> Result<AuthConfirm, String> {
    let sig = sign(
        ks,
        m.handle(AuthInput::Message(AuthMessage::AuthResponse(resp))),
    )?;
    match m.handle(sig) {
        Ok(AuthOutput::Authenticated {
            final_message: Some(c),
            ..
        }) => Ok(c),
        other => Err(format!(
            "expected Authenticated with AUTH_CONFIRM, got {other:?}"
        )),
    }
}

/// Raw server: honest AUTH_INIT in, honest AUTH_RESPONSE out.
fn server_response(
    m: &mut AuthMachine,
    ks: &Keystore,
    init: AuthInit,
) -> Result<AuthResponse, String> {
    let sig = sign(
        ks,
        m.handle(AuthInput::Message(AuthMessage::AuthInit(init))),
    )?;
    match m.handle(sig) {
        Ok(AuthOutput::Send(AuthMessage::AuthResponse(r))) => Ok(r),
        other => Err(format!("expected Send(AuthResponse), got {other:?}")),
    }
}

/// Builds the bytes a raw peer writes for one flight. Arguments: the honest
/// payload for that flight, and the number of bytes the peer already wrote.
type Script = Box<dyn FnOnce(&[u8], usize) -> Vec<u8>>;

fn framed_as(code: u16) -> Script {
    Box::new(move |p, _| frame(code, p))
}

fn raw(bytes: Vec<u8>) -> Script {
    Box::new(move |_, _| bytes)
}

struct RawPeer<S, T> {
    stream: S,
    log: Result<T, String>,
}

/// Driver server against a raw client. The raw client writes `first` in
/// place of AUTH_INIT. If `second` is given, it then reads AUTH_RESPONSE,
/// computes the honest AUTH_CONFIRM, and writes `second` in its place. The
/// log is the total number of bytes the raw client wrote.
async fn server_vs_raw_client(
    m: &Mesh,
    first: Script,
    second: Option<Script>,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    RawPeer<impl AsyncRead + AsyncWrite + Unpin, usize>,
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
        let log = async {
            let (mut cm, out) =
                AuthMachine::start_client(start(&m.client, &m.issuer, binding, &RAW_CLIENT_NONCE))
                    .map_err(|e| format!("raw client start: {e:?}"))?;
            let init = match out {
                AuthOutput::Send(AuthMessage::AuthInit(i)) => i,
                other => return Err(format!("expected Send(AuthInit), got {other:?}")),
            };
            let ip = init.to_bytes().map_err(|e| format!("{e:?}"))?;
            let f1 = first(&ip, 0);
            send(&mut s, &f1).await?;
            let mut written = f1.len();
            if let Some(second) = second {
                let (h, p) = read_frame(&mut s).await?;
                expect_code(&h, CODE_AUTH_RESPONSE)?;
                let resp = AuthResponse::from_bytes(&p).map_err(|e| format!("{e:?}"))?;
                let confirm = client_confirm(&mut cm, &m.client.ks, resp)?;
                let cp = confirm.to_bytes().map_err(|e| format!("{e:?}"))?;
                let f2 = second(&cp, written);
                send(&mut s, &f2).await?;
                written += f2.len();
            }
            Ok(written)
        }
        .await;
        RawPeer { stream: s, log }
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

/// Driver client against a raw server. The raw server reads AUTH_INIT,
/// computes the honest AUTH_RESPONSE, and writes `respond` in its place. If
/// `finish`, it then reads AUTH_CONFIRM and feeds it to its machine; the log
/// is the raw server's outcome.
async fn client_vs_raw_server(
    m: &Mesh,
    respond: Script,
    finish: bool,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    RawPeer<impl AsyncRead + AsyncWrite + Unpin, Option<AuthOutcome>>,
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
        let log = async {
            let mut sm =
                AuthMachine::start_server(start(&m.server, &m.issuer, binding, &RAW_SERVER_NONCE))
                    .map_err(|e| format!("raw server start: {e:?}"))?;
            let (h, p) = read_frame(&mut s).await?;
            expect_code(&h, CODE_AUTH_INIT)?;
            let init = AuthInit::from_bytes(&p).map_err(|e| format!("{e:?}"))?;
            let resp = server_response(&mut sm, &m.server.ks, init)?;
            let rp = resp.to_bytes().map_err(|e| format!("{e:?}"))?;
            let f = respond(&rp, 0);
            send(&mut s, &f).await?;
            if !finish {
                return Ok(None);
            }
            let (h, p) = read_frame(&mut s).await?;
            expect_code(&h, CODE_AUTH_CONFIRM)?;
            let confirm = AuthConfirm::from_bytes(&p).map_err(|e| format!("{e:?}"))?;
            match sm.handle(AuthInput::Message(AuthMessage::AuthConfirm(confirm))) {
                Ok(AuthOutput::Authenticated {
                    final_message: None,
                    outcome,
                }) => Ok(Some(outcome)),
                other => Err(format!("raw server: expected Authenticated, got {other:?}")),
            }
        }
        .await;
        RawPeer { stream: s, log }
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

/// Both sides are the driver. Each side starts its driver (and so its TLS
/// handshake and its timeout) only after its delay, in tokio virtual time.
async fn delayed_pair(
    m: &Mesh,
    client_delay: Duration,
    server_delay: Duration,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
) {
    let (client_io, server_io, server_tls) = tls_parts();
    let ccfg = config(&m.client, &m.issuer);
    let scfg = config(&m.server, &m.issuer);
    tokio::join!(
        async {
            tokio::time::sleep(client_delay).await;
            authenticate_client(
                &ccfg,
                connect(client_config(), localhost(), client_io),
                |s| s.channel_binding(),
                NOW,
            )
            .await
        },
        async {
            tokio::time::sleep(server_delay).await;
            authenticate_server(
                &scfg,
                accept(server_tls, server_io),
                |s| s.channel_binding(),
                NOW,
            )
            .await
        }
    )
}

async fn honest_pair(
    m: &Mesh,
) -> (
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
    Result<AuthenticatedSession<impl AsyncRead + AsyncWrite + Unpin>, DriverError>,
) {
    delayed_pair(m, Duration::ZERO, Duration::ZERO).await
}

// ---------------------------------------------------------------------------
// Result assertions
// ---------------------------------------------------------------------------

#[track_caller]
fn expect_err<S>(r: Result<AuthenticatedSession<S>, DriverError>) -> DriverError {
    match r {
        Ok(h) => panic!("expected a driver error, got success {h:?}"),
        Err(e) => e,
    }
}

#[track_caller]
fn expect_ok<S>(r: Result<AuthenticatedSession<S>, DriverError>) -> AuthenticatedSession<S> {
    match r {
        Ok(h) => h,
        Err(e) => panic!("expected success, got {e:?}"),
    }
}

/// The session's verified peer identity at `NOW`, which every fixture
/// certificate window and the policy cover (ADR-017 "Session validity and
/// expiry": `session_valid_until` is `NOW + POLICY` here).
#[track_caller]
fn outcome<S: AsyncRead + AsyncWrite + Unpin>(s: &mut AuthenticatedSession<S>) -> &AuthOutcome {
    match s.peer_identity(NOW) {
        Ok(o) => o,
        Err(e) => panic!("peer_identity at NOW failed: {e:?}"),
    }
}

#[track_caller]
fn assert_limit(e: DriverError, want_declared: usize, want_max: usize) {
    match e {
        DriverError::LimitExceeded { declared, max } => {
            assert_eq!((declared, max), (want_declared, want_max))
        }
        other => panic!(
            "expected LimitExceeded {{ declared: {want_declared}, max: {want_max} }}, got {other:?}"
        ),
    }
}

#[track_caller]
fn assert_malformed(e: DriverError, want: ProtoError) {
    match e {
        DriverError::MalformedMessage(inner) => assert_eq!(inner, want),
        other => panic!("expected MalformedMessage({want:?}), got {other:?}"),
    }
}

#[track_caller]
fn assert_unknown(e: DriverError, want: u16) {
    match e {
        DriverError::UnknownMessageType { code } => assert_eq!(code, want),
        other => panic!("expected UnknownMessageType {{ code: {want:#06x} }}, got {other:?}"),
    }
}

#[track_caller]
fn assert_violation(e: DriverError, want_received: MessageType, want_expected: MessageType) {
    match e {
        DriverError::ProtocolViolation { received, expected } => {
            assert_eq!((received, expected), (want_received, want_expected))
        }
        other => panic!(
            "expected ProtocolViolation {{ received: {want_received:?}, expected: \
             {want_expected:?} }}, got {other:?}"
        ),
    }
}

#[track_caller]
fn assert_exact_length(e: DriverError, want_field: ExactLengthField, want_actual: usize) {
    match e {
        DriverError::Auth(AuthError::ProtocolViolation(ViolationKind::ExactLength {
            field,
            expected,
            actual,
        })) => assert_eq!((field, expected, actual), (want_field, 32, want_actual)),
        other => panic!(
            "expected Auth(ProtocolViolation(ExactLength {{ field: {want_field:?}, expected: 32, \
             actual: {want_actual} }})), got {other:?}"
        ),
    }
}

/// The peer certificate decodes completely and is followed by `remaining`
/// padding bytes: `NodeCertificate::from_wire_bytes` step 2 (decode with
/// whole-input consumption) reports `Wire(TrailingBytes { remaining })`, and
/// the machine passes it through as `MalformedCertificate`.
#[track_caller]
fn assert_malformed_certificate_trailing(e: DriverError, want_remaining: usize) {
    match e {
        DriverError::Auth(AuthError::MalformedCertificate(mw_identity::Error::Wire(inner))) => {
            assert_eq!(
                inner,
                ProtoError::TrailingBytes {
                    remaining: want_remaining
                }
            )
        }
        other => panic!(
            "expected Auth(MalformedCertificate(Wire(TrailingBytes {{ remaining: \
             {want_remaining} }}))), got {other:?}"
        ),
    }
}

#[track_caller]
fn assert_timeout(e: DriverError) {
    assert!(
        matches!(e, DriverError::HandshakeTimeout),
        "expected HandshakeTimeout, got {e:?}"
    );
}

/// Server-side success: the peer is the raw client, nothing trailing.
#[track_caller]
fn assert_server_ok_clean<S: AsyncRead + AsyncWrite + Unpin, P>(
    m: &Mesh,
    r: Result<AuthenticatedSession<S>, DriverError>,
    peer: &RawPeer<P, usize>,
) {
    let mut h = expect_ok(r);
    assert_eq!(outcome(&mut h).peer_node_id(), m.client.ks.node_id());
    assert_eq!(h.buffered_for_tests(), &[] as &[u8]);
    assert!(peer.log.is_ok(), "raw client failed: {:?}", peer.log);
}

/// Client-side success: the raw server accepted the client's AUTH_CONFIRM.
#[track_caller]
fn assert_client_ok_clean<S: AsyncRead + AsyncWrite + Unpin, P>(
    m: &Mesh,
    r: Result<AuthenticatedSession<S>, DriverError>,
    peer: &RawPeer<P, Option<AuthOutcome>>,
) {
    let mut h = expect_ok(r);
    assert_eq!(outcome(&mut h).peer_node_id(), m.server.ks.node_id());
    assert_eq!(h.buffered_for_tests(), &[] as &[u8]);
    match &peer.log {
        Ok(Some(o)) => assert_eq!(o.peer_node_id(), m.client.ks.node_id()),
        other => panic!("raw server did not authenticate the client: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Fixture controls
// ---------------------------------------------------------------------------

// ADR-017 Pre-authentication resource bounds table; fixture control: the bound constants are the ADR values.
#[test]
fn control_bound_constants_are_the_adr_values() {
    assert_eq!(MAX_AUTH_INIT_BYTES, 4096);
    assert_eq!(MAX_AUTH_RESPONSE_BYTES, 4096);
    assert_eq!(MAX_AUTH_CONFIRM_BYTES, 1024);
    assert_eq!(MAX_CERTIFICATE_WIRE_BYTES, 2048);
    assert_eq!(MAX_PREAUTH_UNPROCESSED_BYTES, 16_384);
}

// wire-registry.md frame layout; fixture control: hand-built headers equal Frame::encode and byte literals.
#[test]
fn control_hand_built_frame_header_matches_frame_encode_and_literal() {
    assert_eq!(
        header(1, CODE_AUTH_INIT, 4097),
        [0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x10, 0x01]
    );
    assert_eq!(
        header(1, CODE_AUTH_RESPONSE, 4097),
        [0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x10, 0x01]
    );
    assert_eq!(
        header(1, CODE_AUTH_CONFIRM, 1025),
        [0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x04, 0x01]
    );
    assert_eq!(
        header(1, CODE_AUTH_INIT, 4096),
        [0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x10, 0x00]
    );
    assert_eq!(
        header(2, CODE_INVALID, u32::MAX),
        [0x00, 0x02, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]
    );
    assert_eq!(
        frame(CODE_HELLO, &[0xAB, 0xCD]),
        [0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0xAB, 0xCD]
    );
    for code in [
        CODE_INVALID,
        CODE_HELLO,
        CODE_AUTH_INIT,
        CODE_AUTH_CONFIRM,
        CODE_NEXT_UNASSIGNED,
        0xFFFF,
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
    assert_eq!(
        Frame::new(WireVersion::V1, MessageType::AuthInit, vec![0xAB])
            .encode()
            .expect("frame encodes"),
        frame(CODE_AUTH_INIT, &[0xAB])
    );
}

// ADR-017 Wire messages (postcard); fixture control: hand-encoded AuthInit equals to_bytes and a byte literal, incl. a 2048-byte certificate.
#[test]
fn control_hand_encoded_auth_init_matches_to_bytes_and_literal() {
    assert_eq!(varint(32), [0x20]);
    assert_eq!(varint(33), [0x21]);
    assert_eq!(varint(31), [0x1F]);
    assert_eq!(varint(2048), [0x80, 0x10]);
    assert_eq!(varint(2049), [0x81, 0x10]);

    let mut literal = vec![0x01, 0x20];
    literal.extend([0xAA; 32]);
    literal.extend([0x02, 0xBB, 0xCC]);
    let hand = encode_auth_init(1, &[0xAA; 32], &[0xBB, 0xCC]);
    assert_eq!(hand, literal);
    let via = AuthInit {
        auth_version: 1,
        client_nonce: bb(&[0xAA; 32]),
        client_certificate: bb(&[0xBB, 0xCC]),
    }
    .to_bytes()
    .expect("encodes");
    assert_eq!(hand, via);

    // A 2048-byte certificate (the bound) encodes the same way, 2084 bytes total.
    let cert = vec![0x00; 2048];
    let hand = encode_auth_init(1, &RAW_CLIENT_NONCE, &cert);
    let via = AuthInit {
        auth_version: 1,
        client_nonce: bb(&RAW_CLIENT_NONCE),
        client_certificate: bb(&cert),
    }
    .to_bytes()
    .expect("encodes at the certificate bound");
    assert_eq!(hand, via);
    assert_eq!(hand.len(), 1 + 1 + 32 + 2 + 2048);
    // The 2049-byte variant differs only in the length varint and one byte, and stays under 4096.
    assert_eq!(
        encode_auth_init(1, &RAW_CLIENT_NONCE, &[0x00; 2049]).len(),
        2085
    );

    // A 33-byte nonce cannot be expressed through the typed API at all.
    assert_eq!(
        BoundedBytes::<32>::from_slice(&[0xAA; 33]).err(),
        Some(ProtoError::BoundExceeded {
            declared: 33,
            max: 32
        })
    );
}

// ADR-017 Wire messages (postcard); fixture control: hand-encoded AuthResponse equals to_bytes and a byte literal.
#[test]
fn control_hand_encoded_auth_response_matches_to_bytes_and_literal() {
    let mut literal = vec![0x01, 0x20];
    literal.extend([0xAA; 32]);
    literal.extend([0x01, 0xBB]); // certificate
    literal.extend([0x01, 0x01, 0x40]); // one signature, Ed25519, 64 bytes
    literal.extend([0xCC; 64]);
    let hand = encode_auth_response(1, &[0xAA; 32], &[0xBB], &[(ED25519, vec![0xCC; 64])]);
    assert_eq!(hand, literal);
    let via = AuthResponse {
        auth_version: 1,
        server_nonce: bb(&[0xAA; 32]),
        server_certificate: bb(&[0xBB]),
        signatures: BoundedVec::new(vec![WireSignature {
            algorithm: ED25519,
            signature: bb(&[0xCC; 64]),
        }])
        .expect("one signature"),
    }
    .to_bytes()
    .expect("encodes");
    assert_eq!(hand, via);
}

// ADR-017 Testing obligations Positive "Mutual authentication"; fixture control: both certificates verify at NOW under the issuer.
#[test]
fn control_fixture_certificates_verify_at_now() {
    let m = mesh();
    for (n, caps) in [(&m.client, &CLIENT_CAPS[..]), (&m.server, &SERVER_CAPS[..])] {
        let cert = NodeCertificate::from_wire_bytes(&n.wire).expect("decodes");
        cert.verify(&public_key(&m.issuer), NOW)
            .expect("verifies at NOW");
        assert_eq!(cert.subject, n.ks.node_id());
        assert_eq!(cert.capabilities, caps.to_vec());
    }
    assert_ne!(m.client.ks.node_id(), m.server.ks.node_id());
    assert_ne!(CLIENT_CAPS.to_vec(), SERVER_CAPS.to_vec());
}

// ---------------------------------------------------------------------------
// 1. Mutual authentication
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations Positive row 1 "Mutual authentication succeeds over tokio::io::duplex ... correct peer NodeId and capabilities".
#[tokio::test(start_paused = true)]
async fn mutual_authentication_succeeds_with_peer_node_ids_and_capabilities() {
    let m = mesh();
    let (c, s) = honest_pair(&m).await;
    let mut c = expect_ok(c);
    let mut s = expect_ok(s);

    assert_eq!(outcome(&mut c).peer_node_id(), m.server.ks.node_id());
    assert_eq!(outcome(&mut s).peer_node_id(), m.client.ks.node_id());
    assert_eq!(outcome(&mut c).capability_codes(), &m.server.caps[..]);
    assert_eq!(outcome(&mut s).capability_codes(), &m.client.caps[..]);
    assert_eq!(outcome(&mut c).authenticated_at(), NOW);
    assert_eq!(outcome(&mut s).authenticated_at(), NOW);
    assert_eq!(c.buffered_for_tests(), &[] as &[u8]);
    assert_eq!(s.buffered_for_tests(), &[] as &[u8]);
}

// ---------------------------------------------------------------------------
// 2. Each message over its payload bound
// ---------------------------------------------------------------------------

// ADR-017 Negative "Each message exceeding its payload bound"; Bounds-before-allocation item 6. AUTH_INIT 4097 at the server, header only.
#[tokio::test(start_paused = true)]
async fn server_auth_init_declared_over_bound_is_limit_exceeded_from_length_prefix() {
    let m = mesh();
    let (r, mut peer) =
        server_vs_raw_client(&m, raw(header(1, CODE_AUTH_INIT, 4097).to_vec()), None).await;
    assert_limit(expect_err(r), 4097, 4096);
    assert_closed(&mut peer.stream).await;

    // A tiny input declaring an enormous length is rejected the same way.
    let (r, _peer) =
        server_vs_raw_client(&m, raw(header(1, CODE_AUTH_INIT, u32::MAX).to_vec()), None).await;
    assert_limit(expect_err(r), u32::MAX as usize, 4096);
}

// ADR-017 Negative "Each message exceeding its payload bound"; control at the AUTH_INIT bound: 4096 zero bytes are read and decoded, not LimitExceeded.
#[tokio::test(start_paused = true)]
async fn server_auth_init_declared_at_bound_is_decoded_not_limit_exceeded() {
    let m = mesh();
    let mut bytes = header(1, CODE_AUTH_INIT, 4096).to_vec();
    bytes.extend(vec![0x00; 4096]);
    let (r, _peer) = server_vs_raw_client(&m, raw(bytes), None).await;
    // Postcard over zeros: auth_version 0, empty nonce, empty certificate (3 bytes), 4093 left.
    assert_malformed(expect_err(r), ProtoError::TrailingBytes { remaining: 4093 });
}

// ADR-017 Negative "Each message exceeding its payload bound"; Bounds-before-allocation item 6. AUTH_RESPONSE 4097 at the client, header only.
#[tokio::test(start_paused = true)]
async fn client_auth_response_declared_over_bound_is_limit_exceeded_from_length_prefix() {
    let m = mesh();
    let (r, mut peer) =
        client_vs_raw_server(&m, raw(header(1, CODE_AUTH_RESPONSE, 4097).to_vec()), false).await;
    assert_limit(expect_err(r), 4097, 4096);
    assert!(peer.log.is_ok(), "raw server failed: {:?}", peer.log);
    assert_closed(&mut peer.stream).await;
}

// ADR-017 Negative "Each message exceeding its payload bound"; control at the AUTH_RESPONSE bound: decoded, not LimitExceeded.
#[tokio::test(start_paused = true)]
async fn client_auth_response_declared_at_bound_is_decoded_not_limit_exceeded() {
    let m = mesh();
    let mut bytes = header(1, CODE_AUTH_RESPONSE, 4096).to_vec();
    bytes.extend(vec![0x00; 4096]);
    let (r, _peer) = client_vs_raw_server(&m, raw(bytes), false).await;
    // Zeros: auth_version, nonce, certificate, signature count (4 bytes), 4092 left.
    assert_malformed(expect_err(r), ProtoError::TrailingBytes { remaining: 4092 });
}

// ADR-017 Negative "Each message exceeding its payload bound"; Bounds-before-allocation item 6. AUTH_CONFIRM 1025 at the server, header only.
#[tokio::test(start_paused = true)]
async fn server_auth_confirm_declared_over_bound_is_limit_exceeded_from_length_prefix() {
    let m = mesh();
    let (r, mut peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(raw(header(1, CODE_AUTH_CONFIRM, 1025).to_vec())),
    )
    .await;
    assert_limit(expect_err(r), 1025, 1024);
    assert!(peer.log.is_ok(), "raw client failed: {:?}", peer.log);
    assert_closed(&mut peer.stream).await;
}

// ADR-017 Negative "Each message exceeding its payload bound"; control at the AUTH_CONFIRM bound: decoded, not LimitExceeded.
#[tokio::test(start_paused = true)]
async fn server_auth_confirm_declared_at_bound_is_decoded_not_limit_exceeded() {
    let m = mesh();
    let mut bytes = header(1, CODE_AUTH_CONFIRM, 1024).to_vec();
    bytes.extend(vec![0x00; 1024]);
    let (r, _peer) = server_vs_raw_client(&m, framed_as(CODE_AUTH_INIT), Some(raw(bytes))).await;
    // Zeros: signature count (1 byte), 1023 left.
    assert_malformed(expect_err(r), ProtoError::TrailingBytes { remaining: 1023 });
}

// ---------------------------------------------------------------------------
// 3. Trailing bytes inside a message
// ---------------------------------------------------------------------------

fn with_trailing_byte(code: u16) -> Script {
    Box::new(move |p, _| {
        let mut payload = p.to_vec();
        payload.push(0x00);
        frame(code, &payload)
    })
}

// ADR-017 Failure behavior "Malformed / truncated message; trailing bytes"; Negative "Trailing bytes after any message". AuthInit at the server.
#[tokio::test(start_paused = true)]
async fn server_auth_init_with_trailing_byte_is_malformed_message() {
    let m = mesh();
    let (r, mut peer) = server_vs_raw_client(&m, with_trailing_byte(CODE_AUTH_INIT), None).await;
    assert_malformed(expect_err(r), ProtoError::TrailingBytes { remaining: 1 });
    assert_closed(&mut peer.stream).await;

    // Control: the same AUTH_INIT without the extra byte.
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(framed_as(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_server_ok_clean(&m, r, &peer);
}

// ADR-017 Failure behavior "Malformed / truncated message; trailing bytes"; Negative "Trailing bytes after any message". AuthResponse at the client.
#[tokio::test(start_paused = true)]
async fn client_auth_response_with_trailing_byte_is_malformed_message() {
    let m = mesh();
    let (r, mut peer) =
        client_vs_raw_server(&m, with_trailing_byte(CODE_AUTH_RESPONSE), false).await;
    assert_malformed(expect_err(r), ProtoError::TrailingBytes { remaining: 1 });
    assert_closed(&mut peer.stream).await;

    // Control: the same AUTH_RESPONSE without the extra byte.
    let (r, peer) = client_vs_raw_server(&m, framed_as(CODE_AUTH_RESPONSE), true).await;
    assert_client_ok_clean(&m, r, &peer);
}

// ADR-017 Negative "Trailing bytes after any message". AuthConfirm at the server (extra byte inside the frame).
#[tokio::test(start_paused = true)]
async fn server_auth_confirm_with_trailing_byte_is_malformed_message() {
    let m = mesh();
    let (r, mut peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(with_trailing_byte(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_malformed(expect_err(r), ProtoError::TrailingBytes { remaining: 1 });
    assert_closed(&mut peer.stream).await;
}

// ---------------------------------------------------------------------------
// 4. Unknown codes, code 0x0000, validation precedence
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Unknown message code"; Negative "Unknown message code" and "Message code 0x0000"; wire-registry allocation rule 3. Server, first message.
#[tokio::test(start_paused = true)]
async fn server_unknown_code_and_code_zero_are_unknown_message_type() {
    let m = mesh();
    // Attack: the honest AUTH_INIT payload under a code that is not AUTH_INIT's.
    for code in [CODE_NEXT_UNASSIGNED, 0xFFFF, CODE_INVALID] {
        let (r, mut peer) = server_vs_raw_client(&m, framed_as(code), None).await;
        assert_unknown(expect_err(r), code);
        assert_closed(&mut peer.stream).await;
    }
    // Control: the same payload under 0x0002.
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(framed_as(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_server_ok_clean(&m, r, &peer);
}

// ADR-017 Failure behavior "Unknown message code"; Negative "Message code 0x0000". Client, instead of AUTH_RESPONSE.
#[tokio::test(start_paused = true)]
async fn client_unknown_code_and_code_zero_are_unknown_message_type() {
    let m = mesh();
    for code in [CODE_NEXT_UNASSIGNED, 0xFFFF, CODE_INVALID] {
        let (r, mut peer) = client_vs_raw_server(&m, framed_as(code), false).await;
        assert_unknown(expect_err(r), code);
        assert_closed(&mut peer.stream).await;
    }
    let (r, peer) = client_vs_raw_server(&m, framed_as(CODE_AUTH_RESPONSE), true).await;
    assert_client_ok_clean(&m, r, &peer);
}

// ADR-017 Failure behavior "Unknown message code"; Negative "Message code 0x0000". Server, instead of AUTH_CONFIRM.
#[tokio::test(start_paused = true)]
async fn server_unknown_code_instead_of_auth_confirm_is_unknown_message_type() {
    let m = mesh();
    for code in [CODE_NEXT_UNASSIGNED, CODE_INVALID] {
        let (r, mut peer) =
            server_vs_raw_client(&m, framed_as(CODE_AUTH_INIT), Some(framed_as(code))).await;
        assert_unknown(expect_err(r), code);
        assert_closed(&mut peer.stream).await;
    }
}

// wire-registry.md "Validation precedence" (code before length); Bounds-before-allocation item 6. Header only, enormous length.
#[tokio::test(start_paused = true)]
async fn message_code_is_checked_before_declared_length() {
    let m = mesh();
    for code in [CODE_NEXT_UNASSIGNED, CODE_INVALID] {
        let (r, _peer) =
            server_vs_raw_client(&m, raw(header(1, code, u32::MAX).to_vec()), None).await;
        assert_unknown(expect_err(r), code);
    }
    // A known code in the wrong phase is also decided before the length.
    let (r, _peer) =
        server_vs_raw_client(&m, raw(header(1, CODE_HELLO, u32::MAX).to_vec()), None).await;
    assert_violation(expect_err(r), MessageType::Hello, MessageType::AuthInit);
}

// wire-registry.md "Validation precedence" step 1 (wire major before code).
#[tokio::test(start_paused = true)]
async fn wire_major_is_checked_before_message_code() {
    let m = mesh();
    for (code, len) in [
        (CODE_INVALID, 0),
        (CODE_NEXT_UNASSIGNED, 0),
        (CODE_AUTH_INIT, u32::MAX),
    ] {
        let (r, _peer) = server_vs_raw_client(&m, raw(header(2, code, len).to_vec()), None).await;
        match expect_err(r) {
            DriverError::UnsupportedWireVersion { major } => assert_eq!(major, 2),
            other => panic!("expected UnsupportedWireVersion {{ major: 2 }}, got {other:?}"),
        }
    }
    // Control: the same header with major 1.
    let (r, _peer) = server_vs_raw_client(&m, raw(header(1, CODE_INVALID, 0).to_vec()), None).await;
    assert_unknown(expect_err(r), CODE_INVALID);
}

// ---------------------------------------------------------------------------
// 5. HELLO and known codes in the wrong phase
// ---------------------------------------------------------------------------

fn hello_frame() -> Script {
    Box::new(|_, _| frame(CODE_HELLO, &hello_payload()))
}

// ADR-017 "Hello in v1 sessions" (Rev 7) "not before AUTH_INIT"; Failure behavior "Known message code in the wrong phase, including any HELLO". Server.
#[tokio::test(start_paused = true)]
async fn server_hello_before_auth_init_is_protocol_violation() {
    let m = mesh();
    // A real Hello payload, and the honest AUTH_INIT payload relabelled 0x0001.
    for attack in [hello_frame(), framed_as(CODE_HELLO)] {
        let (r, mut peer) = server_vs_raw_client(&m, attack, None).await;
        assert_violation(expect_err(r), MessageType::Hello, MessageType::AuthInit);
        assert_closed(&mut peer.stream).await;
    }
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(framed_as(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_server_ok_clean(&m, r, &peer);
}

// ADR-017 "Hello in v1 sessions" (Rev 7) "not between authentication messages". Client receives HELLO instead of AUTH_RESPONSE.
#[tokio::test(start_paused = true)]
async fn client_hello_instead_of_auth_response_is_protocol_violation() {
    let m = mesh();
    for attack in [hello_frame(), framed_as(CODE_HELLO)] {
        let (r, mut peer) = client_vs_raw_server(&m, attack, false).await;
        assert_violation(expect_err(r), MessageType::Hello, MessageType::AuthResponse);
        assert_closed(&mut peer.stream).await;
    }
    let (r, peer) = client_vs_raw_server(&m, framed_as(CODE_AUTH_RESPONSE), true).await;
    assert_client_ok_clean(&m, r, &peer);
}

// ADR-017 "Hello in v1 sessions" (Rev 7) "not between authentication messages". Server receives HELLO instead of AUTH_CONFIRM.
#[tokio::test(start_paused = true)]
async fn server_hello_instead_of_auth_confirm_is_protocol_violation() {
    let m = mesh();
    for attack in [hello_frame(), framed_as(CODE_HELLO)] {
        let (r, mut peer) = server_vs_raw_client(&m, framed_as(CODE_AUTH_INIT), Some(attack)).await;
        assert_violation(expect_err(r), MessageType::Hello, MessageType::AuthConfirm);
        assert_closed(&mut peer.stream).await;
    }
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(framed_as(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_server_ok_clean(&m, r, &peer);
}

// ADR-017 Failure behavior "Out-of-order message" / "Known message code in the wrong phase"; Negative "Out-of-order message". Server, first message.
#[tokio::test(start_paused = true)]
async fn server_known_auth_code_before_auth_init_is_protocol_violation() {
    let m = mesh();
    for (code, received) in [
        (CODE_AUTH_CONFIRM, MessageType::AuthConfirm),
        (CODE_AUTH_RESPONSE, MessageType::AuthResponse),
    ] {
        let (r, mut peer) = server_vs_raw_client(&m, framed_as(code), None).await;
        assert_violation(expect_err(r), received, MessageType::AuthInit);
        assert_closed(&mut peer.stream).await;
    }
}

// ADR-017 Failure behavior "Out-of-order message" / "Known message code in the wrong phase". Client, instead of AUTH_RESPONSE.
#[tokio::test(start_paused = true)]
async fn client_known_auth_code_instead_of_auth_response_is_protocol_violation() {
    let m = mesh();
    for (code, received) in [
        (CODE_AUTH_INIT, MessageType::AuthInit),
        (CODE_AUTH_CONFIRM, MessageType::AuthConfirm),
    ] {
        let (r, mut peer) = client_vs_raw_server(&m, framed_as(code), false).await;
        assert_violation(expect_err(r), received, MessageType::AuthResponse);
        assert_closed(&mut peer.stream).await;
    }
}

// ADR-017 Failure behavior "Out-of-order message" / "Known message code in the wrong phase". Server, instead of AUTH_CONFIRM.
#[tokio::test(start_paused = true)]
async fn server_known_auth_code_instead_of_auth_confirm_is_protocol_violation() {
    let m = mesh();
    for (code, received) in [
        (CODE_AUTH_INIT, MessageType::AuthInit),
        (CODE_AUTH_RESPONSE, MessageType::AuthResponse),
    ] {
        let (r, mut peer) =
            server_vs_raw_client(&m, framed_as(CODE_AUTH_INIT), Some(framed_as(code))).await;
        assert_violation(expect_err(r), received, MessageType::AuthConfirm);
        assert_closed(&mut peer.stream).await;
    }
}

// ADR-017 "Application frames after AUTH_CONFIRM" obligations 1-3, Transition points (server); the T12 half of "HELLO after AUTH_CONFIRM": a coalesced HELLO is not interpreted and stays buffered in the session (its post-auth rejection is in tests/session.rs).
#[tokio::test(start_paused = true)]
async fn server_hello_coalesced_after_auth_confirm_is_returned_unprocessed() {
    let m = mesh();
    let hello = frame(CODE_HELLO, &hello_payload());
    let trailing = hello.clone();
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(Box::new(move |p, _| {
            let mut out = frame(CODE_AUTH_CONFIRM, p);
            out.extend(&trailing);
            out
        })),
    )
    .await;
    let mut h = expect_ok(r);
    assert_eq!(h.buffered_for_tests(), &hello[..]);
    assert_eq!(outcome(&mut h).peer_node_id(), m.client.ks.node_id());
    assert_eq!(h.buffered_for_tests(), &hello[..]);
    assert!(peer.log.is_ok(), "raw client failed: {:?}", peer.log);
}

// ---------------------------------------------------------------------------
// 6. Cumulative pre-authentication bytes
// ---------------------------------------------------------------------------

/// AUTH_CONFIRM followed by padding so the raw client has written exactly
/// `total` bytes; the padding length is recorded in `pad`.
fn confirm_padded_to(total: usize, pad: Rc<Cell<usize>>) -> Script {
    Box::new(move |p, written| {
        let mut out = frame(CODE_AUTH_CONFIRM, p);
        let n = total - written - out.len();
        pad.set(n);
        out.extend(vec![PAD; n]);
        out
    })
}

// ADR-017 "The single buffering rule" (cumulative reading, Rev 7); Negative "Cumulative pre-auth bytes exceeding 16 384". Server at exactly 16 384: passes.
#[tokio::test(start_paused = true)]
async fn server_cumulative_preauth_bytes_at_16384_passes_with_padding_unprocessed() {
    let m = mesh();
    let pad = Rc::new(Cell::new(0));
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(confirm_padded_to(16_384, pad.clone())),
    )
    .await;
    let mut h = expect_ok(r);
    assert_eq!(peer.log.as_ref().ok(), Some(&16_384usize), "{:?}", peer.log);
    assert!(pad.get() > 10_000, "padding dominates: {}", pad.get());
    assert_eq!(outcome(&mut h).peer_node_id(), m.client.ks.node_id());
    assert_eq!(h.buffered_for_tests(), &vec![PAD; pad.get()][..]);
}

// ADR-017 "The single buffering rule" (cumulative reading, Rev 7): "Bytes trailing AUTH_CONFIRM ... count", "no additional post-AUTH_CONFIRM allowance". Server at 16 385: LimitExceeded.
#[tokio::test(start_paused = true)]
async fn server_cumulative_preauth_bytes_at_16385_is_limit_exceeded() {
    let m = mesh();
    let pad = Rc::new(Cell::new(0));
    let (r, mut peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(confirm_padded_to(16_385, pad.clone())),
    )
    .await;
    assert_limit(expect_err(r), 16_385, 16_384);
    assert_eq!(peer.log.as_ref().ok(), Some(&16_385usize), "{:?}", peer.log);
    assert_closed(&mut peer.stream).await;
}

// ADR-017 "The single buffering rule" (cumulative reading, Rev 7). Client at exactly 16 384 (AUTH_RESPONSE plus padding in one write): passes, padding unprocessed.
#[tokio::test(start_paused = true)]
async fn client_cumulative_preauth_bytes_at_16384_passes_with_padding_unprocessed() {
    let m = mesh();
    let pad = Rc::new(Cell::new(0));
    let pad_in = pad.clone();
    let (r, peer) = client_vs_raw_server(
        &m,
        Box::new(move |p, _| {
            let mut out = frame(CODE_AUTH_RESPONSE, p);
            let n = 16_384 - out.len();
            pad_in.set(n);
            out.extend(vec![PAD; n]);
            out
        }),
        true,
    )
    .await;
    let mut h = expect_ok(r);
    assert!(pad.get() > 10_000, "padding dominates: {}", pad.get());
    assert_eq!(outcome(&mut h).peer_node_id(), m.server.ks.node_id());
    assert_eq!(h.buffered_for_tests(), &vec![PAD; pad.get()][..]);
    match &peer.log {
        Ok(Some(o)) => assert_eq!(o.peer_node_id(), m.client.ks.node_id()),
        other => panic!("raw server did not authenticate the client: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 7. Nonce exact length
// ---------------------------------------------------------------------------

/// The honest AUTH_INIT re-encoded by hand with its nonce transformed.
fn init_with_nonce(f: fn(&[u8]) -> Vec<u8>) -> Script {
    Box::new(move |p, _| {
        let i = AuthInit::from_bytes(p).expect("honest AUTH_INIT decodes");
        let honest = encode_auth_init(
            i.auth_version,
            i.client_nonce.as_slice(),
            i.client_certificate.as_slice(),
        );
        assert_eq!(honest, p, "hand encoder reproduces the honest AUTH_INIT");
        let nonce = f(i.client_nonce.as_slice());
        frame(
            CODE_AUTH_INIT,
            &encode_auth_init(i.auth_version, &nonce, i.client_certificate.as_slice()),
        )
    })
}

/// The honest AUTH_RESPONSE re-encoded by hand with its nonce transformed.
fn response_with_nonce(f: fn(&[u8]) -> Vec<u8>) -> Script {
    Box::new(move |p, _| {
        let r = AuthResponse::from_bytes(p).expect("honest AUTH_RESPONSE decodes");
        let sigs = sigs_of(&r.signatures);
        let honest = encode_auth_response(
            r.auth_version,
            r.server_nonce.as_slice(),
            r.server_certificate.as_slice(),
            &sigs,
        );
        assert_eq!(
            honest, p,
            "hand encoder reproduces the honest AUTH_RESPONSE"
        );
        let nonce = f(r.server_nonce.as_slice());
        frame(
            CODE_AUTH_RESPONSE,
            &encode_auth_response(
                r.auth_version,
                &nonce,
                r.server_certificate.as_slice(),
                &sigs,
            ),
        )
    })
}

fn nonce_33(n: &[u8]) -> Vec<u8> {
    let mut v = n.to_vec();
    v.push(0x5A);
    v
}

fn nonce_31(n: &[u8]) -> Vec<u8> {
    n[..31].to_vec()
}

fn nonce_same(n: &[u8]) -> Vec<u8> {
    n.to_vec()
}

// ADR-017 Exact-length validation; Failure behavior "Exact-length field with wrong length"; Negative "Exact-length field with 31 or 33 bytes". Server, client_nonce.
#[tokio::test(start_paused = true)]
async fn server_client_nonce_of_33_or_31_bytes_is_exact_length_violation() {
    let m = mesh();
    for (f, actual) in [(nonce_33 as fn(&[u8]) -> Vec<u8>, 33), (nonce_31, 31)] {
        let (r, mut peer) = server_vs_raw_client(&m, init_with_nonce(f), None).await;
        assert_exact_length(expect_err(r), ExactLengthField::ClientNonce, actual);
        assert_closed(&mut peer.stream).await;
    }
    // Control: the same hand encoding with the 32-byte nonce.
    let (r, peer) = server_vs_raw_client(
        &m,
        init_with_nonce(nonce_same),
        Some(framed_as(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_server_ok_clean(&m, r, &peer);
}

// ADR-017 Exact-length validation; Negative "Exact-length field with 31 or 33 bytes". Client, server_nonce.
#[tokio::test(start_paused = true)]
async fn client_server_nonce_of_33_or_31_bytes_is_exact_length_violation() {
    let m = mesh();
    for (f, actual) in [(nonce_33 as fn(&[u8]) -> Vec<u8>, 33), (nonce_31, 31)] {
        let (r, mut peer) = client_vs_raw_server(&m, response_with_nonce(f), false).await;
        assert_exact_length(expect_err(r), ExactLengthField::ServerNonce, actual);
        assert_closed(&mut peer.stream).await;
    }
    let (r, peer) = client_vs_raw_server(&m, response_with_nonce(nonce_same), true).await;
    assert_client_ok_clean(&m, r, &peer);
}

// ---------------------------------------------------------------------------
// 8. Oversized certificate
// ---------------------------------------------------------------------------

/// The honest certificate followed by zero padding up to `len` bytes.
fn padded_cert(cert: &[u8], len: usize) -> Vec<u8> {
    assert!(cert.len() < len, "honest certificate is shorter than {len}");
    let mut out = cert.to_vec();
    out.resize(len, 0x00);
    out
}

/// The honest AUTH_INIT with its certificate padded to `len` bytes.
fn init_with_cert_len(len: usize) -> Script {
    Box::new(move |p, _| {
        let i = AuthInit::from_bytes(p).expect("honest AUTH_INIT decodes");
        frame(
            CODE_AUTH_INIT,
            &encode_auth_init(
                i.auth_version,
                i.client_nonce.as_slice(),
                &padded_cert(i.client_certificate.as_slice(), len),
            ),
        )
    })
}

/// The honest AUTH_RESPONSE with its certificate padded to `len` bytes.
fn response_with_cert_len(len: usize) -> Script {
    Box::new(move |p, _| {
        let r = AuthResponse::from_bytes(p).expect("honest AUTH_RESPONSE decodes");
        frame(
            CODE_AUTH_RESPONSE,
            &encode_auth_response(
                r.auth_version,
                r.server_nonce.as_slice(),
                &padded_cert(r.server_certificate.as_slice(), len),
                &sigs_of(&r.signatures),
            ),
        )
    })
}

// ADR-017 Negative "Certificate exceeding MAX_CERTIFICATE_WIRE_BYTES -> LimitExceeded (driver-owned, Rev 7)". Server, client_certificate 2049 in an AUTH_INIT under 4096.
#[tokio::test(start_paused = true)]
async fn server_client_certificate_over_2048_bytes_is_limit_exceeded() {
    let m = mesh();
    let (r, mut peer) = server_vs_raw_client(&m, init_with_cert_len(2049), None).await;
    assert_limit(expect_err(r), 2049, 2048);
    assert_closed(&mut peer.stream).await;

    // Control at 2048, same padded certificate one byte shorter: passes the
    // bound and reaches certificate decoding, which finds the padding.
    let (r, _peer) = server_vs_raw_client(&m, init_with_cert_len(2048), None).await;
    assert_malformed_certificate_trailing(expect_err(r), 2048 - m.client.wire.len());
}

// ADR-017 Negative "Certificate exceeding MAX_CERTIFICATE_WIRE_BYTES -> LimitExceeded (driver-owned, Rev 7)". Client, server_certificate 2049.
#[tokio::test(start_paused = true)]
async fn client_server_certificate_over_2048_bytes_is_limit_exceeded() {
    let m = mesh();
    let (r, mut peer) = client_vs_raw_server(&m, response_with_cert_len(2049), false).await;
    assert_limit(expect_err(r), 2049, 2048);
    assert_closed(&mut peer.stream).await;

    let (r, _peer) = client_vs_raw_server(&m, response_with_cert_len(2048), false).await;
    assert_malformed_certificate_trailing(expect_err(r), 2048 - m.server.wire.len());
}

// ---------------------------------------------------------------------------
// 9. Handshake timeout
// ---------------------------------------------------------------------------

// ADR-017 Failure behavior "Authentication not complete within the driver handshake timeout (Rev 7) -> HandshakeTimeout"; Timeouts. Server, silent client.
#[tokio::test(start_paused = true)]
async fn server_with_silent_client_is_handshake_timeout_and_connection_closed() {
    let m = mesh();
    let started = Instant::now();
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.server, &m.issuer);
    // The client completes TLS, then sends nothing.
    let (r, client) = tokio::join!(
        authenticate_server(
            &cfg,
            accept(server_tls, server_io),
            |s| s.channel_binding(),
            NOW
        ),
        connect(client_config(), localhost(), client_io)
    );
    assert_timeout(expect_err(r));
    assert_elapsed_is_timeout(started);
    let mut client = client.expect("client TLS handshake completes");
    assert_closed(&mut client).await;

    // Control: a client that completes within the timeout.
    let (r, peer) = server_vs_raw_client(
        &m,
        framed_as(CODE_AUTH_INIT),
        Some(framed_as(CODE_AUTH_CONFIRM)),
    )
    .await;
    assert_server_ok_clean(&m, r, &peer);
}

// ADR-017 Failure behavior "... handshake timeout (Rev 7) -> HandshakeTimeout"; Timeouts. Client, server that never answers AUTH_INIT.
#[tokio::test(start_paused = true)]
async fn client_with_silent_server_is_handshake_timeout_and_connection_closed() {
    let m = mesh();
    let started = Instant::now();
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.client, &m.issuer);
    // The server completes TLS, then never answers AUTH_INIT.
    let (r, server) = tokio::join!(
        authenticate_client(
            &cfg,
            connect(client_config(), localhost(), client_io),
            |s| s.channel_binding(),
            NOW
        ),
        accept(server_tls, server_io)
    );
    assert_timeout(expect_err(r));
    assert_elapsed_is_timeout(started);
    let mut server = server.expect("server TLS handshake completes");
    // The client did send its AUTH_INIT; after that, only closure.
    let (h, _) = read_frame(&mut server).await.expect("AUTH_INIT was sent");
    expect_code(&h, CODE_AUTH_INIT).expect("first frame is AUTH_INIT");
    assert_closed(&mut server).await;
}

#[track_caller]
fn assert_elapsed_is_timeout(started: Instant) {
    let elapsed = started.elapsed();
    assert!(
        elapsed >= TIMEOUT && elapsed < TIMEOUT + Duration::from_secs(1),
        "timed out after {elapsed:?}, configured {TIMEOUT:?}"
    );
}

/// Everything readable from a raw (non-TLS) duplex end until EOF.
async fn read_to_eof(s: &mut DuplexStream) -> Vec<u8> {
    let mut out = Vec::new();
    s.read_to_end(&mut out)
        .await
        .expect("raw duplex read succeeds");
    out
}

// ADR-017 Timeouts (Rev 7): "one handshake timeout, measured from TLS handshake start to its transition point". A peer that stalls inside the TLS handshake.
#[tokio::test(start_paused = true)]
async fn handshake_timeout_covers_the_tls_handshake() {
    let m = mesh();

    // Server: the peer never sends a ClientHello.
    let started = Instant::now();
    let (mut client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.server, &m.issuer);
    let r = authenticate_server(
        &cfg,
        accept(server_tls, server_io),
        |s| s.channel_binding(),
        NOW,
    )
    .await;
    assert_timeout(expect_err(r));
    assert_elapsed_is_timeout(started);
    // Closed, and the server sent nothing at all.
    assert_eq!(read_to_eof(&mut client_io).await, Vec::<u8>::new());

    // Client: the peer reads the ClientHello and never answers.
    let started = Instant::now();
    let (client_io, mut server_io, _server_tls) = tls_parts();
    let cfg = config(&m.client, &m.issuer);
    let r = authenticate_client(
        &cfg,
        connect(client_config(), localhost(), client_io),
        |s| s.channel_binding(),
        NOW,
    )
    .await;
    assert_timeout(expect_err(r));
    assert_elapsed_is_timeout(started);
    // Only the ClientHello was sent, then closure. RFC 8446 5.1 / 4:
    // record type 22 (handshake), then handshake type 1 (client_hello).
    let sent = read_to_eof(&mut server_io).await;
    assert!(
        sent.len() > 5,
        "ClientHello record expected, got {sent:02x?}"
    );
    assert_eq!((sent[0], sent[5]), (0x16, 0x01), "got {sent:02x?}");

    // The TLS handshake time counts. Server driver starts at t=0; the client
    // starts 11 s later, so the server is still in TLS at 10 s.
    let (_c, s) = delayed_pair(&m, TIMEOUT + Duration::from_secs(1), Duration::ZERO).await;
    assert_timeout(expect_err(s));
    // Client driver starts at t=0; the server answers the ClientHello 11 s later.
    let (c, _s) = delayed_pair(&m, Duration::ZERO, TIMEOUT + Duration::from_secs(1)).await;
    assert_timeout(expect_err(c));

    // Controls: the same delays at 9 s complete inside the timeout.
    let (c, s) = delayed_pair(&m, TIMEOUT - Duration::from_secs(1), Duration::ZERO).await;
    assert_eq!(
        outcome(&mut expect_ok(s)).peer_node_id(),
        m.client.ks.node_id()
    );
    assert_eq!(
        outcome(&mut expect_ok(c)).peer_node_id(),
        m.server.ks.node_id()
    );
    let (c, s) = delayed_pair(&m, Duration::ZERO, TIMEOUT - Duration::from_secs(1)).await;
    assert_eq!(
        outcome(&mut expect_ok(s)).peer_node_id(),
        m.client.ks.node_id()
    );
    assert_eq!(
        outcome(&mut expect_ok(c)).peer_node_id(),
        m.server.ks.node_id()
    );
}

// ADR-017 Failure behavior "Fail closed, always"; Timeouts: a deadline that overflows the clock must not mean "no timeout". Duration::MAX, silent peers.
//
// Runs on its own paused current-thread runtime in a separate thread, and
// the test thread waits at most 20 s of real time for it. That bound only
// turns a hang into a failure; a passing run returns as soon as the virtual
// clock reaches the driver's deadline. It exists because tokio 1.54's
// fallback for an overflowing `timeout` deadline does not fire under paused
// time (measured during T12: `timeout(Duration::MAX, pending())` never
// returns, while explicit 3, 10 and 30 year timeouts do).
#[test]
fn duration_max_handshake_timeout_still_expires() {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime builds");
        rt.block_on(duration_max_scenario());
        let _ = tx.send(());
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            // The scenario panicked: surface its assertion message.
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
            panic!("scenario thread ended without reporting");
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "driver with handshake_timeout = Duration::MAX never returned under paused time: \
             an overflowing deadline behaved as no timeout"
        ),
    }
}

async fn duration_max_scenario() {
    let m = mesh();

    let mut cfg = config(&m.server, &m.issuer);
    cfg.handshake_timeout = Duration::MAX;
    let started = Instant::now();
    let (mut client_io, server_io, server_tls) = tls_parts();
    let r = authenticate_server(
        &cfg,
        accept(server_tls, server_io),
        |s| s.channel_binding(),
        NOW,
    )
    .await;
    assert_timeout(expect_err(r));
    assert!(started.elapsed() > TIMEOUT, "{:?}", started.elapsed());
    assert_eq!(read_to_eof(&mut client_io).await, Vec::<u8>::new());

    let mut cfg = config(&m.client, &m.issuer);
    cfg.handshake_timeout = Duration::MAX;
    let (client_io, server_io, server_tls) = tls_parts();
    // The server completes TLS, then never answers AUTH_INIT.
    let (r, server) = tokio::join!(
        authenticate_client(
            &cfg,
            connect(client_config(), localhost(), client_io),
            |s| s.channel_binding(),
            NOW
        ),
        accept(server_tls, server_io)
    );
    assert_timeout(expect_err(r));
    let mut server = server.expect("server TLS handshake completes");
    let (h, _) = read_frame(&mut server).await.expect("AUTH_INIT was sent");
    expect_code(&h, CODE_AUTH_INIT).expect("first frame is AUTH_INIT");
    assert_closed(&mut server).await;
}

// ADR-017 INV-1 "TLS <=1.2 never reaches authentication"; Negative "TLS 1.2 offered | refused before authentication". Driver server, TLS 1.2-only ClientHello.
#[tokio::test(start_paused = true)]
async fn tls12_only_client_is_tls_handshake_error_before_authentication() {
    let m = mesh();
    mw_transport::install_default_provider();
    let tls12 = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(
            mw_transport::verify::AcceptAnyServerCert::new(),
        ))
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(tls12), localhost())
        .expect("TLS 1.2 client builds");
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).expect("ClientHello encodes");
    assert_eq!((hello[0], hello[5]), (0x16, 0x01), "ClientHello record");

    let (mut client_io, server_io, server_tls) = tls_parts();
    client_io
        .write_all(&hello)
        .await
        .expect("ClientHello written");
    let cfg = config(&m.server, &m.issuer);
    let r = authenticate_server(
        &cfg,
        accept(server_tls, server_io),
        |_| -> mw_transport::Result<ChannelBinding> {
            panic!("channel binding requested: authentication was reached")
        },
        NOW,
    )
    .await;
    match expect_err(r) {
        DriverError::TlsHandshake(mw_transport::Error::Handshake(io)) => {
            let inner = io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
            assert_eq!(
                inner,
                Some(&rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::Tls12NotOfferedOrEnabled
                )),
                "{io:?}"
            );
        }
        other => panic!("expected TlsHandshake(Handshake(_)), got {other:?}"),
    }
}

// ADR-017 Failure behavior row "Exporter unavailable or wrong length"; control for the TLS 1.2 test: the same raw-socket setup with a TLS 1.3 client reaches the binding step.
#[tokio::test(start_paused = true)]
async fn tls13_client_reaches_channel_binding_step() {
    let m = mesh();
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.server, &m.issuer);
    let (r, _client) = tokio::join!(
        authenticate_server(
            &cfg,
            accept(server_tls, server_io),
            |_| -> mw_transport::Result<ChannelBinding> {
                Err(mw_transport::Error::ChannelBindingLength {
                    expected: 32,
                    actual: 0,
                })
            },
            NOW
        ),
        connect(client_config(), localhost(), client_io)
    );
    let e = expect_err(r);
    assert!(
        matches!(
            e,
            DriverError::ChannelBindingUnavailable(mw_transport::Error::ChannelBindingLength {
                expected: 32,
                actual: 0
            })
        ),
        "expected ChannelBindingUnavailable(ChannelBindingLength {{ 32, 0 }}), got {e:?}"
    );
}

// ---------------------------------------------------------------------------
// Channel binding unavailable
// ---------------------------------------------------------------------------

/// Driver server whose binding closure returns `err`; the TLS client peer
/// must then see closure with nothing sent.
async fn server_with_binding_error(m: &Mesh, err: mw_transport::Error) -> DriverError {
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.server, &m.issuer);
    let (r, client) = tokio::join!(
        authenticate_server(
            &cfg,
            accept(server_tls, server_io),
            move |_| -> mw_transport::Result<ChannelBinding> { Err(err) },
            NOW
        ),
        connect(client_config(), localhost(), client_io)
    );
    let mut client = client.expect("client TLS handshake completes");
    let e = expect_err(r);
    assert_closed(&mut client).await;
    e
}

/// Driver client whose binding closure returns `err`.
async fn client_with_binding_error(m: &Mesh, err: mw_transport::Error) -> DriverError {
    let (client_io, server_io, server_tls) = tls_parts();
    let cfg = config(&m.client, &m.issuer);
    let (r, server) = tokio::join!(
        authenticate_client(
            &cfg,
            connect(client_config(), localhost(), client_io),
            move |_| -> mw_transport::Result<ChannelBinding> { Err(err) },
            NOW
        ),
        accept(server_tls, server_io)
    );
    let mut server = server.expect("server TLS handshake completes");
    let e = expect_err(r);
    assert_closed(&mut server).await;
    e
}

// ADR-017 Failure behavior "Exporter unavailable or wrong length -> ChannelBindingUnavailable"; Division of responsibility (driver): both mw-transport errors map. Server.
#[tokio::test(start_paused = true)]
async fn server_channel_binding_errors_are_channel_binding_unavailable() {
    let m = mesh();
    let e = server_with_binding_error(
        &m,
        mw_transport::Error::ChannelBindingLength {
            expected: 32,
            actual: 31,
        },
    )
    .await;
    assert!(
        matches!(
            e,
            DriverError::ChannelBindingUnavailable(mw_transport::Error::ChannelBindingLength {
                expected: 32,
                actual: 31
            })
        ),
        "expected ChannelBindingUnavailable(ChannelBindingLength {{ 32, 31 }}), got {e:?}"
    );

    let e = server_with_binding_error(
        &m,
        mw_transport::Error::ChannelBindingUnavailable(rustls::Error::HandshakeNotComplete),
    )
    .await;
    assert!(
        matches!(
            e,
            DriverError::ChannelBindingUnavailable(mw_transport::Error::ChannelBindingUnavailable(
                rustls::Error::HandshakeNotComplete
            ))
        ),
        "expected ChannelBindingUnavailable(ChannelBindingUnavailable(HandshakeNotComplete)), \
         got {e:?}"
    );
}

// ADR-017 Failure behavior "Exporter unavailable or wrong length -> ChannelBindingUnavailable". Client; nothing is sent before the failure.
#[tokio::test(start_paused = true)]
async fn client_channel_binding_errors_are_channel_binding_unavailable() {
    let m = mesh();
    let e = client_with_binding_error(
        &m,
        mw_transport::Error::ChannelBindingLength {
            expected: 32,
            actual: 33,
        },
    )
    .await;
    assert!(
        matches!(
            e,
            DriverError::ChannelBindingUnavailable(mw_transport::Error::ChannelBindingLength {
                expected: 32,
                actual: 33
            })
        ),
        "expected ChannelBindingUnavailable(ChannelBindingLength {{ 32, 33 }}), got {e:?}"
    );

    let e = client_with_binding_error(
        &m,
        mw_transport::Error::ChannelBindingUnavailable(rustls::Error::HandshakeNotComplete),
    )
    .await;
    assert!(
        matches!(
            e,
            DriverError::ChannelBindingUnavailable(mw_transport::Error::ChannelBindingUnavailable(
                rustls::Error::HandshakeNotComplete
            ))
        ),
        "expected ChannelBindingUnavailable(ChannelBindingUnavailable(HandshakeNotComplete)), \
         got {e:?}"
    );
}
