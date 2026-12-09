//! ADR-017 TLS configuration hardening (Slice 5b, task T11).
//!
//! Covers ADR-017 §Resumption and 0-RTT ("Both disabled for the PoC,
//! enforced in rustls configuration and covered by a test"), §Security
//! invariants INV-1 ("TLS 1.3 is a prerequisite; TLS <=1.2 never reaches
//! authentication"), and the §Testing obligations Negative rows
//! "TLS 1.2 offered | refused before authentication" and
//! "Resumption or 0-RTT enabled | configuration rejected".
//!
//! Split of evidence for "configuration rejected":
//! - this file proves the configurations `client_config()` and
//!   `server_config()` build have resumption, 0-RTT, and TLS 1.2 off, both by
//!   inspection (through `get_ref()`) and behaviorally (full handshakes only,
//!   TLS 1.2 peers refused);
//! - `tests/hardened_config_gate.rs` proves `connect`/`accept` reject any
//!   other configuration at compile time (raw rustls configs do not
//!   type-check, and the hardened newtypes cannot be built from one).
//!
//! Because `connect`/`accept` now only take hardened configs, every
//! non-hardened peer here (TLS 1.2-only, rustls-default resumption-capable)
//! is driven directly with `tokio_rustls::TlsConnector` / `TlsAcceptor`, and
//! its failure is asserted through the inner `rustls::Error` carried by the
//! `io::Error`.
//!
//! rustls 0.23 keeps `ClientConfig::supports_version` /
//! `ServerConfig::supports_version` crate-private, so the TLS 1.3-only
//! restriction is proven behaviorally (handshakes against TLS 1.2-only
//! peers) rather than by inspecting the config.
//!
//! Every handshake runs over `tokio::io::duplex` with both sides joined on
//! the same task: deterministic, no timers, no sockets.

use std::io;
use std::sync::Arc;

use mw_transport::verify::AcceptAnyServerCert;
use mw_transport::{
    Error, HardenedClientConfig, HardenedServerConfig, accept, client_config, connect,
    server_config,
};
use rustls::pki_types::ServerName;
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, HandshakeKind, PeerIncompatible,
    ProtocolVersion, ServerConfig, ServerConnection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type RawClientStream = tokio_rustls::client::TlsStream<DuplexStream>;
type RawServerStream = tokio_rustls::server::TlsStream<DuplexStream>;

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").expect("valid server name")
}

fn mw_server_config() -> HardenedServerConfig {
    let (cert, key) = mw_transport::devcert::generate().expect("throwaway cert generates");
    server_config(cert, key).expect("server config builds")
}

/// Test-local client offering exactly `versions`, with the same permissive
/// verifier `client_config()` uses, so the protocol version (and the rustls
/// default resumption settings) is the only difference from `client_config()`.
fn client_with_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    mw_transport::install_default_provider();
    Arc::new(
        ClientConfig::builder_with_protocol_versions(versions)
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert::new()))
            .with_no_client_auth(),
    )
}

/// Test-local server accepting exactly `versions`, rustls defaults otherwise
/// (default session storage and `send_tls13_tickets`, i.e. resumption ON).
fn server_with_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    mw_transport::install_default_provider();
    let (cert, key) = mw_transport::devcert::generate().expect("throwaway cert generates");
    Arc::new(
        ServerConfig::builder_with_protocol_versions(versions)
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("test-local server config builds"),
    )
}

async fn raw_connect(cfg: Arc<ClientConfig>, io: DuplexStream) -> io::Result<RawClientStream> {
    TlsConnector::from(cfg).connect(localhost(), io).await
}

async fn raw_accept(cfg: Arc<ServerConfig>, io: DuplexStream) -> io::Result<RawServerStream> {
    TlsAcceptor::from(cfg).accept(io).await
}

/// The rustls error carried inside an io::Error, if any.
fn rustls_in_io(io: &io::Error) -> Option<&rustls::Error> {
    io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>())
}

/// The rustls error carried inside an `Error::Handshake` io::Error, if any.
fn inner_rustls(err: &Error) -> Option<&rustls::Error> {
    match err {
        Error::Handshake(io) => rustls_in_io(io),
        _ => None,
    }
}

/// One application byte each way, each read by the peer. On TLS 1.3 any
/// NewSessionTicket the server sends after the handshake precedes its
/// first application record, so the client's read processes it.
async fn round_trip<C, S>(client: &mut C, server: &mut S)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(&[0x5A]).await.expect("client writes");
    client.flush().await.expect("client flushes");
    let mut b = [0u8; 1];
    server.read_exact(&mut b).await.expect("server reads");
    assert_eq!(b, [0x5A]);
    server.write_all(&[0xA5]).await.expect("server writes");
    server.flush().await.expect("server flushes");
    client.read_exact(&mut b).await.expect("client reads");
    assert_eq!(b, [0xA5]);
}

fn kinds(
    c: &ClientConnection,
    s: &ServerConnection,
) -> (Option<HandshakeKind>, Option<HandshakeKind>) {
    (c.handshake_kind(), s.handshake_kind())
}

// ---------------------------------------------------------------------------
// INV-1 / "TLS 1.2 offered | refused before authentication"
// ---------------------------------------------------------------------------

// ADR-017 §Testing obligations, Negative row "TLS 1.2 offered | refused before authentication"; INV-1
#[tokio::test]
async fn tls12_only_client_is_refused_by_server_config_before_any_application_byte() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        raw_connect(client_with_versions(&[&rustls::version::TLS12]), client_io),
        accept(mw_server_config(), server_io)
    );

    // The server never yields an Unauthenticated stream, so no application
    // read (and therefore no authentication message) is possible.
    let server_err = server.err().expect("server must not produce a stream");
    assert!(
        matches!(server_err, Error::Handshake(_)),
        "server: {server_err:?}"
    );
    let client_err = client.err().expect("client must not produce a stream");

    // The refusal is a protocol-version refusal on both ends: the server
    // sees only a TLS 1.2 offer with TLS 1.2 disabled, and the client
    // receives the protocol_version alert (RFC 8446 §4.2.1).
    assert_eq!(
        inner_rustls(&server_err),
        Some(&rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled
        )),
        "server: {server_err:?}"
    );
    assert_eq!(
        rustls_in_io(&client_err),
        Some(&rustls::Error::AlertReceived(
            AlertDescription::ProtocolVersion
        )),
        "client: {client_err:?}"
    );
}

// ADR-017 §Testing obligations, Negative row "TLS 1.2 offered" (control: differs only in protocol version)
#[tokio::test]
async fn tls13_only_client_with_same_verifier_completes_against_server_config() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        raw_connect(client_with_versions(&[&rustls::version::TLS13]), client_io),
        accept(mw_server_config(), server_io)
    );
    let mut client = client.expect("TLS 1.3 client handshake completes");
    let mut server = server.expect("server handshake completes");
    assert_eq!(
        server.get_ref().get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    round_trip(&mut client, &mut server).await;
}

// ADR-017 INV-1 (client side: client_config never offers or accepts TLS 1.2)
#[tokio::test]
async fn client_config_refuses_tls12_only_server() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        connect(client_config(), localhost(), client_io),
        raw_accept(server_with_versions(&[&rustls::version::TLS12]), server_io)
    );
    let client_err = client.err().expect("client must not produce a stream");
    assert!(
        matches!(client_err, Error::Handshake(_)),
        "client: {client_err:?}"
    );
    let server_err = server.err().expect("server must not produce a stream");
    // The TLS 1.2-only server has TLS 1.2 enabled, so its "not offered or
    // enabled" verdict means client_config's ClientHello offered no TLS 1.2.
    assert_eq!(
        rustls_in_io(&server_err),
        Some(&rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled
        )),
        "server: {server_err:?}"
    );
    assert_eq!(
        inner_rustls(&client_err),
        Some(&rustls::Error::AlertReceived(
            AlertDescription::ProtocolVersion
        )),
        "client: {client_err:?}"
    );
}

// ADR-017 INV-1 (fixture control: the TLS 1.2-only test client really offers
// TLS 1.2. Against a TLS 1.2-enabled server, differing from server_config only
// in the version set, the server gets past version negotiation instead of
// refusing the ClientHello with PeerIncompatible(Tls12NotOfferedOrEnabled).
// With rustls-rustcrypto 0.0.2-alpha the TLS 1.2 handshake then fails on the
// client with General("TLS 1.2 is disabled in this configuration"), which the
// client signals as a handshake_failure alert; that later failure is a
// provider limitation, not part of INV-1. Both inner errors are asserted.)
#[tokio::test]
async fn tls12_client_hello_passes_version_negotiation_on_a_tls12_server() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        raw_connect(client_with_versions(&[&rustls::version::TLS12]), client_io),
        raw_accept(server_with_versions(&[&rustls::version::TLS12]), server_io)
    );
    let server_err = server.err().expect("provider cannot complete TLS 1.2");
    assert_eq!(
        rustls_in_io(&server_err),
        Some(&rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure
        )),
        "server: {server_err:?}"
    );
    let client_err = client.err().expect("provider cannot complete TLS 1.2");
    assert_eq!(
        rustls_in_io(&client_err),
        Some(&rustls::Error::General(
            "TLS 1.2 is disabled in this configuration".to_string()
        )),
        "client: {client_err:?}"
    );
}

// ---------------------------------------------------------------------------
// §Resumption and 0-RTT / "Resumption or 0-RTT enabled | configuration rejected"
// ---------------------------------------------------------------------------

// ADR-017 §Resumption and 0-RTT; Negative row "Resumption or 0-RTT enabled" (client config)
#[test]
fn client_config_disables_early_data() {
    let cfg: HardenedClientConfig = client_config();
    assert!(
        !cfg.get_ref().enable_early_data,
        "0-RTT must be disabled on the client"
    );
}

// ADR-017 §Resumption and 0-RTT; Negative row "Resumption or 0-RTT enabled" (server config)
#[test]
fn server_config_disables_resumption_and_early_data() {
    let hardened = mw_server_config();
    let cfg = hardened.get_ref();
    assert_eq!(
        cfg.max_early_data_size, 0,
        "server must accept no 0-RTT data"
    );
    assert_eq!(
        cfg.send_tls13_tickets, 0,
        "server must send no TLS 1.3 tickets"
    );
    assert!(
        !cfg.session_storage.can_cache(),
        "server must not cache sessions"
    );
    assert!(
        !cfg.ticketer.enabled(),
        "server ticketer must produce no tickets"
    );
    assert!(!cfg.send_half_rtt_data, "server must send no 0.5-RTT data");
}

// ADR-017 §Resumption and 0-RTT (control: the same checks flag rustls defaults,
// so the assertions above are not vacuous)
#[test]
fn default_server_config_would_fail_the_resumption_checks() {
    let cfg = server_with_versions(&[&rustls::version::TLS13]);
    assert!(cfg.send_tls13_tickets > 0, "rustls default sends tickets");
    assert!(
        cfg.session_storage.can_cache(),
        "rustls default caches sessions"
    );
}

// ADR-017 §Resumption and 0-RTT ("Both disabled ... covered by a test"): second connection is a full handshake
#[tokio::test]
async fn second_connection_from_shared_configs_is_a_full_handshake() {
    let client_cfg = client_config();
    let server_cfg = mw_server_config();

    for attempt in 1..=2 {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connect(client_cfg.clone(), localhost(), client_io),
            accept(server_cfg.clone(), server_io)
        );
        let mut client = client.expect("client handshake completes");
        let mut server = server.expect("server handshake completes");
        assert_eq!(
            kinds(client.get_ref().get_ref().1, server.get_ref().get_ref().1),
            (Some(HandshakeKind::Full), Some(HandshakeKind::Full)),
            "attempt {attempt} must be a full handshake on both sides"
        );
        round_trip(&mut client, &mut server).await;
    }
}

// ADR-017 §Resumption and 0-RTT (detector control: with rustls default
// resumption on both sides and this provider, the second handshake IS
// Resumed, so the full-handshake tests can observe resumption if it happened)
#[tokio::test]
async fn detector_control_default_configs_resume_on_second_connection() {
    let client_cfg = client_with_versions(&[&rustls::version::TLS13]);
    let server_cfg = server_with_versions(&[&rustls::version::TLS13]);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        raw_connect(client_cfg.clone(), client_io),
        raw_accept(server_cfg.clone(), server_io)
    );
    let (mut client, mut server) = (client.expect("first client"), server.expect("first server"));
    assert_eq!(
        kinds(client.get_ref().1, server.get_ref().1),
        (Some(HandshakeKind::Full), Some(HandshakeKind::Full))
    );
    round_trip(&mut client, &mut server).await;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        raw_connect(client_cfg, client_io),
        raw_accept(server_cfg, server_io)
    );
    let (client, server) = (
        client.expect("second client"),
        server.expect("second server"),
    );
    assert_eq!(
        kinds(client.get_ref().1, server.get_ref().1),
        (Some(HandshakeKind::Resumed), Some(HandshakeKind::Resumed))
    );
}

// ADR-017 §Resumption and 0-RTT: server_config alone refuses resumption even
// when the client would resume (isolates the server side)
#[tokio::test]
async fn server_config_forces_full_handshake_for_resumption_capable_client() {
    let client_cfg = client_with_versions(&[&rustls::version::TLS13]);
    let server_cfg = mw_server_config();
    for attempt in 1..=2 {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            raw_connect(client_cfg.clone(), client_io),
            accept(server_cfg.clone(), server_io)
        );
        let (mut client, mut server) = (client.expect("client"), server.expect("server"));
        assert_eq!(
            kinds(client.get_ref().1, server.get_ref().get_ref().1),
            (Some(HandshakeKind::Full), Some(HandshakeKind::Full)),
            "attempt {attempt}"
        );
        round_trip(&mut client, &mut server).await;
    }
}

// ADR-017 §Resumption and 0-RTT: client_config alone never resumes even when
// the server issues tickets (isolates the client side)
#[tokio::test]
async fn client_config_forces_full_handshake_against_ticket_issuing_server() {
    let client_cfg = client_config();
    let server_cfg = server_with_versions(&[&rustls::version::TLS13]);
    for attempt in 1..=2 {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connect(client_cfg.clone(), localhost(), client_io),
            raw_accept(server_cfg.clone(), server_io)
        );
        let (mut client, mut server) = (client.expect("client"), server.expect("server"));
        assert_eq!(
            kinds(client.get_ref().get_ref().1, server.get_ref().1),
            (Some(HandshakeKind::Full), Some(HandshakeKind::Full)),
            "attempt {attempt}"
        );
        round_trip(&mut client, &mut server).await;
    }
}
