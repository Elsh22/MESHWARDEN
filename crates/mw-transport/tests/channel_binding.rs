//! ADR-017 §Channel binding: the RFC 8446 §7.5 exporter value that
//! `mw-session` signs over. Every test runs a real TLS 1.3 handshake over
//! `tokio::io::duplex` with the throwaway dev certificate.

use std::sync::Arc;

use mw_proto::{BoundedBytes, EXPORTER_LABEL_V1};
use mw_transport::{
    CHANNEL_BINDING_LEN, ChannelBinding, Unauthenticated, accept, client_config, connect,
    server_config,
};
use rustls::pki_types::ServerName;
use tokio::io::DuplexStream;

type ClientSide = Unauthenticated<tokio_rustls::client::TlsStream<DuplexStream>>;
type ServerSide = Unauthenticated<tokio_rustls::server::TlsStream<DuplexStream>>;

/// One independent session: fresh duplex, fresh dev cert, fresh configs.
/// Both handshakes are driven concurrently on the same task, so the test is
/// deterministic and needs no timers.
async fn session() -> (ClientSide, ServerSide) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (cert, key) = mw_transport::devcert::generate().expect("throwaway cert generates");
    let server_cfg = Arc::new(server_config(cert, key).expect("server config builds"));
    let client_cfg = Arc::new(client_config());
    let server_name = ServerName::try_from("localhost").expect("valid name");

    let (client, server) = tokio::join!(
        connect(client_cfg, server_name, client_io),
        accept(server_cfg, server_io)
    );
    let client = client.expect("client handshake completes");
    let server = server.expect("server handshake completes");

    // ADR-017 §Channel binding "TLS version | 1.3 only": the exporter
    // properties below are only meaningful for a TLS 1.3 session.
    assert_eq!(
        client.get_ref().get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        server.get_ref().get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    (client, server)
}

fn bindings(client: &ClientSide, server: &ServerSide) -> (ChannelBinding, ChannelBinding) {
    (
        client.channel_binding().expect("client exporter available"),
        server.channel_binding().expect("server exporter available"),
    )
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

// ADR-017 §Channel binding, row "Length | exactly 32 bytes"; Testing obligations Positive "Exporter is 32 bytes".
#[tokio::test]
async fn exporter_is_exactly_32_bytes_on_both_sides() {
    assert_eq!(
        CHANNEL_BINDING_LEN, 32,
        "ADR-017 fixes the exporter length at 32"
    );

    let (client, server) = session().await;
    let (c, s) = bindings(&client, &server);
    assert_eq!(c.as_slice().len(), 32);
    assert_eq!(s.as_slice().len(), 32);
    assert_eq!(c.as_slice().len(), CHANNEL_BINDING_LEN);
    assert_eq!(s.as_slice().len(), CHANNEL_BINDING_LEN);
}

// ADR-017 §Verified capability, bullet "Client and server derive identical 32-byte output for the same session".
#[tokio::test]
async fn client_and_server_derive_identical_binding_within_one_session() {
    let (client, server) = session().await;
    let (c, s) = bindings(&client, &server);
    assert_eq!(c, s);
    assert_eq!(c.as_slice(), s.as_slice());
}

// ADR-017 Testing obligations Positive "Exporter is ... distinct across sessions"; §Status of the exporter value (MITM rests on distinct values).
#[tokio::test]
async fn binding_differs_across_independent_sessions() {
    let (client_a, server_a) = session().await;
    let (client_b, server_b) = session().await;
    let (ca, sa) = bindings(&client_a, &server_a);
    let (cb, sb) = bindings(&client_b, &server_b);

    // Control: each session agrees internally, so a difference below is a
    // difference between sessions, not between roles.
    assert_eq!(ca, sa);
    assert_eq!(cb, sb);

    assert_ne!(ca, cb, "client-side values must differ across sessions");
    assert_ne!(sa, sb, "server-side values must differ across sessions");
    assert_ne!(ca, sb);
    assert_ne!(sa, cb);
    assert_ne!(ca.as_slice(), cb.as_slice());
}

// ADR-017 Testing obligations Positive "Exporter is ... deterministic within a session"; §Verified capability "Repeated export ... is deterministic".
#[tokio::test]
async fn repeated_export_is_deterministic_within_a_session() {
    let (client, server) = session().await;
    let c1 = client.channel_binding().expect("client exporter available");
    let c2 = client.channel_binding().expect("client exporter available");
    let s1 = server.channel_binding().expect("server exporter available");
    let s2 = server.channel_binding().expect("server exporter available");
    assert_eq!(c1, c2);
    assert_eq!(s1, s2);
    assert_eq!(c1.as_slice(), c2.as_slice());
    assert_eq!(s1.as_slice(), s2.as_slice());
}

// ADR-017 §Channel binding rows "Label | EXPERIMENTAL-MESHWARDEN-AUTH-v1", "Context | always None", "Length | exactly 32 bytes".
#[tokio::test]
async fn binding_equals_rfc8446_exporter_with_v1_label_and_no_context() {
    assert_eq!(EXPORTER_LABEL_V1, "EXPERIMENTAL-MESHWARDEN-AUTH-v1");

    let (client, server) = session().await;
    let (c, s) = bindings(&client, &server);

    // Access path from ADR-017 §Verified capability.
    let client_conn = client.get_ref().get_ref().1;
    let server_conn = server.get_ref().get_ref().1;
    let expected_client = client_conn
        .export_keying_material(vec![0u8; 32], EXPORTER_LABEL_V1.as_bytes(), None)
        .expect("rustls exporter available on client");
    let expected_server = server_conn
        .export_keying_material(vec![0u8; 32], EXPORTER_LABEL_V1.as_bytes(), None)
        .expect("rustls exporter available on server");

    assert_eq!(c.as_slice(), expected_client.as_slice());
    assert_eq!(s.as_slice(), expected_server.as_slice());

    // ADR-017 §Verified capability: None and Some(b"") are identical in TLS
    // 1.3, so "context None" is unambiguous.
    let empty_context = client_conn
        .export_keying_material(vec![0u8; 32], EXPORTER_LABEL_V1.as_bytes(), Some(b""))
        .expect("rustls exporter available on client");
    assert_eq!(c.as_slice(), empty_context.as_slice());
}

// ADR-017 §Channel binding "Exporter-level domain separation lives in the versioned exporter label"; §Verified capability "different labels derive different output".
#[tokio::test]
async fn exporter_label_is_load_bearing() {
    let (client, server) = session().await;
    let (c, _) = bindings(&client, &server);
    let conn = client.get_ref().get_ref().1;

    // Control: the v1 label through rustls reproduces the binding.
    let v1 = conn
        .export_keying_material(vec![0u8; 32], EXPORTER_LABEL_V1.as_bytes(), None)
        .expect("rustls exporter available");
    assert_eq!(c.as_slice(), v1.as_slice());

    // Differs only in the label version suffix.
    let v2 = conn
        .export_keying_material(vec![0u8; 32], b"EXPERIMENTAL-MESHWARDEN-AUTH-v2", None)
        .expect("rustls exporter available");
    assert_ne!(c.as_slice(), v2.as_slice());

    // RFC 9266's shared label is deliberately not used (ADR-017 §Channel binding).
    let rfc9266 = conn
        .export_keying_material(vec![0u8; 32], b"EXPORTER-Channel-Binding", None)
        .expect("rustls exporter available");
    assert_ne!(c.as_slice(), rfc9266.as_slice());

    // A non-empty context would also change the value, so context must be None.
    let with_context = conn
        .export_keying_material(vec![0u8; 32], EXPORTER_LABEL_V1.as_bytes(), Some(b"x"))
        .expect("rustls exporter available");
    assert_ne!(c.as_slice(), with_context.as_slice());
}

// ADR-017 §Status of the exporter value: "Should not be logged, printed" and "A redacted Debug representation is reasonable".
#[tokio::test]
async fn debug_does_not_reveal_binding_bytes() {
    let (client_a, server_a) = session().await;
    let (client_b, server_b) = session().await;
    let (a, _) = bindings(&client_a, &server_a);
    let (b, _) = bindings(&client_b, &server_b);
    let bytes = a.as_slice().to_vec();

    for rendered in [format!("{a:?}"), format!("{a:#?}")] {
        assert!(
            !rendered.contains(&format!("{:?}", bytes.as_slice())),
            "Debug contains the {{:?}} of the byte slice: {rendered}"
        );
        assert!(
            !rendered.contains(&format!("{:?}", &bytes[..8])),
            "Debug contains a byte-list prefix"
        );
        assert!(
            !rendered.contains(&hex_lower(&bytes)),
            "Debug contains lowercase hex"
        );
        assert!(
            !rendered.contains(&hex_upper(&bytes)),
            "Debug contains uppercase hex"
        );
        // 8-byte hex prefix: catches truncated hex renderings. 16 hex chars
        // matching by chance is negligible.
        assert!(
            !rendered.contains(&hex_lower(&bytes[..8])),
            "Debug contains hex prefix"
        );
        assert!(
            !rendered.contains(&hex_upper(&bytes[..8])),
            "Debug contains hex prefix"
        );
    }

    // Control: the values differ, yet a redacted Debug carries no
    // information about the bytes, so the renderings are identical.
    assert_ne!(a, b);
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

// ADR-017 §Channel binding "Length | exactly 32 bytes"; feeds mw-session ChannelStart.channel_binding: BoundedBytes<32>.
#[tokio::test]
async fn into_bounded_bytes_preserves_the_32_binding_bytes() {
    let (client, server) = session().await;
    let (c, s) = bindings(&client, &server);
    let expected_c = c.as_slice().to_vec();
    let expected_s = s.as_slice().to_vec();

    let bc: BoundedBytes<32> = c.into_bounded_bytes();
    let bs: BoundedBytes<32> = s.into_bounded_bytes();
    assert_eq!(bc.len(), 32);
    assert_eq!(bs.len(), 32);
    assert_eq!(bc.as_slice(), expected_c.as_slice());
    assert_eq!(bs.as_slice(), expected_s.as_slice());
    assert_eq!(
        bc.require_exact_len(32).expect("exactly 32"),
        expected_c.as_slice()
    );
    assert_eq!(bc, bs);
}

// ADR-017 §Channel binding "Length | exactly 32 bytes": a clone is the same binding.
#[tokio::test]
async fn cloned_binding_is_equal_and_keeps_its_bytes() {
    let (client, server) = session().await;
    let (c, _) = bindings(&client, &server);
    let cloned = c.clone();
    assert_eq!(cloned, c);
    assert_eq!(cloned.as_slice(), c.as_slice());
}
