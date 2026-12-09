//! TLS 1.3 session establishment and `mw-proto` framing over the stream.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use mw_proto::Frame;
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::NoServerSessionStorage;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::binding::{self, ChannelBinding};
use crate::verify::AcceptAnyServerCert;
use crate::{Error, Result, install_default_provider};

/// Marker wrapper for a slice-1 TLS stream: the channel inside is
/// confidential against passive observers but **NOT mesh-authenticated** —
/// the peer has not been bound to any `NodeId`/`NodeCertificate` (that is
/// ADR-017 / slice 2). Every stream produced by [`connect`] and [`accept`]
/// is wrapped in this type so no caller can mistake it for an authenticated
/// channel. **Nothing may make trust decisions on it.**
#[derive(Debug)]
pub struct Unauthenticated<S>(S);

impl<S> Unauthenticated<S> {
    /// The wrapped stream (e.g. to inspect the negotiated TLS parameters).
    pub fn get_ref(&self) -> &S {
        &self.0
    }

    /// Unwraps the stream. The unauthenticated caveat still applies to
    /// whatever the caller does with it.
    pub fn into_inner(self) -> S {
        self.0
    }
}

impl<IO> Unauthenticated<tokio_rustls::client::TlsStream<IO>> {
    /// The ADR-017 §Channel binding exporter value for this TLS session:
    /// `export_keying_material` with `mw_proto::EXPORTER_LABEL_V1`, context
    /// `None`, exactly 32 bytes. Equal to the server's value for the same
    /// session (`client_and_server_derive_identical_binding_within_one_session`),
    /// stable across calls (`repeated_export_is_deterministic_within_a_session`),
    /// distinct across sessions (`binding_differs_across_independent_sessions`).
    pub fn channel_binding(&self) -> Result<ChannelBinding> {
        binding::export(self.0.get_ref().1)
    }
}

impl<IO> Unauthenticated<tokio_rustls::server::TlsStream<IO>> {
    /// Server-side counterpart of the client `channel_binding`; same label,
    /// context, and length (ADR-017 §Channel binding).
    pub fn channel_binding(&self) -> Result<ChannelBinding> {
        binding::export(self.0.get_ref().1)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Unauthenticated<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Unauthenticated<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// A rustls client configuration that only [`client_config`] can build.
///
/// ADR-017 Testing obligations row "Resumption or 0-RTT enabled:
/// configuration rejected". [`connect`] takes this type, so a caller cannot
/// hand it a config with resumption, 0-RTT, or TLS 1.2 enabled. A
/// read-only view is available through [`HardenedClientConfig::get_ref`].
#[derive(Clone, Debug)]
pub struct HardenedClientConfig(Arc<ClientConfig>);

impl HardenedClientConfig {
    /// Read-only view of the hardened configuration.
    pub fn get_ref(&self) -> &ClientConfig {
        &self.0
    }
}

/// A rustls server configuration that only [`server_config`] can build.
/// [`accept`] takes this type. Same ADR-017 row as [`HardenedClientConfig`].
#[derive(Clone, Debug)]
pub struct HardenedServerConfig(Arc<ServerConfig>);

impl HardenedServerConfig {
    /// Read-only view of the hardened configuration.
    pub fn get_ref(&self) -> &ServerConfig {
        &self.0
    }
}

/// TLS 1.3-only client configuration using the process-default provider
/// (ADR-016) and the slice-1 placeholder verifier ([`AcceptAnyServerCert`]):
/// the resulting channel is confidential but not authenticated (ADR-017).
///
/// Session resumption and 0-RTT are disabled explicitly, not left to rustls
/// defaults (ADR-017 §Resumption and 0-RTT); proven by
/// `client_config_disables_early_data` and
/// `client_config_forces_full_handshake_against_ticket_issuing_server`.
/// TLS 1.2 is never offered (ADR-017 INV-1); proven by
/// `client_config_refuses_tls12_only_server`.
pub fn client_config() -> HardenedClientConfig {
    install_default_provider();
    let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert::new()))
        .with_no_client_auth();
    // No session store: no tickets or session ids are cached or offered.
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    HardenedClientConfig(Arc::new(config))
}

/// TLS 1.3-only server configuration using the process-default provider
/// (ADR-016), presenting `cert`/`key` (slice 1: a [`crate::devcert`]
/// throwaway). No client authentication is requested — that is ADR-017.
///
/// Session resumption and 0-RTT are disabled explicitly (ADR-017
/// §Resumption and 0-RTT): no session cache, no TLS 1.3 tickets sent, no
/// early data accepted. The ticketer stays at the rustls default, which
/// never produces tickets. Proven by
/// `server_config_disables_resumption_and_early_data` and
/// `server_config_forces_full_handshake_for_resumption_capable_client`.
/// TLS 1.2 is refused (ADR-017 INV-1); proven by
/// `tls12_only_client_is_refused_by_server_config_before_any_application_byte`.
pub fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<HardenedServerConfig> {
    install_default_provider();
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    Ok(HardenedServerConfig(Arc::new(config)))
}

/// Runs the client side of the TLS handshake over any async byte stream
/// (e.g. one end of `tokio::io::duplex`). The result is deliberately
/// [`Unauthenticated`]: slice 1 binds no peer identity. Only a
/// [`HardenedClientConfig`] is accepted (ADR-017 §Resumption and 0-RTT).
pub async fn connect<S>(
    config: HardenedClientConfig,
    server_name: ServerName<'static>,
    io: S,
) -> Result<Unauthenticated<tokio_rustls::client::TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    TlsConnector::from(config.0)
        .connect(server_name, io)
        .await
        .map(Unauthenticated)
        .map_err(Error::Handshake)
}

/// Runs the server side of the TLS handshake over any async byte stream.
/// The result is deliberately [`Unauthenticated`]: slice 1 binds no peer
/// identity. Only a [`HardenedServerConfig`] is accepted (ADR-017
/// §Resumption and 0-RTT).
pub async fn accept<S>(
    config: HardenedServerConfig,
    io: S,
) -> Result<Unauthenticated<tokio_rustls::server::TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    TlsAcceptor::from(config.0)
        .accept(io)
        .await
        .map(Unauthenticated)
        .map_err(Error::Handshake)
}

/// [`Frame`] transport over an established stream: length-delimited frames
/// (`mw-proto`) written whole and reassembled on read with a
/// [`Frame::decode_prefix`] buffering loop.
pub struct FramedChannel<S> {
    stream: S,
    read_buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedChannel<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
        }
    }

    /// Encodes and writes one frame.
    pub async fn send(&mut self, frame: &Frame) -> Result<()> {
        let bytes = frame.encode()?;
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Reads until one complete frame is buffered and returns it, leaving
    /// any trailing bytes buffered for the next call. A stream that closes
    /// mid-frame (or before one) surfaces as an `UnexpectedEof` I/O error.
    pub async fn recv(&mut self) -> Result<Frame> {
        loop {
            if let Some((frame, consumed)) = Frame::decode_prefix(&self.read_buf)? {
                self.read_buf.drain(..consumed);
                return Ok(frame);
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Consumes the channel, returning the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}
