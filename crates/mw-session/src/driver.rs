//! Async authentication driver (ADR-017 "Division of responsibility",
//! `mw-session::driver`).
//!
//! The driver owns the `Unauthenticated<S>` TLS stream and does the framed
//! I/O under the pre-authentication bounds. It supplies the channel binding,
//! the explicit `now`, and CSPRNG nonces from `mw_crypto::random_nonce`, signs
//! through the `mw-identity` [`Keystore`] when the machine asks, and drives
//! [`AuthMachine`]. All protocol decisions about certificates and proofs are
//! the machine's.
//!
//! What this module enforces itself (ADR-017 "Failure behavior"), with the
//! tests in `tests/driver.rs` that prove it:
//! - Frame header checks in `docs/spec/wire-registry.md` "Validation
//!   precedence" order: wire major, then message code, then the declared
//!   payload length against the expected message's bound, all before the
//!   payload is read ("Bounds-before-allocation obligation" item 6).
//!   `wire_major_is_checked_before_message_code`,
//!   `message_code_is_checked_before_declared_length`, and
//!   `server_auth_init_declared_over_bound_is_limit_exceeded_from_length_prefix`
//!   (a header with no payload is rejected, not waited on).
//! - A known code other than the one expected next, including any `HELLO`, is
//!   a protocol violation ("`Hello` in v1 sessions").
//!   `server_hello_before_auth_init_is_protocol_violation`,
//!   `server_hello_instead_of_auth_confirm_is_protocol_violation`.
//! - The cumulative pre-authentication byte budget of
//!   [`MAX_PREAUTH_UNPROCESSED_BYTES`] ("The single buffering rule").
//!   `server_cumulative_preauth_bytes_at_16384_passes_with_padding_unprocessed`,
//!   `server_cumulative_preauth_bytes_at_16385_is_limit_exceeded`.
//! - One handshake timeout over the TLS handshake and authentication
//!   ("Timeouts"); see `within_handshake_timeout`.
//!
//! Every failure drops the stream, which closes the connection. Nothing is
//! sent to the peer about why. The negative tests check this with
//! `assert_closed`: the peer's next read sees end of stream with no bytes.
//!
//! Message decoding (`mw_proto` `from_bytes`) is synchronous and runs between
//! await points, so the bounded-decode violation channel is never held across
//! an `.await` (ADR-017 "Bounded-decode doctrine").
//!
//! This file is deliberately outside the `xtask/check-machine-purity.sh`
//! scan: the crate as a whole is not sans-I/O, only `machine` is.

use core::time::Duration;

use mw_crypto::Signer as _;
use mw_crypto::ed25519::PublicKey;
use mw_identity::Keystore;
use mw_proto::{
    AuthConfirm, AuthInit, AuthResponse, BoundedBytes, Frame, MAX_AUTH_CONFIRM_BYTES,
    MAX_AUTH_INIT_BYTES, MAX_AUTH_RESPONSE_BYTES, MessageType, WireVersion,
};
use mw_transport::{ChannelBinding, Unauthenticated};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::machine::{
    AlgorithmField, AlgorithmRejection, AuthError, AuthInput, AuthMachine, AuthMessage,
    AuthOutcome, AuthOutput, AuthStart, ExactLengthField, LocalCertificate, ViolationKind,
};

/// ADR-017 "Pre-authentication resource bounds": total bytes the driver may
/// read before authentication completes. Restated here because `mw-proto`
/// does not define it; the value is the ADR's and is not chosen here.
pub const MAX_PREAUTH_UNPROCESSED_BYTES: usize = 16_384;

/// Frame header size, the `mw_proto::Frame` layout: `version_major: u16`,
/// `message_type: u16`, `payload_len: u32`, all big-endian.
const FRAME_HEADER_LEN: usize = 8;

/// ADR-017 "Exact-length validation": nonces are exactly 32 bytes.
const NONCE_LEN: usize = 32;

/// Driver configuration for one node (ADR-017 "Division of responsibility",
/// driver: `policy_max_session_duration` and the handshake timeout are
/// configuration, not bound constants; demo defaults are 3 600 s and 10 s).
pub struct DriverConfig<'k> {
    /// Holds the node key. The driver signs with it only in answer to the
    /// machine's `SignRequest`; the key never enters the machine (INV-14).
    pub keystore: &'k Keystore,
    /// This node's certificate, matching `keystore`.
    pub local_certificate: LocalCertificate,
    /// Trusted issuer key from caller-supplied material, never the wire
    /// (INV-3).
    pub issuer_public_key: PublicKey,
    /// Seconds. The third term of `session_valid_until`.
    pub policy_max_session_duration: u64,
    /// Measured from TLS handshake start to the transition point (ADR-017
    /// "Timeouts").
    pub handshake_timeout: Duration,
}

/// A completed authentication handshake.
///
/// Not an `AuthenticatedSession`: that type arrives in Slice 5d. The stream
/// is still the `Unauthenticated<S>` wrapper.
pub struct Handshake<S> {
    /// The verified result from the machine.
    pub outcome: AuthOutcome,
    /// The TLS stream, positioned after the bytes in `unprocessed`.
    pub stream: Unauthenticated<S>,
    /// Bytes read from the stream before the transition point that the
    /// driver did not interpret, such as application frames the client wrote
    /// right after `AUTH_CONFIRM` (ADR-017 "Application frames after
    /// `AUTH_CONFIRM`", obligation 2). They counted toward the
    /// pre-authentication budget.
    pub unprocessed: Vec<u8>,
}

impl<S> core::fmt::Debug for Handshake<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handshake")
            .field("outcome", &self.outcome)
            .field("unprocessed_len", &self.unprocessed.len())
            .finish_non_exhaustive()
    }
}

/// Why the driver failed. Every variant means the connection was closed.
///
/// Variant names follow ADR-017 "Failure behavior" for the rows the driver
/// owns. Machine rows arrive unchanged in [`DriverError::Auth`].
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    /// A machine-level failure (ADR-017 "Failure behavior" rows owned by
    /// `mw-session::machine`).
    ///
    /// The driver also uses this variant for a nonce field longer than 32
    /// bytes. Decode rejects it as a bound violation before the machine sees
    /// it, and it is reported as
    /// `ProtocolViolation(ExactLength { .. })`, the same error the machine
    /// gives a 31-byte nonce ("Exact-length field with 31 or 33 bytes"). An
    /// unknown proof signature algorithm code rejected at decode likewise
    /// arrives as `UnsupportedAlgorithm(UnknownCode { .. })`.
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// "Unknown message code" (also code `0x0000`, which is permanently
    /// invalid: `docs/spec/wire-registry.md` allocation rule 3).
    #[error("unknown message code {code:#06x}")]
    UnknownMessageType { code: u16 },

    /// "Known message code in the wrong phase, including any `HELLO` in a v1
    /// session (Rev 7)" and "Out-of-order message".
    #[error("protocol violation: received {received:?} while expecting {expected:?}")]
    ProtocolViolation {
        received: MessageType,
        expected: MessageType,
    },

    /// "Malformed / truncated message; trailing bytes". The source is the
    /// `mw-proto` decode error unchanged.
    #[error("malformed message")]
    MalformedMessage(#[source] mw_proto::Error),

    /// "Any size or count bound exceeded": a declared payload length over the
    /// expected message's bound, a bound inside a message (for example a
    /// certificate over `MAX_CERTIFICATE_WIRE_BYTES`), or more than
    /// [`MAX_PREAUTH_UNPROCESSED_BYTES`] read in total. Bounds inside the
    /// peer certificate are machine rows, in [`DriverError::Auth`].
    #[error("declared {declared}; maximum is {max}")]
    LimitExceeded { declared: usize, max: usize },

    /// The frame header names a wire major this build does not implement.
    /// Not an ADR-017 row; `docs/spec/wire-registry.md` "Validation
    /// precedence" requires it to be a typed rejection checked first.
    #[error("unsupported wire version v{major}")]
    UnsupportedWireVersion { major: u16 },

    /// The TLS 1.3 handshake failed, so authentication never started. This is
    /// how a TLS 1.2-only peer ends (ADR-017 INV-1). The source is the
    /// `mw-transport` error unchanged.
    #[error("TLS handshake failed")]
    TlsHandshake(#[source] mw_transport::Error),

    /// "Exporter unavailable or wrong length". Both `mw-transport` exporter
    /// errors land here (ADR-017 "Division of responsibility", driver).
    #[error("channel binding unavailable")]
    ChannelBindingUnavailable(#[source] mw_transport::Error),

    /// "Authentication not complete within the driver handshake timeout".
    #[error("authentication did not complete within the handshake timeout")]
    HandshakeTimeout,

    /// The peer closed the stream before a complete message arrived.
    #[error("peer closed the connection during authentication")]
    ConnectionClosed,

    /// Reading or writing the stream failed.
    #[error("I/O failed during authentication")]
    Io(#[source] std::io::Error),

    /// The OS CSPRNG could not supply a nonce.
    #[error("nonce unavailable")]
    NonceUnavailable(#[source] mw_crypto::Error),

    /// The keystore could not sign the machine's request.
    #[error("signing failed")]
    Signing(#[source] mw_crypto::Error),

    /// An outbound message could not be encoded. No input reaches this in
    /// v1: the machine builds every outbound message from fields it already
    /// bounded. It exists so the driver never panics.
    #[error("outbound message could not be encoded")]
    Encoding(#[source] mw_proto::Error),
}

/// Runs the client (TLS initiator) side of ADR-017 "Authentication flow",
/// starting with the TLS handshake.
///
/// `tls_handshake` is the not-yet-started TLS handshake, normally
/// `mw_transport::connect(..)`. The driver awaits it inside the handshake
/// timeout, so the one timeout runs from TLS handshake start to the
/// transition point (ADR-017 "Timeouts"). `channel_binding` is called once on
/// the resulting stream to obtain the exporter value; pass
/// `|s| s.channel_binding()`. `now` is Unix seconds for certificate validity
/// and `authenticated_at`.
///
/// Returns after `AUTH_CONFIRM` has been written and flushed, without waiting
/// for any acknowledgement (ADR-017 "Transition points").
pub async fn authenticate_client<S, H, B>(
    config: &DriverConfig<'_>,
    tls_handshake: H,
    channel_binding: B,
    now: u64,
) -> Result<Handshake<S>, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Future<Output = mw_transport::Result<Unauthenticated<S>>>,
    B: FnOnce(&Unauthenticated<S>) -> mw_transport::Result<ChannelBinding>,
{
    within_handshake_timeout(config, async move {
        let stream = tls_handshake.await.map_err(DriverError::TlsHandshake)?;
        let start = auth_start(config, &stream, channel_binding, now)?;
        let (machine, first) = AuthMachine::start_client(start)?;
        drive(config, machine, Some(first), stream).await
    })
    .await
}

/// Runs the server (TLS responder) side of ADR-017 "Authentication flow",
/// starting with the TLS handshake (normally `mw_transport::accept(..)`).
///
/// Arguments are as for [`authenticate_client`]. Returns only after
/// `AUTH_CONFIRM` has validated (ADR-017 "Transition points"); bytes that
/// arrived after it are returned unread in [`Handshake::unprocessed`].
pub async fn authenticate_server<S, H, B>(
    config: &DriverConfig<'_>,
    tls_handshake: H,
    channel_binding: B,
    now: u64,
) -> Result<Handshake<S>, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Future<Output = mw_transport::Result<Unauthenticated<S>>>,
    B: FnOnce(&Unauthenticated<S>) -> mw_transport::Result<ChannelBinding>,
{
    within_handshake_timeout(config, async move {
        let stream = tls_handshake.await.map_err(DriverError::TlsHandshake)?;
        let start = auth_start(config, &stream, channel_binding, now)?;
        let machine = AuthMachine::start_server(start)?;
        drive(config, machine, None, stream).await
    })
    .await
}

/// ADR-017 "Timeouts": one timeout over the TLS handshake and authentication.
/// On expiry the inner future, and with it the stream, is dropped, which
/// closes the connection. A configured timeout so large that the deadline
/// would overflow the clock is replaced by [`OVERFLOW_FALLBACK_TIMEOUT`], so it
/// still expires and never means "no timeout" (ADR-017 "Failure behavior":
/// fail closed). tokio's own overflow cap is not used because it never fires
/// on a paused clock. Proven by
/// `server_with_silent_client_is_handshake_timeout_and_connection_closed`,
/// `client_with_silent_server_is_handshake_timeout_and_connection_closed`,
/// `handshake_timeout_covers_the_tls_handshake`, and
/// `duration_max_handshake_timeout_still_expires`.
async fn within_handshake_timeout<T>(
    config: &DriverConfig<'_>,
    fut: impl Future<Output = Result<T, DriverError>>,
) -> Result<T, DriverError> {
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(config.handshake_timeout)
        .or_else(|| now.checked_add(OVERFLOW_FALLBACK_TIMEOUT))
        // Unreachable on any real clock; expiring at once keeps it closed.
        .unwrap_or(now);
    tokio::time::timeout_at(deadline, fut)
        .await
        .map_err(|_| DriverError::HandshakeTimeout)?
}

/// Used only when `now + handshake_timeout` overflows the clock. Thirty
/// years, the same horizon tokio uses for its own far-future instant. Not an
/// ADR-017 bound constant; it only keeps an absurd configuration finite.
const OVERFLOW_FALLBACK_TIMEOUT: Duration = Duration::from_secs(30 * 365 * 86_400);

/// Builds the machine's inputs: exporter value, fresh nonce, and the
/// configured certificate, issuer key, and policy.
fn auth_start<S, B>(
    config: &DriverConfig<'_>,
    stream: &Unauthenticated<S>,
    channel_binding: B,
    now: u64,
) -> Result<AuthStart, DriverError>
where
    B: FnOnce(&Unauthenticated<S>) -> mw_transport::Result<ChannelBinding>,
{
    let binding = channel_binding(stream).map_err(DriverError::ChannelBindingUnavailable)?;
    let nonce = mw_crypto::random_nonce().map_err(DriverError::NonceUnavailable)?;
    Ok(AuthStart {
        local_certificate: config.local_certificate.clone(),
        issuer_public_key: config.issuer_public_key.clone(),
        channel_binding: binding.into_bounded_bytes(),
        // 32 bytes by `random_nonce`'s contract; the bound check is a backstop.
        local_nonce: BoundedBytes::new(nonce).map_err(DriverError::Encoding)?,
        now,
        policy_max_session_duration: config.policy_max_session_duration,
    })
}

/// Feeds the machine until it authenticates. After each message the driver
/// sends, the only acceptable next message is the one that answers it.
async fn drive<S>(
    config: &DriverConfig<'_>,
    mut machine: AuthMachine,
    first: Option<AuthOutput>,
    stream: Unauthenticated<S>,
) -> Result<Handshake<S>, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut io = PreAuthIo::new(stream);
    let mut output = match first {
        Some(output) => output,
        // Server: nothing is sent before AUTH_INIT.
        None => machine.handle(AuthInput::Message(
            io.read_message(MessageType::AuthInit).await?,
        ))?,
    };
    loop {
        output = match output {
            AuthOutput::Send(message) => {
                let expected = match &message {
                    AuthMessage::AuthInit(_) => MessageType::AuthResponse,
                    AuthMessage::AuthResponse(_) => MessageType::AuthConfirm,
                    // Unreachable in v1: the machine releases AUTH_CONFIRM
                    // only inside `Authenticated`. Reported as the machine
                    // contract break it would be, never a panic.
                    AuthMessage::AuthConfirm(_) => {
                        return Err(
                            AuthError::ProtocolViolation(ViolationKind::UnexpectedInput {
                                received: crate::machine::InputKind::AuthConfirm,
                            })
                            .into(),
                        );
                    }
                };
                io.write_message(&message).await?;
                let reply = io.read_message(expected).await?;
                machine.handle(AuthInput::Message(reply))?
            }
            AuthOutput::Sign(request) => {
                let signature = config
                    .keystore
                    .sign(request.signing_bytes.as_slice())
                    .map_err(DriverError::Signing)?;
                machine.handle(AuthInput::Signature(signature))?
            }
            AuthOutput::Authenticated {
                final_message,
                outcome,
            } => {
                if let Some(confirm) = final_message {
                    io.write_message(&AuthMessage::AuthConfirm(confirm)).await?;
                }
                let (stream, unprocessed) = io.into_parts();
                return Ok(Handshake {
                    outcome,
                    stream,
                    unprocessed,
                });
            }
        };
    }
}

/// The pre-authentication byte stream: a read buffer plus the cumulative
/// count of every byte read (ADR-017 "The single buffering rule",
/// cumulative reading, Rev 7).
struct PreAuthIo<S> {
    stream: Unauthenticated<S>,
    /// Bytes read and not yet consumed by a frame.
    buf: Vec<u8>,
    /// Every byte read so far. Never decreases.
    consumed: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PreAuthIo<S> {
    fn new(stream: Unauthenticated<S>) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            consumed: 0,
        }
    }

    fn into_parts(self) -> (Unauthenticated<S>, Vec<u8>) {
        (self.stream, self.buf)
    }

    /// Reads until `buf` holds at least `want` bytes.
    ///
    /// Each read asks for at most the remaining budget plus one byte, so the
    /// driver never holds more than `MAX_PREAUTH_UNPROCESSED_BYTES + 1`
    /// bytes, and any read that takes the total past the budget is
    /// `LimitExceeded`. Reads take what is available up to that cap, so bytes
    /// coalesced after a message are buffered uninterpreted and still count.
    /// Proven at the edge by
    /// `server_cumulative_preauth_bytes_at_16384_passes_with_padding_unprocessed`
    /// and `server_cumulative_preauth_bytes_at_16385_is_limit_exceeded`.
    async fn fill(&mut self, want: usize) -> Result<(), DriverError> {
        while self.buf.len() < want {
            let cap = MAX_PREAUTH_UNPROCESSED_BYTES - self.consumed + 1;
            let start = self.buf.len();
            self.buf.resize(start + cap, 0);
            let read = self.stream.read(&mut self.buf[start..]).await;
            let n = match read {
                Ok(n) => n,
                Err(e) => {
                    self.buf.truncate(start);
                    return Err(DriverError::Io(e));
                }
            };
            self.buf.truncate(start + n);
            if n == 0 {
                return Err(DriverError::ConnectionClosed);
            }
            self.consumed += n;
            if self.consumed > MAX_PREAUTH_UNPROCESSED_BYTES {
                return Err(DriverError::LimitExceeded {
                    declared: self.consumed,
                    max: MAX_PREAUTH_UNPROCESSED_BYTES,
                });
            }
        }
        Ok(())
    }

    /// Reads one frame that must carry `expected`, and decodes its payload.
    ///
    /// Header checks run on the 8 header bytes alone, before any payload byte
    /// is read: wire major, then code, then declared length against the
    /// expected message's bound.
    async fn read_message(&mut self, expected: MessageType) -> Result<AuthMessage, DriverError> {
        self.fill(FRAME_HEADER_LEN).await?;
        let major = u16::from_be_bytes([self.buf[0], self.buf[1]]);
        if !(WireVersion { major }).is_supported() {
            return Err(DriverError::UnsupportedWireVersion { major });
        }
        let code = u16::from_be_bytes([self.buf[2], self.buf[3]]);
        let received =
            MessageType::from_u16(code).ok_or(DriverError::UnknownMessageType { code })?;
        if received != expected {
            return Err(DriverError::ProtocolViolation { received, expected });
        }
        let declared =
            u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) as usize;
        let max = payload_bound(expected);
        if declared > max {
            return Err(DriverError::LimitExceeded { declared, max });
        }

        let total = FRAME_HEADER_LEN + declared;
        self.fill(total).await?;
        let frame = Frame::decode(&self.buf[..total]).map_err(DriverError::MalformedMessage)?;
        self.buf.drain(..total);
        decode_payload(expected, &frame.payload)
    }

    /// Encodes `message` in a v1 frame, writes it whole, and flushes.
    async fn write_message(&mut self, message: &AuthMessage) -> Result<(), DriverError> {
        let (message_type, payload) = match message {
            AuthMessage::AuthInit(m) => (MessageType::AuthInit, m.to_bytes()),
            AuthMessage::AuthResponse(m) => (MessageType::AuthResponse, m.to_bytes()),
            AuthMessage::AuthConfirm(m) => (MessageType::AuthConfirm, m.to_bytes()),
        };
        let payload = payload.map_err(DriverError::Encoding)?;
        let bytes = Frame::new(WireVersion::V1, message_type, payload)
            .encode()
            .map_err(DriverError::Encoding)?;
        self.stream
            .write_all(&bytes)
            .await
            .map_err(DriverError::Io)?;
        self.stream.flush().await.map_err(DriverError::Io)
    }
}

/// The reduced pre-authentication frame bound for each authentication
/// message (ADR-017 "Pre-authentication resource bounds"). `HELLO` never
/// reaches here: it is rejected by code first.
fn payload_bound(message_type: MessageType) -> usize {
    match message_type {
        MessageType::AuthInit => MAX_AUTH_INIT_BYTES,
        MessageType::AuthResponse => MAX_AUTH_RESPONSE_BYTES,
        MessageType::AuthConfirm => MAX_AUTH_CONFIRM_BYTES,
        MessageType::Hello => 0,
    }
}

/// Decodes the payload of an expected authentication message. Synchronous,
/// so the bounded-decode violation channel never spans an `.await`.
fn decode_payload(message_type: MessageType, payload: &[u8]) -> Result<AuthMessage, DriverError> {
    match message_type {
        MessageType::AuthInit => AuthInit::from_bytes(payload)
            .map(AuthMessage::AuthInit)
            .map_err(|e| decode_error(e, Some(ExactLengthField::ClientNonce))),
        MessageType::AuthResponse => AuthResponse::from_bytes(payload)
            .map(AuthMessage::AuthResponse)
            .map_err(|e| decode_error(e, Some(ExactLengthField::ServerNonce))),
        MessageType::AuthConfirm => AuthConfirm::from_bytes(payload)
            .map(AuthMessage::AuthConfirm)
            .map_err(|e| decode_error(e, None)),
        MessageType::Hello => Err(DriverError::ProtocolViolation {
            received: MessageType::Hello,
            expected: message_type,
        }),
    }
}

/// Maps an `mw-proto` message decode error to its ADR-017 "Failure behavior"
/// row.
///
/// `BoundExceeded` cannot name its field (ADR-017 RSK-017-16). In `AuthInit`
/// and `AuthResponse` the nonce is the only field whose bound is 32 (the
/// others are 2 048, 4, and 128), so a violation with `max == 32` is the
/// nonce and is reported as the exact-length violation it is.
fn decode_error(e: mw_proto::Error, nonce_field: Option<ExactLengthField>) -> DriverError {
    use mw_proto::Error as E;
    match e {
        E::BoundExceeded { declared, max } => match nonce_field {
            Some(field) if max == NONCE_LEN => {
                AuthError::ProtocolViolation(ViolationKind::ExactLength {
                    field,
                    expected: NONCE_LEN,
                    actual: declared,
                })
                .into()
            }
            _ => DriverError::LimitExceeded { declared, max },
        },
        E::MessageTooLarge { len, max } => DriverError::LimitExceeded { declared: len, max },
        E::UnknownAlgorithm(code) => {
            AuthError::UnsupportedAlgorithm(AlgorithmRejection::UnknownCode {
                field: AlgorithmField::ProofSignature,
                code,
            })
            .into()
        }
        other => DriverError::MalformedMessage(other),
    }
}
