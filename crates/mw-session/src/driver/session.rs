//! The authenticated session (ADR-017 INV-5, "Session validity and expiry",
//! "Application frames after `AUTH_CONFIRM`").
//!
//! [`AuthenticatedSession`] is built only by `mw-session::driver`, from the
//! `Unauthenticated<S>` stream and the `AuthOutcome` the machine produced
//! (INV-5). Its constructor is `pub(super)`, so neither the machine nor any
//! other crate can call it.
//!
//! Every operation takes `now` (Unix seconds) and returns
//! [`SessionError::SessionExpired`] when `now >= session_valid_until`, before
//! any I/O ("Enforcement without an ambient clock"). The session never reads
//! a clock and never runs a timer.
//!
//! Post-authentication codes follow wire-registry allocation rule 4 (T13
//! option C in `ops/loop/QUEUE.md`): no application code is allocated yet, so
//! [`recv_frame`](AuthenticatedSession::recv_frame) delivers no frame.
//! `0x0000` and every unallocated code are `UnknownMessageType`; `HELLO` and
//! `AUTH_*` are `ProtocolViolation` ("`Hello` in v1 sessions"). Every error
//! closes the session.
//!
//! Proven in `tests/session.rs`:
//! - Expiry at exactly `session_valid_until`, with one-second-earlier
//!   controls, for each operation:
//!   `peer_identity_at_session_valid_until_is_session_expired_and_closes`,
//!   `send_frame_at_session_valid_until_is_session_expired_writes_nothing_and_closes`,
//!   `recv_frame_at_session_valid_until_is_session_expired_without_reading_and_closes`.
//! - INV-12 and obligation 4:
//!   `frame_coalesced_after_invalid_auth_confirm_is_never_processed`, control
//!   `frame_coalesced_after_valid_auth_confirm_is_processed_by_first_recv_frame`.
//! - The `MAX_PAYLOAD_LEN` bound from the header, before any payload byte:
//!   `recv_frame_declared_length_at_max_payload_len_passes_the_bound`,
//!   `recv_frame_declared_length_over_max_payload_len_is_limit_exceeded`.
//! - Post-authentication `HELLO`:
//!   `hello_after_authentication_is_protocol_violation_and_closes`,
//!   `hello_coalesced_after_auth_confirm_is_protocol_violation_and_closes`.

use core::convert::Infallible;

use mw_proto::{Frame, MAX_PAYLOAD_LEN, MessageType, WireVersion};
use mw_transport::Unauthenticated;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use super::FRAME_HEADER_LEN;
use crate::machine::AuthOutcome;

/// An authenticated TLS session: an identity assertion, not an authorization
/// grant (ADR-017 INV-6).
///
/// No public constructor (INV-5). Fields are private. Once any operation
/// fails, the stream is dropped, which closes the connection, and the bytes
/// buffered from the handshake are discarded (ADR-017 "Failure behavior":
/// fail closed).
pub struct AuthenticatedSession<S> {
    outcome: AuthOutcome,
    /// `None` once the session has closed.
    stream: Option<Unauthenticated<S>>,
    /// Bytes read and not yet interpreted. Starts with the bytes the
    /// handshake read after `AUTH_CONFIRM` (obligation 2), which counted
    /// toward the pre-authentication budget.
    buf: Vec<u8>,
}

impl<S> core::fmt::Debug for AuthenticatedSession<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedSession")
            .field("outcome", &self.outcome)
            .field("open", &self.stream.is_some())
            .field("buffered_len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

/// Why a session operation failed. Every variant except
/// [`SessionClosed`](Self::SessionClosed) closed the session; that one means
/// it was already closed.
///
/// Names follow ADR-017 "Failure behavior" where the ADR has a row.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// "Operation with `now >= session_valid_until`". No I/O was done.
    #[error("session expired: now {now} >= session_valid_until {session_valid_until}")]
    SessionExpired { now: u64, session_valid_until: u64 },

    /// "Unknown message code", including `0x0000` (wire-registry allocation
    /// rules 3 and 4). In v1 every unallocated code lands here, because no
    /// application code exists yet (T13 option C).
    #[error("unknown message code {code:#06x}")]
    UnknownMessageType { code: u16 },

    /// "Known message code in the wrong phase, including any `HELLO` in a v1
    /// session" and "message after completion": an allocated code received
    /// after authentication.
    #[error("protocol violation: received {received:?} after authentication")]
    ProtocolViolation { received: MessageType },

    /// "Any size or count bound exceeded": a declared or outbound payload
    /// longer than `mw_proto::MAX_PAYLOAD_LEN`.
    #[error("declared {declared}; maximum is {max}")]
    LimitExceeded { declared: usize, max: usize },

    /// The frame header names a wire major this build does not implement
    /// (`docs/spec/wire-registry.md` "Validation precedence", checked first).
    #[error("unsupported wire version v{major}")]
    UnsupportedWireVersion { major: u16 },

    /// The caller asked to send `0x0000` or an allocated code. Official
    /// drivers never send `HELLO` (ADR-017 "`Hello` in v1 sessions"), and an
    /// `AUTH_*` message after authentication is the wrong phase. Nothing was
    /// written.
    #[error("message code {code:#06x} may not be sent after authentication")]
    CodeNotSendable { code: u16 },

    /// The peer closed the stream before a complete frame header arrived.
    #[error("peer closed the connection")]
    ConnectionClosed,

    /// An earlier operation failed and closed the session.
    #[error("session is closed")]
    SessionClosed,

    /// Reading or writing the stream failed.
    #[error("I/O failed")]
    Io(#[source] std::io::Error),

    /// An outbound frame could not be encoded. No input reaches this: the
    /// wire version is v1 and the length was checked first. It exists so the
    /// session never panics.
    #[error("outbound frame could not be encoded")]
    Encoding(#[source] mw_proto::Error),
}

impl<S: AsyncRead + AsyncWrite + Unpin> AuthenticatedSession<S> {
    /// Driver only (INV-5): called after the machine produced `outcome`, with
    /// the bytes read past the transition point.
    pub(super) fn new(
        outcome: AuthOutcome,
        stream: Unauthenticated<S>,
        unprocessed: Vec<u8>,
    ) -> Self {
        Self {
            outcome,
            stream: Some(stream),
            buf: unprocessed,
        }
    }

    /// Test-only view of the bytes buffered and not yet interpreted. Not part
    /// of the supported API. Compiled only with the `test-support` cargo
    /// feature, like `AuthOutcome::new_unverified_for_tests` (INV-5, Rev 7).
    /// It reads; it cannot construct a session or feed it bytes.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn buffered_for_tests(&self) -> &[u8] {
        &self.buf
    }

    /// The verified peer identity for an authorization decision.
    ///
    /// `SessionExpired` when `now >= session_valid_until` (ADR-017
    /// "Enforcement without an ambient clock", item 1), which also closes
    /// the session.
    pub fn peer_identity(&mut self, now: u64) -> Result<&AuthOutcome, SessionError> {
        self.ready(now)?;
        Ok(&self.outcome)
    }

    /// Sends one frame with a raw message code.
    ///
    /// No application code is allocated yet (T13 option C), so a v1 peer
    /// rejects every frame this sends with `UnknownMessageType` and closes.
    /// `0x0000`, `HELLO`, and `AUTH_*` are refused locally with
    /// `CodeNotSendable`, and a payload over `MAX_PAYLOAD_LEN` with
    /// `LimitExceeded`, both before anything is written.
    pub async fn send_frame(
        &mut self,
        now: u64,
        code: u16,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        self.ready(now)?;
        let result = Self::write_frame(self.stream.as_mut(), code, payload).await;
        self.close_on_error(result)
    }

    /// Receives one frame.
    ///
    /// The header is checked before any payload byte is read: wire major,
    /// then the declared length against `MAX_PAYLOAD_LEN` (`LimitExceeded`
    /// at `MAX_PAYLOAD_LEN + 1`, before allocation), then the code. No
    /// application code is allocated yet (T13 option C), so every frame is
    /// rejected and the success type is uninhabited: unknown codes and
    /// `0x0000` are `UnknownMessageType`, allocated codes (`HELLO`, `AUTH_*`)
    /// are `ProtocolViolation`. Each failure closes the session.
    ///
    /// Bytes the client wrote right after `AUTH_CONFIRM` are read here first;
    /// the handshake never interpreted them (ADR-017 INV-12).
    pub async fn recv_frame(&mut self, now: u64) -> Result<Infallible, SessionError> {
        self.ready(now)?;
        let result = self.read_header().await;
        self.close_on_error(result.and_then(check_header))
    }

    /// Expiry first, then whether the session is still open.
    fn ready(&mut self, now: u64) -> Result<(), SessionError> {
        let session_valid_until = self.outcome.session_valid_until();
        if now >= session_valid_until {
            self.close();
            return Err(SessionError::SessionExpired {
                now,
                session_valid_until,
            });
        }
        if self.stream.is_none() {
            return Err(SessionError::SessionClosed);
        }
        Ok(())
    }

    fn close(&mut self) {
        self.stream = None;
        self.buf = Vec::new();
    }

    fn close_on_error<T>(&mut self, result: Result<T, SessionError>) -> Result<T, SessionError> {
        if result.is_err() {
            self.close();
        }
        result
    }

    async fn write_frame(
        stream: Option<&mut Unauthenticated<S>>,
        code: u16,
        payload: Vec<u8>,
    ) -> Result<(), SessionError> {
        let stream = stream.ok_or(SessionError::SessionClosed)?;
        if code == 0 || MessageType::from_u16(code).is_some() {
            return Err(SessionError::CodeNotSendable { code });
        }
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(SessionError::LimitExceeded {
                declared: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        let bytes = Frame {
            version: WireVersion::V1,
            message_type: code,
            payload,
        }
        .encode()
        .map_err(SessionError::Encoding)?;
        stream.write_all(&bytes).await.map_err(SessionError::Io)?;
        stream.flush().await.map_err(SessionError::Io)
    }

    /// Returns the next 8 header bytes, reading only what the header still
    /// needs, so no payload byte is read before the header checks.
    async fn read_header(&mut self) -> Result<Vec<u8>, SessionError> {
        let stream = self.stream.as_mut().ok_or(SessionError::SessionClosed)?;
        while self.buf.len() < FRAME_HEADER_LEN {
            let start = self.buf.len();
            self.buf.resize(FRAME_HEADER_LEN, 0);
            let read = stream.read(&mut self.buf[start..]).await;
            let n = read.map_err(SessionError::Io)?;
            self.buf.truncate(start + n);
            if n == 0 {
                return Err(SessionError::ConnectionClosed);
            }
        }
        Ok(self.buf.drain(..FRAME_HEADER_LEN).collect())
    }
}

/// Header checks after authentication, in order: wire major, declared length,
/// code. Length precedes code because, with every code rejected in v1, the
/// `MAX_PAYLOAD_LEN` bound would otherwise be unreachable; wire major still
/// precedes code as `docs/spec/wire-registry.md` "Validation precedence"
/// requires.
fn check_header(header: Vec<u8>) -> Result<Infallible, SessionError> {
    let major = u16::from_be_bytes([header[0], header[1]]);
    if !(WireVersion { major }).is_supported() {
        return Err(SessionError::UnsupportedWireVersion { major });
    }
    let declared = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if declared > MAX_PAYLOAD_LEN {
        return Err(SessionError::LimitExceeded {
            declared,
            max: MAX_PAYLOAD_LEN,
        });
    }
    let code = u16::from_be_bytes([header[2], header[3]]);
    Err(match MessageType::from_u16(code) {
        Some(received) => SessionError::ProtocolViolation { received },
        None => SessionError::UnknownMessageType { code },
    })
}
