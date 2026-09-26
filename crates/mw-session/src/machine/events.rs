//! Inputs and outputs of the pure authentication machine (ADR-017
//! "Division of responsibility", "Authentication flow", "Transition points").
//!
//! The machine consumes decoded `mw-proto` messages. Framing, the message
//! code, and the pre-authentication byte budget are the driver's (QUEUE
//! Decisions in force; ADR-017 "Pre-authentication resource bounds").

use mw_crypto::ed25519::PublicKey;
use mw_crypto::{AlgId, Signature};
use mw_proto::{
    AuthConfirm, AuthInit, AuthResponse, BoundedBytes, MAX_AUTH_TRANSCRIPT_BYTES,
    MAX_CERTIFICATE_WIRE_BYTES,
};

use super::AuthOutcome;

/// Which end of the TLS connection this machine speaks for. The client is the
/// TLS initiator (ADR-017 "Authentication flow").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Everything the machine needs to begin, all supplied by the driver.
///
/// No field holds private key material (INV-14). The time, the channel
/// binding, and the nonce are inputs because the machine reads no clock and
/// draws no entropy (ADR-017 "Division of responsibility", INV-4).
///
/// No `Debug`: the channel binding is the TLS exporter value, and T8 gives
/// that value a redacted `Debug` at its source.
pub struct AuthStart {
    pub role: Role,
    /// This node's certificate, exactly as it will appear on the wire. It is
    /// sent as-is and bound into the transcript as-is (ADR-017
    /// `AuthTranscriptV1`: "Exact octets observed on the wire").
    pub local_certificate: BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>,
    /// Issuer public key for validating the peer certificate. It comes only
    /// from caller-supplied trusted material, never from the wire (INV-3).
    pub issuer_public_key: PublicKey,
    /// TLS exporter output. Must be exactly 32 bytes (ADR-017 "Exact-length
    /// validation"); the machine checks before use.
    pub channel_binding: BoundedBytes<32>,
    /// This node's nonce from the driver's CSPRNG. Must be exactly 32 bytes.
    pub local_nonce: BoundedBytes<32>,
    /// Unix seconds. Used for peer certificate validity and as
    /// `authenticated_at` (ADR-017 "Session validity and expiry").
    pub now: u64,
    /// Upper bound on session length in seconds, the third term of
    /// `session_valid_until`. No default is chosen here (QUEUE Decisions in
    /// force).
    pub policy_max_session_duration: u64,
}

/// A decoded authentication message, in either direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMessage {
    AuthInit(AuthInit),
    AuthResponse(AuthResponse),
    AuthConfirm(AuthConfirm),
}

/// An event fed to the machine after it has started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthInput {
    /// A message decoded by the driver from the peer.
    Message(AuthMessage),
    /// The driver's answer to the last [`SignRequest`]: a signature over its
    /// `signing_bytes` by the key matching the local certificate. The machine
    /// receives the signature, never the key (INV-14).
    Signature(Signature),
}

/// The kind of an [`AuthInput`], named in errors about input order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    AuthInit,
    AuthResponse,
    AuthConfirm,
    Signature,
}

/// A request that the driver sign `signing_bytes` with the local private key
/// (ADR-017 "Division of responsibility": the machine "emits a request to
/// sign; it never holds or receives private key material").
///
/// `Debug` prints the length of `signing_bytes`, not the bytes, because the
/// transcript embeds the channel binding verbatim. Proven by
/// `sign_request_debug_prints_signing_bytes_length_not_contents` in
/// `tests/api.rs`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignRequest {
    /// The role this signature is made in, as bound into the transcript.
    pub role: Role,
    /// The algorithm the signature must use: `auth_algorithm`, Ed25519 in v1
    /// (ADR-017 "v1 validation rules").
    pub algorithm: AlgId,
    /// `AuthTranscriptV1::to_signing_bytes` output. Never a raw message, a
    /// bare nonce, or the exporter value alone (ADR-017 "Authentication
    /// flow", "What is signed").
    pub signing_bytes: BoundedBytes<MAX_AUTH_TRANSCRIPT_BYTES>,
}

impl core::fmt::Debug for SignRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignRequest")
            .field("role", &self.role)
            .field("algorithm", &self.algorithm)
            .field("signing_bytes_len", &self.signing_bytes.len())
            .finish()
    }
}

/// What the machine asks the driver to do next.
#[derive(Debug)]
pub enum AuthOutput {
    /// Write this message to the peer, then feed the next inbound message.
    Send(AuthMessage),
    /// Sign, then feed the result back as [`AuthInput::Signature`].
    Sign(SignRequest),
    /// Authentication succeeded.
    ///
    /// Client: `final_message` is the `AUTH_CONFIRM` to write. The client
    /// transitions only after that write succeeds (ADR-017 "Transition
    /// points"). Server: `final_message` is `None`; it transitions after
    /// validating `AUTH_CONFIRM`, and v1 has no server acknowledgement.
    Authenticated {
        final_message: Option<AuthConfirm>,
        outcome: AuthOutcome,
    },
}
