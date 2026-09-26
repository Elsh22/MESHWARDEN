//! Pure authentication state machine, `AuthMachine` (ADR-017 "Division of
//! responsibility", `mw-session::machine`).
//!
//! Per ADR-017, the machine consumes validated inputs and events and
//! produces authentication outputs or a verified [`AuthOutcome`]. It
//! performs certificate validation, transcript construction, and signature
//! verification with public keys only. To sign, it emits a [`SignRequest`];
//! it never holds or receives private key material (ADR-017 Security
//! invariants, INV-14).
//!
//! It does not own or consume the TLS stream or construct
//! `AuthenticatedSession<S>`. It performs no I/O, reads no clock, runs no
//! timer, and draws no entropy. The current time, the channel binding, and
//! nonces are inputs supplied by the driver in [`AuthStart`].
//!
//! This module holds the machine's inputs ([`AuthStart`], [`AuthInput`]),
//! outputs ([`AuthOutput`]), result ([`AuthOutcome`]), and errors
//! ([`AuthError`]). The machine itself lands with the client and server
//! paths (Slice 4c, 4d).
//!
//! `xtask/check-machine-purity.sh`, run by `xtask/gate.sh`, enforces the
//! textual part of these rules on every `machine` source file.

mod error;
mod events;
mod outcome;

pub use error::{
    AlgorithmField, AlgorithmRejection, AuthError, CertificateFault, ExactLengthField,
    ViolationKind,
};
pub use events::{AuthInput, AuthMessage, AuthOutput, AuthStart, InputKind, Role, SignRequest};
pub use outcome::AuthOutcome;
