//! Machine-level authentication errors (ADR-017 "Failure behavior").
//!
//! Variant names are the ADR-017 Failure behavior and Testing obligations
//! (Negative) names for rows the machine owns. Framing rows
//! (`MalformedMessage`, `UnknownMessageType`, message payload bounds, the
//! cumulative pre-authentication budget), `ChannelBindingUnavailable`, and
//! `SessionExpired` belong to the driver and `AuthenticatedSession`, not here
//! (QUEUE Decisions in force). Every error is local: v1 sends no error
//! information on the wire.

use super::{InputKind, Role};

/// Why authentication failed.
///
/// ADR-017 INV-9 requires every one of these to end the exchange with no
/// retry and no partial state. The machine that must honor that lands in
/// Slice 4c/4d, which carry the proof.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Failure behavior: "Unsupported `auth_version`".
    #[error("unsupported auth_version {received}")]
    UnsupportedVersion { received: u16 },

    /// Failure behavior: "Any size or count bound exceeded" and "`capabilities`
    /// exceeding `MAX_CERT_CAPABILITIES`" (Negative: "Certificate with 65
    /// capabilities"), for bounds inside the peer certificate, and for the
    /// local signature fed back as [`AuthInput::Signature`](super::AuthInput)
    /// when it exceeds `MAX_SIGNATURE_BYTES`.
    ///
    /// Certificates reach the machine as `BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>`,
    /// so the whole-certificate bound is enforced by the `mw-proto` message
    /// decode in the driver, never here. Inside the certificate, a capability
    /// list over the bound fails `mw_proto::decode_exact`, whose
    /// `BoundExceeded` does not name the field (see `mw_identity::Error::Wire`),
    /// so neither does this variant.
    #[error("declared {declared}; maximum is {max}")]
    LimitExceeded { declared: usize, max: usize },

    /// Failure behavior: "Exact-length field with wrong length", "Empty,
    /// multiple, or duplicate proof signatures", "Node id unparseable or ≠
    /// certificate subject", "Out-of-order message; message after completion;
    /// nonce reuse".
    #[error("protocol violation: {0}")]
    ProtocolViolation(ViolationKind),

    /// Failure behavior: "Non-canonical certificate encoding" (Negative:
    /// "Non-canonical certificate encoding"), and any other structural
    /// certificate decode failure that is not a bound.
    #[error("malformed peer certificate")]
    MalformedCertificate(#[source] mw_identity::Error),

    /// Failure behavior: "Certificate subject mismatch", "Certificate issuer
    /// mismatch", "Certificate signature invalid".
    #[error("peer certificate invalid: {0}")]
    PeerCertificateInvalid(CertificateFault),

    /// Failure behavior: "Certificate outside `valid_from`..`valid_until` at
    /// supplied `now`" (Negative row of the same name).
    #[error("peer certificate not valid at {now}: window {valid_from}..{valid_until}")]
    PeerCertificateNotValidAt {
        now: u64,
        valid_from: u64,
        valid_until: u64,
    },

    /// Failure behavior: "Unknown or mismatched signature algorithm"
    /// (Negative: "Unknown algorithm code", "Unknown signature algorithm
    /// code", "Signature algorithm ≠ `auth_algorithm`", "Signature algorithm
    /// ≠ certificate key algorithm").
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(AlgorithmRejection),

    /// Failure behavior: "Proof signature invalid" (Negative: "Tampered proof
    /// signature").
    #[error("peer authentication proof does not verify")]
    AuthProofInvalid,

    /// Failure behavior: "Peer certificate subject equals local certificate
    /// subject (Rev 7)" (Negative row of the same name). Checked on both
    /// roles only after the peer certificate decodes and verifies, so a
    /// same-subject certificate that fails `verify` reports that failure
    /// instead. Proven by the tests in `tests/self_connection.rs`, for
    /// example `server_same_subject_certificate_with_bad_issuer_signature_is_bad_signature_not_self_connection`.
    /// The check also runs before the client verifies the server proof; no
    /// written rule requires that order, so no test asserts it.
    #[error("peer certificate subject equals the local subject")]
    SelfConnection,

    /// LOCAL fault, not a peer error: this node's own certificate failed
    /// `NodeCertificate::verify` against the supplied issuer key at the
    /// supplied `now`. Raised only by the `AuthMachine` constructors, before
    /// any message is produced (QUEUE Decisions in force, T3 local
    /// certificate check). Not an ADR-017 Failure behavior row, which lists
    /// peer failures only. The source is the `mw-identity` error unchanged.
    /// Proven by `local_certificate_not_yet_valid_fails_start_with_local_certificate_invalid`,
    /// `local_certificate_at_valid_until_fails_start_with_local_certificate_invalid`,
    /// and `local_certificate_from_wrong_issuer_fails_start_with_local_certificate_invalid`
    /// in `tests/client.rs`.
    #[error("local certificate is not valid for this issuer at the supplied time")]
    LocalCertificateInvalid(#[source] mw_identity::Error),

    /// `AuthTranscriptV1` or an outbound message could not be built from
    /// fields the machine had already validated. Not an ADR-017 row: no input
    /// reaches it in v1, because every exact-length field is checked first,
    /// the worst-case transcript is 4293 bytes against
    /// `MAX_AUTH_TRANSCRIPT_BYTES` (8192), and the only size bound an input
    /// can break is reported as [`LimitExceeded`](Self::LimitExceeded). It
    /// exists so the machine returns an error instead of panicking if those
    /// facts ever drift.
    #[error("authentication data could not be encoded")]
    Encoding(#[source] mw_proto::Error),
}

/// The rule broken in an [`AuthError::ProtocolViolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ViolationKind {
    /// "v1 signature-list rules": empty list.
    #[error("empty proof signature list")]
    EmptySignatureList,
    /// "v1 signature-list rules": more than one signature, all with distinct
    /// algorithm codes.
    #[error("{count} proof signatures; v1 permits exactly one")]
    MultipleSignatures { count: usize },
    /// "v1 signature-list rules": duplicate algorithm codes. Reported in
    /// preference to `MultipleSignatures` when both apply, as the more
    /// specific finding.
    #[error("duplicate proof signature algorithm code {code:#06x}")]
    DuplicateSignatureAlgorithm { code: u16 },
    /// "Exact-length validation": within bound but not exact.
    #[error("{field} is {actual} bytes; exactly {expected} required")]
    ExactLength {
        field: ExactLengthField,
        expected: usize,
        actual: usize,
    },
    /// "NodeId representation" rule 1: the transcript node id for `endpoint`
    /// does not parse as a valid `NodeId`.
    #[error("{endpoint:?} node id does not parse")]
    NodeIdUnparseable { endpoint: Role },
    /// "NodeId representation" rule 2: the transcript node id for `endpoint`
    /// is not the subject of that endpoint's certificate.
    #[error("{endpoint:?} node id is not its certificate subject")]
    NodeIdSubjectMismatch { endpoint: Role },
    /// An input the machine does not accept in its current state: an
    /// out-of-order message, or any input after completion.
    #[error("unexpected {received:?}")]
    UnexpectedInput { received: InputKind },
    /// The peer's nonce equals this node's nonce.
    #[error("peer nonce reuses the local nonce")]
    NonceReuse,
}

/// The field named by [`ViolationKind::ExactLength`] ("Exact-length
/// validation" table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactLengthField {
    ChannelBinding,
    ClientNonce,
    ServerNonce,
    ClientNodeId,
    ServerNodeId,
}

impl core::fmt::Display for ExactLengthField {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ChannelBinding => "channel_binding",
            Self::ClientNonce => "client_nonce",
            Self::ServerNonce => "server_nonce",
            Self::ClientNodeId => "client_node_id",
            Self::ServerNodeId => "server_node_id",
        })
    }
}

/// The reason in an [`AuthError::PeerCertificateInvalid`].
///
/// The first three are the ADR-017 Failure behavior rows. The last two are
/// the other semantic rejections of `NodeCertificate::verify` that are not
/// temporal (ADR-017 "Certificate validation ordering", "Legacy:
/// `NodeCertificate.public_key` is untagged").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CertificateFault {
    #[error("subject does not match the certificate public key")]
    SubjectKeyMismatch,
    #[error("issuer does not match the trusted issuer key")]
    IssuerKeyMismatch,
    #[error("issuer signature does not verify")]
    BadSignature,
    #[error("subject public key is not a well-formed Ed25519 key")]
    MalformedSubjectPublicKey,
    #[error("validity window {valid_from}..{valid_until} is too long, inverted, or empty")]
    LifetimeExceedsMaximum { valid_from: u64, valid_until: u64 },
}

/// The reason in an [`AuthError::UnsupportedAlgorithm`] ("v1 validation
/// rules", "v1 signature-list rules").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AlgorithmRejection {
    /// An acted-upon code that is not in the algorithm registry (registry
    /// invariant 3).
    #[error("{field:?} algorithm code {code:#06x} is unknown")]
    UnknownCode { field: AlgorithmField, code: u16 },
    /// Rule 2: the proof signature's algorithm is not `auth_algorithm`.
    #[error("proof algorithm {code:#06x} is not auth_algorithm {auth_algorithm:#06x}")]
    NotAuthAlgorithm { code: u16, auth_algorithm: u16 },
    /// Rule 3: the proof signature's algorithm is not the peer certificate's
    /// public-key algorithm.
    #[error(
        "proof algorithm {code:#06x} is not the certificate key algorithm {key_algorithm:#06x}"
    )]
    NotCertificateKeyAlgorithm { code: u16, key_algorithm: u16 },
}

/// Where an unknown acted-upon algorithm code was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmField {
    /// `WireSignature.algorithm` in a proof signature list.
    ProofSignature,
    /// The peer certificate's signature algorithm.
    CertificateSignature,
}
