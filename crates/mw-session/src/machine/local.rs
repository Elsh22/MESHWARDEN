//! This node's own certificate, as the machine needs it.

use mw_identity::{NodeCertificate, NodeId};
use mw_proto::{BoundedBytes, MAX_CERTIFICATE_WIRE_BYTES};

/// This node's certificate: the exact wire octets plus the decoded form.
///
/// Built before the machine starts, so a certificate that does not decode is
/// the caller's configuration error, reported by `mw-identity`, and never
/// reaches the machine as a peer failure (QUEUE Decisions in force, T3 local
/// certificate). Decoding is not verification: the `AuthMachine` constructor
/// checks the issuer signature and the validity window at its `now` and
/// fails with [`AuthError::LocalCertificateInvalid`](super::AuthError).
#[derive(Debug, Clone)]
pub struct LocalCertificate {
    wire: BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>,
    cert: NodeCertificate,
}

impl LocalCertificate {
    /// Decodes `wire` with `NodeCertificate::from_wire_bytes` and keeps the
    /// octets unchanged. They are sent and bound into the transcript as-is
    /// (ADR-017 "Normative parsing rules" rule 3).
    pub fn from_wire_bytes(
        wire: BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>,
    ) -> Result<Self, mw_identity::Error> {
        let cert = NodeCertificate::from_wire_bytes(wire.as_slice())?;
        Ok(Self { wire, cert })
    }

    /// The certificate's wire octets, exactly as supplied.
    pub fn wire_bytes(&self) -> &BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES> {
        &self.wire
    }

    /// The certificate subject: this node's identity.
    pub fn subject(&self) -> NodeId {
        self.cert.subject
    }

    /// Unix seconds, exclusive. The first term of `session_valid_until`
    /// (ADR-017 "Session validity and expiry").
    pub fn valid_until(&self) -> u64 {
        self.cert.valid_until
    }

    /// The decoded certificate, for the constructor's verification.
    pub(super) fn certificate(&self) -> &NodeCertificate {
        &self.cert
    }
}
