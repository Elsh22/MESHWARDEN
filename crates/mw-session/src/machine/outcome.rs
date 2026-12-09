//! The verified result of authentication (ADR-017 "Division of
//! responsibility", `AuthOutcome`).

use mw_crypto::AlgId;
use mw_identity::NodeId;
use mw_proto::{BoundedVec, MAX_CERT_CAPABILITIES};

/// A verified peer identity and the session's validity bound.
///
/// Fields are private. The machine produces this only after every check
/// succeeds, and `mw-session::driver` constructs `AuthenticatedSession<S>`
/// only from one the machine produced (INV-5). The one other constructor,
/// `new_unverified_for_tests`, exists only with the `test-support` cargo
/// feature (INV-5, Rev 7), which no shipping binary enables. Proven by the
/// structural test in `tests/test_support_gate.rs`. It is an identity
/// assertion, not an authorization grant (INV-6).
///
/// Capabilities are raw registry codes, because a peer certificate may carry
/// codes this build cannot resolve (ADR-017 "Capability accessor discipline",
/// Amendment 1). The three accessors follow that discipline:
/// [`capability_codes`](Self::capability_codes) (complete),
/// [`has_capability`](Self::has_capability) (complete and correct), and
/// [`known_capabilities_lossy`](Self::known_capabilities_lossy) (lossy, and
/// named so).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOutcome {
    peer_node_id: NodeId,
    peer_capability_codes: BoundedVec<u16, MAX_CERT_CAPABILITIES>,
    authenticated_at: u64,
    session_valid_until: u64,
}

impl AuthOutcome {
    /// Test-only constructor. Not part of the supported API.
    ///
    /// Performs no validation. Compiled only with the `test-support` cargo
    /// feature (ADR-017 INV-5, Rev 7), so no build without that feature can
    /// name it.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn new_unverified_for_tests(
        peer_node_id: NodeId,
        peer_capability_codes: BoundedVec<u16, MAX_CERT_CAPABILITIES>,
        authenticated_at: u64,
        session_valid_until: u64,
    ) -> Self {
        Self {
            peer_node_id,
            peer_capability_codes,
            authenticated_at,
            session_valid_until,
        }
    }

    /// Built by the machine after every check succeeded (ADR-017 "Division
    /// of responsibility": a "verified `AuthOutcome`").
    pub(super) fn verified(
        peer_node_id: NodeId,
        peer_capability_codes: BoundedVec<u16, MAX_CERT_CAPABILITIES>,
        authenticated_at: u64,
        session_valid_until: u64,
    ) -> Self {
        Self {
            peer_node_id,
            peer_capability_codes,
            authenticated_at,
            session_valid_until,
        }
    }

    /// The authenticated peer, equal to the subject of the verified peer
    /// certificate (ADR-017 "NodeId representation").
    pub fn peer_node_id(&self) -> NodeId {
        self.peer_node_id
    }

    /// Complete, authoritative capability set as raw registry codes, in
    /// certificate order, unknown codes included.
    pub fn capability_codes(&self) -> &[u16] {
        self.peer_capability_codes.as_slice()
    }

    /// Complete and correct for both positive and negative queries.
    ///
    /// Converts `alg` to its registry code and searches the raw set. Stored
    /// codes are never resolved first, so an unresolvable code cannot change
    /// the answer.
    pub fn has_capability(&self, alg: AlgId) -> bool {
        self.capability_codes().contains(&alg.as_u16())
    }

    /// LOSSY: yields only codes this build can resolve to an [`AlgId`].
    ///
    /// This is **not** the complete capability set. Unknown codes are
    /// omitted. Authorization decisions over capabilities must use
    /// [`capability_codes`](Self::capability_codes) or
    /// [`has_capability`](Self::has_capability).
    pub fn known_capabilities_lossy(&self) -> impl Iterator<Item = AlgId> + '_ {
        self.capability_codes()
            .iter()
            .filter_map(|&code| AlgId::from_u16(code).ok())
    }

    /// Unix seconds: the `now` supplied when authentication completed.
    pub fn authenticated_at(&self) -> u64 {
        self.authenticated_at
    }

    /// Unix seconds, exclusive: the minimum of both certificates'
    /// `valid_until` and `authenticated_at + policy_max_session_duration`
    /// (ADR-017 "Session validity and expiry").
    pub fn session_valid_until(&self) -> u64 {
        self.session_valid_until
    }
}
