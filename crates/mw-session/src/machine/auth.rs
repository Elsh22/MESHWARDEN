//! `AuthMachine`, the pure authentication state machine (ADR-017 "Division
//! of responsibility"). Slice 4c implements the client role, Slice 4d the
//! server role.

use mw_crypto::ed25519::PublicKey;
use mw_crypto::{AlgId, Signature, Verifier as _};
use mw_identity::{NodeCertificate, NodeId};
use mw_proto::{
    AUTH_ROLE_CLIENT, AUTH_ROLE_SERVER, AUTH_TRANSCRIPT_DOMAIN_V1, AuthConfirm, AuthInit,
    AuthResponse, AuthTranscriptV1, BoundedBytes, BoundedVec, MAX_AUTH_TRANSCRIPT_BYTES,
    MAX_CERTIFICATE_WIRE_BYTES, MAX_PROOF_SIGNATURES, MAX_SIGNATURE_BYTES, WireSignature,
};

use super::{
    AlgorithmField, AlgorithmRejection, AuthError, AuthInput, AuthMessage, AuthOutcome, AuthOutput,
    AuthStart, CertificateFault, ExactLengthField, InputKind, LocalCertificate, Role, SignRequest,
    ViolationKind,
};

/// `auth_version` 1, the literal from the ADR-017 `AuthTranscriptV1` block.
/// It is a wire constant and belongs in `mw-proto`; it lives here only until
/// the maintainer moves it (QUEUE Decisions in force, T3 auth_version).
const AUTH_VERSION_V1: u16 = 1;

/// v1 is a fixed-algorithm protocol: `auth_algorithm` is Ed25519 (ADR-017
/// "v1 validation rules" rule 1).
const AUTH_ALGORITHM: AlgId = AlgId::Ed25519;

/// The certificate public-key algorithm. The field is untagged, so this is
/// the v1 assumption, not a wire fact (ADR-017 "Legacy:
/// `NodeCertificate.public_key` is untagged").
const CERTIFICATE_KEY_ALGORITHM: AlgId = AlgId::Ed25519;

/// ADR-017 "Exact-length validation".
const CHANNEL_BINDING_LEN: usize = 32;
const NONCE_LEN: usize = 32;
const NODE_ID_LEN: usize = 34;

/// The sans-I/O authentication machine for one connection.
///
/// It receives every input from the driver ([`AuthStart`], [`AuthInput`]),
/// holds only public keys, and asks the driver to sign through
/// [`SignRequest`] (INV-14). Any error is terminal: the machine accepts no
/// further input, so a failed exchange leaves no partial state to resume
/// (ADR-017 "Failure behavior", INV-9). Proven by
/// `valid_response_after_rejected_response_is_unexpected_input`,
/// `valid_response_after_out_of_order_input_is_unexpected_input`, and
/// `correct_signature_after_rejected_signature_is_unexpected_input` in
/// `tests/client.rs`, and by `valid_auth_init_after_rejected_auth_init_is_unexpected_input`,
/// `valid_auth_init_after_out_of_order_input_is_unexpected_input`,
/// `correct_server_signature_after_rejected_signature_is_unexpected_input`,
/// and `valid_auth_confirm_after_rejected_auth_confirm_is_unexpected_input`
/// in `tests/server.rs`.
///
/// No `Debug`: it holds the channel binding.
pub struct AuthMachine {
    fixed: Fixed,
    state: State,
}

/// Inputs fixed at start.
struct Fixed {
    local: LocalCertificate,
    issuer_public_key: PublicKey,
    channel_binding: BoundedBytes<CHANNEL_BINDING_LEN>,
    local_nonce: BoundedBytes<NONCE_LEN>,
    now: u64,
    policy_max_session_duration: u64,
}

enum State {
    /// Client: `AUTH_INIT` was emitted.
    ClientAwaitingResponse,
    /// Client: the server proof verified; the client's own signature is
    /// pending. `outcome` is released only with `AUTH_CONFIRM`.
    ClientAwaitingSignature { outcome: AuthOutcome },
    /// Server: waiting for `AUTH_INIT`. Nothing has been sent.
    ServerAwaitingInit,
    /// Server: `AUTH_INIT` validated; the server's own signature is pending.
    ServerAwaitingSignature(Box<ServerPending>),
    /// Server: `AUTH_RESPONSE` was emitted; waiting for `AUTH_CONFIRM`.
    ServerAwaitingConfirm(Box<ServerPending>),
    /// Authentication completed.
    Done,
    /// A check failed. Also the placeholder while an input is processed, so
    /// an error leaves the machine here.
    Failed,
}

/// What the server keeps between `AUTH_INIT` and `AUTH_CONFIRM`.
struct ServerPending {
    /// The client certificate, already verified at `now`. Its key verifies
    /// the client proof.
    peer: NodeCertificate,
    /// The role-Client transcript signing bytes the client proof must cover.
    client_signing_bytes: BoundedBytes<MAX_AUTH_TRANSCRIPT_BYTES>,
    /// Released only after `AUTH_CONFIRM` validates (ADR-017 "Transition
    /// points"). Proven by
    /// `server_signature_yields_auth_response_with_version_nonce_exact_certificate_and_one_signature`
    /// and `valid_auth_confirm_yields_authenticated_with_no_final_message_and_verified_outcome`
    /// in `tests/server.rs`.
    outcome: AuthOutcome,
}

impl AuthMachine {
    /// Starts the client (TLS initiator) side and returns the `AUTH_INIT` to
    /// write (ADR-017 "Authentication flow", M1).
    ///
    /// Rejects a channel binding or local nonce that is not exactly 32 bytes
    /// with `ProtocolViolation` ("Exact-length validation"), then a local
    /// certificate that does not verify against `issuer_public_key` at `now`
    /// with `LocalCertificateInvalid`. Nothing is sent in either case.
    pub fn start_client(start: AuthStart) -> Result<(Self, AuthOutput), AuthError> {
        check_start(&start, Role::Client)?;
        let init = AuthInit {
            auth_version: AUTH_VERSION_V1,
            client_nonce: start.local_nonce.clone(),
            client_certificate: start.local_certificate.wire_bytes().clone(),
        };
        let machine = Self {
            fixed: Fixed::from(start),
            state: State::ClientAwaitingResponse,
        };
        Ok((machine, AuthOutput::Send(AuthMessage::AuthInit(init))))
    }

    /// Starts the server (TLS responder) side. Nothing is sent: the server
    /// waits for `AUTH_INIT` (ADR-017 "Authentication flow", M1).
    ///
    /// Rejects a channel binding or local nonce that is not exactly 32 bytes
    /// with `ProtocolViolation` ("Exact-length validation"; the local nonce
    /// is named `ServerNonce`), then a local certificate that does not verify
    /// against `issuer_public_key` at `now` with `LocalCertificateInvalid`.
    pub fn start_server(start: AuthStart) -> Result<Self, AuthError> {
        check_start(&start, Role::Server)?;
        Ok(Self {
            fixed: Fixed::from(start),
            state: State::ServerAwaitingInit,
        })
    }

    /// Feeds the next event and returns what the driver must do next.
    ///
    /// An input the current state does not accept is
    /// `ProtocolViolation(UnexpectedInput)`: an out-of-order message, or any
    /// input after completion or after an error (ADR-017 "Failure
    /// behavior").
    pub fn handle(&mut self, input: AuthInput) -> Result<AuthOutput, AuthError> {
        let state = core::mem::replace(&mut self.state, State::Failed);
        let (next, output) = match (state, input) {
            (
                State::ClientAwaitingResponse,
                AuthInput::Message(AuthMessage::AuthResponse(response)),
            ) => self.client_on_response(&response)?,
            (State::ClientAwaitingSignature { outcome }, AuthInput::Signature(signature)) => {
                client_on_signature(signature, outcome)?
            }
            (State::ServerAwaitingInit, AuthInput::Message(AuthMessage::AuthInit(init))) => {
                self.server_on_init(&init)?
            }
            (State::ServerAwaitingSignature(pending), AuthInput::Signature(signature)) => {
                self.server_on_signature(signature, pending)?
            }
            (
                State::ServerAwaitingConfirm(pending),
                AuthInput::Message(AuthMessage::AuthConfirm(confirm)),
            ) => server_on_confirm(&confirm, *pending)?,
            (_, input) => {
                return Err(AuthError::ProtocolViolation(
                    ViolationKind::UnexpectedInput {
                        received: input_kind(&input),
                    },
                ));
            }
        };
        self.state = next;
        Ok(output)
    }

    /// Validates `AUTH_RESPONSE` and verifies the server's proof (ADR-017
    /// "Authentication flow", M2).
    ///
    /// Order: version, exact lengths, nonce reuse, signature list, signature
    /// algorithm, peer certificate (decode, then `verify` in the ADR-017
    /// "Certificate validation ordering"), self-connection, node ids, proof.
    /// Structural and cheap checks come before cryptographic ones.
    fn client_on_response(
        &self,
        response: &AuthResponse,
    ) -> Result<(State, AuthOutput), AuthError> {
        let fixed = &self.fixed;
        if response.auth_version != AUTH_VERSION_V1 {
            return Err(AuthError::UnsupportedVersion {
                received: response.auth_version,
            });
        }
        exact_len(
            response.server_nonce.as_slice(),
            ExactLengthField::ServerNonce,
            NONCE_LEN,
        )?;
        if response.server_nonce == fixed.local_nonce {
            return Err(AuthError::ProtocolViolation(ViolationKind::NonceReuse));
        }
        let proof = single_proof(response.signatures.as_slice())?;
        let peer = peer_certificate(
            &response.server_certificate,
            &fixed.issuer_public_key,
            fixed.now,
        )?;
        reject_self_connection(&fixed.local, &peer)?;

        let client_node_id = transcript_node_id(fixed.local.subject(), Role::Client)?;
        let server_node_id = transcript_node_id(peer.subject, Role::Server)?;
        let transcript = |role: u8| {
            signing_bytes(
                role,
                &fixed.channel_binding,
                &client_node_id,
                &server_node_id,
                &fixed.local_nonce,
                &response.server_nonce,
                fixed.local.wire_bytes(),
                &response.server_certificate,
            )
        };

        verify_proof(&peer, &transcript(AUTH_ROLE_SERVER)?, proof)?;
        let outcome = verified_outcome(fixed, &peer)?;

        let request = SignRequest {
            role: Role::Client,
            algorithm: AUTH_ALGORITHM,
            signing_bytes: transcript(AUTH_ROLE_CLIENT)?,
        };
        Ok((
            State::ClientAwaitingSignature { outcome },
            AuthOutput::Sign(request),
        ))
    }

    /// Validates `AUTH_INIT` and asks for the server's signature (ADR-017
    /// "Authentication flow", M1 to M2).
    ///
    /// Order mirrors `client_on_response` without the signature list, which
    /// `AUTH_INIT` does not carry: version, exact length, nonce reuse, peer
    /// certificate (decode, then `verify`), self-connection, node ids. The
    /// outcome is computed here but kept until `AUTH_CONFIRM` validates
    /// (ADR-017 "Transition points").
    fn server_on_init(&self, init: &AuthInit) -> Result<(State, AuthOutput), AuthError> {
        let fixed = &self.fixed;
        if init.auth_version != AUTH_VERSION_V1 {
            return Err(AuthError::UnsupportedVersion {
                received: init.auth_version,
            });
        }
        exact_len(
            init.client_nonce.as_slice(),
            ExactLengthField::ClientNonce,
            NONCE_LEN,
        )?;
        if init.client_nonce == fixed.local_nonce {
            return Err(AuthError::ProtocolViolation(ViolationKind::NonceReuse));
        }
        let peer = peer_certificate(
            &init.client_certificate,
            &fixed.issuer_public_key,
            fixed.now,
        )?;
        reject_self_connection(&fixed.local, &peer)?;

        let client_node_id = transcript_node_id(peer.subject, Role::Client)?;
        let server_node_id = transcript_node_id(fixed.local.subject(), Role::Server)?;
        let transcript = |role: u8| {
            signing_bytes(
                role,
                &fixed.channel_binding,
                &client_node_id,
                &server_node_id,
                &init.client_nonce,
                &fixed.local_nonce,
                &init.client_certificate,
                fixed.local.wire_bytes(),
            )
        };

        let outcome = verified_outcome(fixed, &peer)?;
        let pending = ServerPending {
            client_signing_bytes: transcript(AUTH_ROLE_CLIENT)?,
            peer,
            outcome,
        };
        let request = SignRequest {
            role: Role::Server,
            algorithm: AUTH_ALGORITHM,
            signing_bytes: transcript(AUTH_ROLE_SERVER)?,
        };
        Ok((
            State::ServerAwaitingSignature(Box::new(pending)),
            AuthOutput::Sign(request),
        ))
    }

    /// Wraps the server's own signature into `AUTH_RESPONSE` (M2), with the
    /// local nonce and the local certificate's exact wire octets.
    ///
    /// The signature checks are the client's (`local_signature_list`).
    fn server_on_signature(
        &self,
        signature: Signature,
        pending: Box<ServerPending>,
    ) -> Result<(State, AuthOutput), AuthError> {
        let response = AuthResponse {
            auth_version: AUTH_VERSION_V1,
            server_nonce: self.fixed.local_nonce.clone(),
            server_certificate: self.fixed.local.wire_bytes().clone(),
            signatures: local_signature_list(signature)?,
        };
        Ok((
            State::ServerAwaitingConfirm(pending),
            AuthOutput::Send(AuthMessage::AuthResponse(response)),
        ))
    }
}

/// Validates `AUTH_CONFIRM` (M3): the signature list rules, then the client
/// proof over the role-Client transcript with the verified client
/// certificate's key. Only then is the outcome released; the server
/// transitions here and sends nothing (ADR-017 "Transition points").
fn server_on_confirm(
    confirm: &AuthConfirm,
    pending: ServerPending,
) -> Result<(State, AuthOutput), AuthError> {
    let proof = single_proof(confirm.signatures.as_slice())?;
    verify_proof(&pending.peer, &pending.client_signing_bytes, proof)?;
    Ok((
        State::Done,
        AuthOutput::Authenticated {
            final_message: None,
            outcome: pending.outcome,
        },
    ))
}

impl From<AuthStart> for Fixed {
    fn from(start: AuthStart) -> Self {
        Self {
            local: start.local_certificate,
            issuer_public_key: start.issuer_public_key,
            channel_binding: start.channel_binding,
            local_nonce: start.local_nonce,
            now: start.now,
            policy_max_session_duration: start.policy_max_session_duration,
        }
    }
}

/// The verified outcome for `peer`, with `session_valid_until` per ADR-017
/// "Session validity and expiry". Saturating, so a large policy duration can
/// never wrap below `now` (QUEUE Decisions in force). Proven by
/// `session_valid_until_with_u64_max_policy_does_not_wrap` in
/// `tests/client.rs` and `server_session_valid_until_with_u64_max_policy_does_not_wrap`
/// in `tests/server.rs`.
fn verified_outcome(fixed: &Fixed, peer: &NodeCertificate) -> Result<AuthOutcome, AuthError> {
    let session_valid_until = fixed
        .local
        .valid_until()
        .min(peer.valid_until)
        .min(fixed.now.saturating_add(fixed.policy_max_session_duration));
    let capability_codes = BoundedVec::new(peer.capabilities.clone()).map_err(limit_or_encoding)?;
    Ok(AuthOutcome::verified(
        peer.subject,
        capability_codes,
        fixed.now,
        session_valid_until,
    ))
}

/// Wraps the client's own signature into `AUTH_CONFIRM` (M3) and releases
/// the outcome. The client transitions once the driver has written it
/// (ADR-017 "Transition points").
///
/// The signature checks are in `local_signature_list`.
fn client_on_signature(
    signature: Signature,
    outcome: AuthOutcome,
) -> Result<(State, AuthOutput), AuthError> {
    Ok((
        State::Done,
        AuthOutput::Authenticated {
            final_message: Some(AuthConfirm {
                signatures: local_signature_list(signature)?,
            }),
            outcome,
        },
    ))
}

/// The one-entry signature list for this node's own signature, as returned
/// by the driver for the last [`SignRequest`].
///
/// The signature must use `auth_algorithm` ("v1 validation rules" rule 2),
/// proven by `local_signature_with_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`,
/// and fit `MAX_SIGNATURE_BYTES`, proven by
/// `local_signature_of_129_bytes_is_limit_exceeded` (both in `tests/client.rs`,
/// with server mirrors `server_local_signature_with_algorithm_other_than_auth_algorithm_is_unsupported_algorithm`
/// and `server_local_signature_of_129_bytes_is_limit_exceeded` in
/// `tests/server.rs`). The machine does not verify its
/// own signature; see the T3 run report.
fn local_signature_list(
    signature: Signature,
) -> Result<BoundedVec<WireSignature, MAX_PROOF_SIGNATURES>, AuthError> {
    if signature.alg != AUTH_ALGORITHM {
        return Err(AuthError::UnsupportedAlgorithm(
            AlgorithmRejection::NotAuthAlgorithm {
                code: signature.alg.as_u16(),
                auth_algorithm: AUTH_ALGORITHM.as_u16(),
            },
        ));
    }
    let bytes =
        BoundedBytes::<MAX_SIGNATURE_BYTES>::new(signature.bytes).map_err(limit_or_encoding)?;
    BoundedVec::new(vec![WireSignature {
        algorithm: signature.alg.as_u16(),
        signature: bytes,
    }])
    .map_err(limit_or_encoding)
}

/// Constructor checks shared by both roles: exact lengths of the driver's
/// inputs ("Exact-length validation"), then the local certificate against
/// the issuer key at `now` (QUEUE Decisions in force, T3 local certificate
/// check). The local nonce is named for `role`.
fn check_start(start: &AuthStart, role: Role) -> Result<(), AuthError> {
    exact_len(
        start.channel_binding.as_slice(),
        ExactLengthField::ChannelBinding,
        CHANNEL_BINDING_LEN,
    )?;
    exact_len(
        start.local_nonce.as_slice(),
        match role {
            Role::Client => ExactLengthField::ClientNonce,
            Role::Server => ExactLengthField::ServerNonce,
        },
        NONCE_LEN,
    )?;
    start
        .local_certificate
        .certificate()
        .verify(&start.issuer_public_key, start.now)
        .map_err(AuthError::LocalCertificateInvalid)
}

fn input_kind(input: &AuthInput) -> InputKind {
    match input {
        AuthInput::Message(AuthMessage::AuthInit(_)) => InputKind::AuthInit,
        AuthInput::Message(AuthMessage::AuthResponse(_)) => InputKind::AuthResponse,
        AuthInput::Message(AuthMessage::AuthConfirm(_)) => InputKind::AuthConfirm,
        AuthInput::Signature(_) => InputKind::Signature,
    }
}

/// ADR-017 "Exact-length validation": within bound but not exact is a
/// `ProtocolViolation` naming the field.
fn exact_len(bytes: &[u8], field: ExactLengthField, expected: usize) -> Result<(), AuthError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(AuthError::ProtocolViolation(ViolationKind::ExactLength {
            field,
            expected,
            actual: bytes.len(),
        }))
    }
}

/// ADR-017 "v1 signature-list rules" and "v1 validation rules": exactly one
/// signature, whose algorithm is known, is `auth_algorithm`, and is the
/// certificate key algorithm. Returns that signature and its algorithm.
fn single_proof(signatures: &[WireSignature]) -> Result<(&WireSignature, AlgId), AuthError> {
    let Some(proof) = signatures.first() else {
        return Err(AuthError::ProtocolViolation(
            ViolationKind::EmptySignatureList,
        ));
    };
    for (i, signature) in signatures.iter().enumerate() {
        if signatures[..i]
            .iter()
            .any(|earlier| earlier.algorithm == signature.algorithm)
        {
            return Err(AuthError::ProtocolViolation(
                ViolationKind::DuplicateSignatureAlgorithm {
                    code: signature.algorithm,
                },
            ));
        }
    }
    if signatures.len() > 1 {
        return Err(AuthError::ProtocolViolation(
            ViolationKind::MultipleSignatures {
                count: signatures.len(),
            },
        ));
    }
    let code = proof.algorithm;
    let alg = AlgId::from_u16(code).map_err(|_| {
        AuthError::UnsupportedAlgorithm(AlgorithmRejection::UnknownCode {
            field: AlgorithmField::ProofSignature,
            code,
        })
    })?;
    if alg != AUTH_ALGORITHM {
        return Err(AuthError::UnsupportedAlgorithm(
            AlgorithmRejection::NotAuthAlgorithm {
                code,
                auth_algorithm: AUTH_ALGORITHM.as_u16(),
            },
        ));
    }
    if alg != CERTIFICATE_KEY_ALGORITHM {
        return Err(AuthError::UnsupportedAlgorithm(
            AlgorithmRejection::NotCertificateKeyAlgorithm {
                code,
                key_algorithm: CERTIFICATE_KEY_ALGORITHM.as_u16(),
            },
        ));
    }
    Ok((proof, alg))
}

/// Decodes the peer certificate from its wire octets and validates it at
/// `now` against the caller-supplied issuer key (INV-3). Decode precedence is
/// ADR-017 "Normative parsing rules"; validation order is ADR-017
/// "Certificate validation ordering", both implemented by `mw-identity`.
fn peer_certificate(
    wire: &BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>,
    issuer_public_key: &PublicKey,
    now: u64,
) -> Result<NodeCertificate, AuthError> {
    let cert = NodeCertificate::from_wire_bytes(wire.as_slice()).map_err(certificate_error)?;
    cert.verify(issuer_public_key, now).map_err(|e| match e {
        mw_identity::Error::NotYetValid { .. } | mw_identity::Error::Expired { .. } => {
            AuthError::PeerCertificateNotValidAt {
                now,
                valid_from: cert.valid_from,
                valid_until: cert.valid_until,
            }
        }
        other => certificate_error(other),
    })?;
    Ok(cert)
}

/// ADR-017 "Division of responsibility" (machine, Rev 7): a verified peer
/// certificate whose subject is the local subject is `SelfConnection`.
fn reject_self_connection(
    local: &LocalCertificate,
    peer: &NodeCertificate,
) -> Result<(), AuthError> {
    if peer.subject == local.subject() {
        Err(AuthError::SelfConnection)
    } else {
        Ok(())
    }
}

/// Maps a peer-certificate failure to the ADR-017 "Failure behavior" row.
fn certificate_error(e: mw_identity::Error) -> AuthError {
    use mw_identity::Error as E;
    match e {
        E::Wire(mw_proto::Error::BoundExceeded { declared, max }) => {
            AuthError::LimitExceeded { declared, max }
        }
        E::WireTooLarge { len, max } => AuthError::LimitExceeded { declared: len, max },
        E::TooManyCapabilities { count, max } => AuthError::LimitExceeded {
            declared: count,
            max,
        },
        E::UnknownAlgorithm(unknown) => {
            AuthError::UnsupportedAlgorithm(AlgorithmRejection::UnknownCode {
                field: AlgorithmField::CertificateSignature,
                code: unknown.code,
            })
        }
        E::SubjectKeyMismatch => {
            AuthError::PeerCertificateInvalid(CertificateFault::SubjectKeyMismatch)
        }
        E::IssuerKeyMismatch => {
            AuthError::PeerCertificateInvalid(CertificateFault::IssuerKeyMismatch)
        }
        E::BadSignature(_) => AuthError::PeerCertificateInvalid(CertificateFault::BadSignature),
        E::MalformedSubjectPublicKey(_) => {
            AuthError::PeerCertificateInvalid(CertificateFault::MalformedSubjectPublicKey)
        }
        E::LifetimeExceedsMaximum {
            valid_from,
            valid_until,
        } => AuthError::PeerCertificateInvalid(CertificateFault::LifetimeExceedsMaximum {
            valid_from,
            valid_until,
        }),
        other => AuthError::MalformedCertificate(other),
    }
}

/// The transcript node-id field for `endpoint`: the canonical 34-byte text
/// of the certificate subject. ADR-017 "NodeId representation" requires that
/// it parse as a `NodeId` equal to that subject; both checks run here.
/// Node ids are not carried by any v1 message, so the field is always derived
/// from a subject that already decoded as a `NodeId`.
fn transcript_node_id(subject: NodeId, endpoint: Role) -> Result<Vec<u8>, AuthError> {
    let text = subject.to_string();
    let field = match endpoint {
        Role::Client => ExactLengthField::ClientNodeId,
        Role::Server => ExactLengthField::ServerNodeId,
    };
    exact_len(text.as_bytes(), field, NODE_ID_LEN)?;
    let parsed: NodeId = text
        .parse()
        .map_err(|_| AuthError::ProtocolViolation(ViolationKind::NodeIdUnparseable { endpoint }))?;
    if parsed != subject {
        return Err(AuthError::ProtocolViolation(
            ViolationKind::NodeIdSubjectMismatch { endpoint },
        ));
    }
    Ok(text.into_bytes())
}

/// `AuthTranscriptV1::to_signing_bytes` for `role`. Both endpoints sign the
/// same field values, differing only in `role` (ADR-017 "Authentication
/// flow"). Certificates are the exact wire octets (ADR-017 "Normative
/// parsing rules" rule 3).
#[allow(clippy::too_many_arguments)]
fn signing_bytes(
    role: u8,
    channel_binding: &BoundedBytes<CHANNEL_BINDING_LEN>,
    client_node_id: &[u8],
    server_node_id: &[u8],
    client_nonce: &BoundedBytes<NONCE_LEN>,
    server_nonce: &BoundedBytes<NONCE_LEN>,
    client_certificate: &BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>,
    server_certificate: &BoundedBytes<MAX_CERTIFICATE_WIRE_BYTES>,
) -> Result<BoundedBytes<MAX_AUTH_TRANSCRIPT_BYTES>, AuthError> {
    let transcript = AuthTranscriptV1::new(
        AUTH_TRANSCRIPT_DOMAIN_V1.to_vec(),
        AUTH_VERSION_V1,
        AUTH_ALGORITHM.as_u16(),
        role,
        channel_binding.as_slice().to_vec(),
        client_node_id.to_vec(),
        server_node_id.to_vec(),
        client_nonce.as_slice().to_vec(),
        server_nonce.as_slice().to_vec(),
        client_certificate.as_slice().to_vec(),
        server_certificate.as_slice().to_vec(),
    )
    .map_err(AuthError::Encoding)?;
    let bytes = transcript.to_signing_bytes().map_err(AuthError::Encoding)?;
    BoundedBytes::new(bytes).map_err(AuthError::Encoding)
}

/// Verifies the peer's proof over `signing_bytes` with the verified peer
/// certificate's public key. Any verification failure is `AuthProofInvalid`
/// ("v1 signature-list rules").
fn verify_proof(
    peer: &NodeCertificate,
    signing_bytes: &BoundedBytes<MAX_AUTH_TRANSCRIPT_BYTES>,
    (proof, alg): (&WireSignature, AlgId),
) -> Result<(), AuthError> {
    // `verify` already checked this key is well formed.
    let key = PublicKey::from_bytes(&peer.public_key).map_err(|_| {
        AuthError::PeerCertificateInvalid(CertificateFault::MalformedSubjectPublicKey)
    })?;
    let signature = Signature {
        alg,
        bytes: proof.signature.as_slice().to_vec(),
    };
    key.verify(signing_bytes.as_slice(), &signature)
        .map_err(|_| AuthError::AuthProofInvalid)
}

/// A bounded container over its bound is `LimitExceeded`; nothing else can
/// come from `BoundedBytes::new` or `BoundedVec::new`.
fn limit_or_encoding(e: mw_proto::Error) -> AuthError {
    match e {
        mw_proto::Error::BoundExceeded { declared, max } => {
            AuthError::LimitExceeded { declared, max }
        }
        other => AuthError::Encoding(other),
    }
}
