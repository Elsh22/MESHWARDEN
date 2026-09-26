//! Compile-level API tests for `mw_session::machine::AuthOutcome` (task T2).
//!
//! Obligations come from ADR-017 "Division of responsibility (normative)",
//! "Capability accessor discipline (normative, Rev 5)", and the Testing
//! obligations rows on unknown capability codes. Registry codes come from
//! docs/spec/algorithm-registry.md, written as literals so a renumbering in
//! `mw-crypto` is caught by `registry_literals_match_this_build`.

use mw_crypto::{AlgId, UnknownAlgorithmCode};
use mw_identity::NodeId;
use mw_proto::{BoundedBytes, BoundedVec, MAX_AUTH_TRANSCRIPT_BYTES, MAX_CERT_CAPABILITIES};
use mw_session::machine::{AuthOutcome, Role, SignRequest};

// Registry codes, from docs/spec/algorithm-registry.md "Registry".
const ED25519: u16 = 0x0001;
const X25519: u16 = 0x0002;
const SHA256: u16 = 0x0010;
const SLH_DSA_128S: u16 = 0x0031;

// Unknown code. 0xFFFF lies outside every block in the registry's "Block
// layout" (the highest block ends at 0x003F), is not the reserved-invalid
// 0x0000, and is not in any Registry row, implemented or reserved. So no
// build that follows the append-only block layout knows it.
// `unknown_codes_are_unknown_to_this_build` proves this build agrees.
const UNKNOWN: u16 = 0xFFFF;
// Second unknown code for ordering tests, chosen by the same reasoning.
const UNKNOWN_2: u16 = 0xFFFE;

const AUTHENTICATED_AT: u64 = 1_800_000_000;
const SESSION_VALID_UNTIL: u64 = 1_800_003_600;

fn peer() -> NodeId {
    NodeId::from_public_key_bytes(&[0x42; 32])
}

fn outcome(codes: &[u16]) -> AuthOutcome {
    let codes = BoundedVec::<u16, MAX_CERT_CAPABILITIES>::new(codes.to_vec())
        .expect("fixture code list is within MAX_CERT_CAPABILITIES");
    AuthOutcome::new_unverified_for_tests(peer(), codes, AUTHENTICATED_AT, SESSION_VALID_UNTIL)
}

// ---------------------------------------------------------------------------
// Controls for the fixture codes
// ---------------------------------------------------------------------------

// ADR-017 Capability accessor discipline (Rev 5); control: fixture "unknown" codes are unknown.
#[test]
fn unknown_codes_are_unknown_to_this_build() {
    assert_eq!(
        AlgId::from_u16(UNKNOWN),
        Err(UnknownAlgorithmCode { code: UNKNOWN })
    );
    assert_eq!(
        AlgId::from_u16(UNKNOWN_2),
        Err(UnknownAlgorithmCode { code: UNKNOWN_2 })
    );
}

// ADR-017 Capability accessor discipline (Rev 5); control: registry literals resolve as the spec says.
#[test]
fn registry_literals_match_this_build() {
    assert_eq!(AlgId::from_u16(ED25519), Ok(AlgId::Ed25519));
    assert_eq!(AlgId::from_u16(X25519), Ok(AlgId::X25519));
    assert_eq!(AlgId::from_u16(SHA256), Ok(AlgId::Sha256));
    assert_eq!(AlgId::from_u16(SLH_DSA_128S), Ok(AlgId::SlhDsa128s));
}

// ---------------------------------------------------------------------------
// Lossy vs complete accessor
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations, Negative: "Resolved-subset accessor omits an unknown capability code while the raw accessor includes it".
#[test]
fn lossy_accessor_omits_unknown_code_while_raw_accessor_includes_it() {
    let o = outcome(&[ED25519, UNKNOWN, SHA256]);

    // Complete accessor: the unknown code is present, in place.
    assert_eq!(o.capability_codes(), &[ED25519, UNKNOWN, SHA256][..]);

    // Lossy accessor: exactly the two resolvable codes, the unknown one gone.
    // The ADR does not fix the lossy iterator's order, so check membership
    // and count rather than sequence.
    let lossy: Vec<AlgId> = o.known_capabilities_lossy().collect();
    assert_eq!(lossy.len(), 2, "lossy accessor yielded {lossy:?}");
    assert!(lossy.contains(&AlgId::Ed25519), "lossy: {lossy:?}");
    assert!(lossy.contains(&AlgId::Sha256), "lossy: {lossy:?}");
    assert_eq!(o.capability_codes().len(), lossy.len() + 1);
}

// ADR-017 Testing obligations, Negative: lossiness row; control: without the unknown code nothing is dropped.
#[test]
fn lossy_accessor_drops_nothing_when_every_code_is_known() {
    let o = outcome(&[ED25519, SHA256]);
    assert_eq!(o.capability_codes(), &[ED25519, SHA256][..]);
    let lossy: Vec<AlgId> = o.known_capabilities_lossy().collect();
    assert_eq!(lossy.len(), 2, "lossy accessor yielded {lossy:?}");
    assert!(lossy.contains(&AlgId::Ed25519), "lossy: {lossy:?}");
    assert!(lossy.contains(&AlgId::Sha256), "lossy: {lossy:?}");
}

// ADR-017 Capability accessor discipline (Rev 5), item 3: lossy accessor over only-unknown codes is empty while raw is not.
#[test]
fn lossy_accessor_is_empty_when_every_code_is_unknown() {
    let o = outcome(&[UNKNOWN, UNKNOWN_2]);
    assert_eq!(o.capability_codes(), &[UNKNOWN, UNKNOWN_2][..]);
    assert_eq!(o.known_capabilities_lossy().count(), 0);
}

// ---------------------------------------------------------------------------
// has_capability
// ---------------------------------------------------------------------------

// ADR-017 Testing obligations, Positive: "has_capability answers correctly for a known code on a certificate that also carries an unknown code" (applied to AuthOutcome, Capability accessor discipline item 2).
#[test]
fn has_capability_true_for_known_code_alongside_unknown_code() {
    // Unknown code first, so a search that stops at the first unresolvable
    // code would miss Ed25519.
    let o = outcome(&[UNKNOWN, ED25519]);
    assert!(o.has_capability(AlgId::Ed25519));
}

// ADR-017 Capability accessor discipline item 2; control: same query without the unknown code.
#[test]
fn has_capability_true_for_known_code_without_unknown_code() {
    let o = outcome(&[ED25519]);
    assert!(o.has_capability(AlgId::Ed25519));
}

// ADR-017 Capability accessor discipline item 2 ("complete-and-correct"): negative answer for an absent known code alongside an unknown code.
#[test]
fn has_capability_false_for_absent_known_code_alongside_unknown_code() {
    let o = outcome(&[ED25519, UNKNOWN]);
    assert!(!o.has_capability(AlgId::Sha256));
    assert!(!o.has_capability(AlgId::X25519));
    assert!(!o.has_capability(AlgId::SlhDsa128s));
}

// ADR-017 Capability accessor discipline item 2; control: differs only by adding SHA256, which flips that answer.
#[test]
fn has_capability_true_once_the_absent_code_is_present() {
    let o = outcome(&[ED25519, UNKNOWN, SHA256]);
    assert!(o.has_capability(AlgId::Sha256));
    assert!(!o.has_capability(AlgId::X25519));
}

// ADR-017 Capability accessor discipline item 2: empty capability set answers false for every known algorithm.
#[test]
fn has_capability_false_for_every_algorithm_on_empty_set() {
    let o = outcome(&[]);
    assert_eq!(o.capability_codes(), &[] as &[u16]);
    for alg in [
        AlgId::Ed25519,
        AlgId::X25519,
        AlgId::Sha256,
        AlgId::SlhDsa128s,
    ] {
        assert!(!o.has_capability(alg), "{alg:?}");
    }
}

// ---------------------------------------------------------------------------
// Complete accessor
// ---------------------------------------------------------------------------

// ADR-017 Capability accessor discipline item 1: complete accessor returns every raw code, unsorted input order kept.
#[test]
fn capability_codes_preserves_every_code_in_order() {
    // Deliberately not sorted, unknowns interleaved and at both ends.
    let codes = [UNKNOWN, SLH_DSA_128S, ED25519, UNKNOWN_2, SHA256];
    let o = outcome(&codes);
    assert_eq!(o.capability_codes(), &codes[..]);
}

// ADR-017 Capability accessor discipline item 1, at the MAX_CERT_CAPABILITIES bound: all 64 codes survive.
#[test]
fn capability_codes_preserves_all_codes_at_max_cert_capabilities() {
    // 64 distinct codes: the seven registry codes, then unknowns counting
    // down from 0xFFFF (all outside every registry block).
    let mut codes: Vec<u16> = vec![0x0001, 0x0002, 0x0010, 0x0011, 0x0020, 0x0030, 0x0031];
    let mut next = 0xFFFF_u16;
    while codes.len() < 64 {
        codes.push(next);
        next -= 1;
    }
    assert_eq!(codes.len(), MAX_CERT_CAPABILITIES);

    let o = outcome(&codes);
    assert_eq!(o.capability_codes(), &codes[..]);
    assert_eq!(o.known_capabilities_lossy().count(), 7);
    assert!(o.has_capability(AlgId::SlhDsa128s));
}

// Constructor input bound only (MAX_CERT_CAPABILITIES + 1 via mw-proto BoundedVec); the machine-level LimitExceeded row belongs to T3.
#[test]
fn capability_code_list_of_max_plus_one_is_rejected_before_an_outcome_exists() {
    let codes: Vec<u16> = (0..=64u16).map(|i| 0xFFFF - i).collect();
    assert_eq!(codes.len(), MAX_CERT_CAPABILITIES + 1);
    assert_eq!(
        BoundedVec::<u16, MAX_CERT_CAPABILITIES>::new(codes).map(|_| ()),
        Err(mw_proto::Error::BoundExceeded {
            declared: 65,
            max: 64
        })
    );
}

// ---------------------------------------------------------------------------
// Scalar accessors
// ---------------------------------------------------------------------------

// ADR-017 Division of responsibility, AuthOutcome fields: peer_node_id, authenticated_at, session_valid_until are returned as supplied.
#[test]
fn scalar_accessors_return_constructor_inputs() {
    let o = outcome(&[ED25519]);
    assert_eq!(o.peer_node_id(), NodeId::from_public_key_bytes(&[0x42; 32]));
    assert_ne!(o.peer_node_id(), NodeId::from_public_key_bytes(&[0x43; 32]));
    assert_eq!(o.authenticated_at(), AUTHENTICATED_AT);
    assert_eq!(o.session_valid_until(), SESSION_VALID_UNTIL);
}

// ---------------------------------------------------------------------------
// Nameability
// ---------------------------------------------------------------------------

// ADR-017 Division of responsibility, mw-session::machine: the machine's public vocabulary is nameable from mw_session::machine.
#[test]
fn machine_public_types_are_nameable() {
    // One tuple type, so naming every type needs no many-argument fn.
    type Names = (
        Option<mw_session::machine::AuthError>,
        Option<mw_session::machine::AuthStart>,
        Option<mw_session::machine::AuthInput>,
        Option<mw_session::machine::AuthOutput>,
        Option<mw_session::machine::AuthMessage>,
        Option<mw_session::machine::SignRequest>,
        Option<mw_session::machine::Role>,
        Option<mw_session::machine::InputKind>,
        Option<mw_session::machine::AuthOutcome>,
        Option<mw_session::machine::AlgorithmField>,
        Option<mw_session::machine::AlgorithmRejection>,
        Option<mw_session::machine::CertificateFault>,
    );
    type MoreNames = (
        Option<mw_session::machine::ExactLengthField>,
        Option<mw_session::machine::ViolationKind>,
    );
    let _: Names = Default::default();
    let _: MoreNames = Default::default();
}

// ---------------------------------------------------------------------------
// SignRequest Debug hygiene
// ---------------------------------------------------------------------------

// Marker: 37 bytes of 0xAB. 37 is an unusual length, so "37" in the Debug
// output is attributable to the length. 0xAB renders as "171" in decimal
// Debug and "ab"/"0xab" in hex; none of those contain "37".
const MARKER_BYTE: u8 = 0xAB;
const MARKER_LEN: usize = 37;

fn sign_request(len: usize) -> SignRequest {
    SignRequest {
        role: Role::Client,
        algorithm: AlgId::Ed25519,
        signing_bytes: BoundedBytes::<MAX_AUTH_TRANSCRIPT_BYTES>::new(vec![MARKER_BYTE; len])
            .expect("marker length is within MAX_AUTH_TRANSCRIPT_BYTES"),
    }
}

fn assert_no_marker_rendering(rendered: &str) {
    for needle in ["171", "0xab", "0xAB", "abab", "ABAB", "ab, ab", "AB, AB"] {
        assert!(
            !rendered.contains(needle),
            "Debug output leaks signing_bytes ({needle:?}): {rendered}"
        );
    }
}

// ADR-017 Division of responsibility, SignRequest doc (evidence rule 6): Debug prints the length of signing_bytes, not the bytes.
#[test]
fn sign_request_debug_prints_signing_bytes_length_not_contents() {
    let rendered = format!("{:?}", sign_request(MARKER_LEN));
    assert_no_marker_rendering(&rendered);
    assert!(
        rendered.contains("37"),
        "Debug output omits the length: {rendered}"
    );

    // The alternate form must not leak either.
    let pretty = format!("{:#?}", sign_request(MARKER_LEN));
    assert_no_marker_rendering(&pretty);
}

// Control for the SignRequest Debug test: the needles do detect the marker when the bytes are rendered.
#[test]
fn marker_rendering_is_detected_when_bytes_are_printed() {
    let raw = vec![MARKER_BYTE; MARKER_LEN];
    let decimal = format!("{raw:?}");
    let hex = format!("{raw:x?}");
    let hex_prefixed = format!("{raw:#x?}");
    let hex_packed: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    assert!(decimal.contains("171"), "{decimal}");
    assert!(hex.contains("ab, ab"), "{hex}");
    assert!(hex_prefixed.contains("0xab"), "{hex_prefixed}");
    assert!(hex_packed.contains("abab"), "{hex_packed}");
}

// Control for the SignRequest Debug test: the printed length tracks signing_bytes; inputs differ only in that field's length.
#[test]
fn sign_request_debug_length_tracks_signing_bytes() {
    let a = format!("{:?}", sign_request(MARKER_LEN));
    let b = format!("{:?}", sign_request(MARKER_LEN + 1));
    assert_ne!(a, b);
    assert!(b.contains("38"), "Debug output omits the length: {b}");
    assert_no_marker_rendering(&b);
}
