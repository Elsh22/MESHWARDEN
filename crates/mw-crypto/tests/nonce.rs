//! Driver nonce source tests (task T10, Slice 5a).
//!
//! ADR-017 "Division of responsibility", driver bullet (Rev 7): the driver
//! supplies CSPRNG nonces from a nonce function in `mw-crypto`. ADR-017
//! "Exact-length validation": `client_nonce` and `server_nonce` are exactly
//! 32 bytes. The expected length below is the ADR literal, not `NONCE_LEN`.
//!
//! Not covered: the `Error::EntropyUnavailable` path. The OS CSPRNG cannot be
//! made to fail from a test without faking it, and faking it would prove
//! nothing about the real path.

use std::collections::HashSet;

// ADR-017 Exact-length validation: `client_nonce`, `server_nonce` | 32.
const ADR_NONCE_LEN: usize = 32;

// ADR-017 Exact-length validation (nonces 32 bytes); the published constant restates the ADR value.
#[test]
fn nonce_len_constant_equals_adr_exact_length_32() {
    assert_eq!(mw_crypto::NONCE_LEN, ADR_NONCE_LEN);
}

// ADR-017 Exact-length validation (nonces 32 bytes); Division of responsibility, driver nonces from mw-crypto.
#[test]
fn random_nonce_is_exactly_32_bytes() {
    let nonce = mw_crypto::random_nonce().expect("OS CSPRNG available");
    assert_eq!(nonce.len(), ADR_NONCE_LEN);
}

// ADR-017 Division of responsibility, driver bullet: nonces are CSPRNG output, so two calls differ.
#[test]
fn two_random_nonce_calls_differ() {
    let a = mw_crypto::random_nonce().expect("OS CSPRNG available");
    let b = mw_crypto::random_nonce().expect("OS CSPRNG available");
    assert_eq!(a.len(), ADR_NONCE_LEN);
    assert_eq!(b.len(), ADR_NONCE_LEN);
    // Collision probability for two honest 256-bit draws is 2^-256.
    assert_ne!(a, b);
}

// ADR-017 Division of responsibility, driver bullet (CSPRNG nonces): a batch of nonces is pairwise distinct.
#[test]
fn many_random_nonces_are_pairwise_distinct_and_never_all_zero() {
    const DRAWS: usize = 256;
    let mut seen = HashSet::with_capacity(DRAWS);
    for _ in 0..DRAWS {
        let n = mw_crypto::random_nonce().expect("OS CSPRNG available");
        assert_eq!(n.len(), ADR_NONCE_LEN);
        // A zeroed buffer means the fill never happened. Probability for a
        // real draw is 2^-256.
        assert_ne!(n, vec![0u8; ADR_NONCE_LEN]);
        assert!(seen.insert(n), "random_nonce repeated a value");
    }
    assert_eq!(seen.len(), DRAWS);
}
