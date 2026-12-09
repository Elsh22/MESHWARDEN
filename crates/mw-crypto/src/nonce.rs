//! Authentication nonces from the OS CSPRNG (ADR-017 "Division of
//! responsibility", driver bullet, Rev 7: nonces come from a nonce function
//! in `mw-crypto`, so the crypto boundary holds).

use rand_core::{OsRng, RngCore as _};

use crate::{Error, Result};

/// Length of an authentication nonce in bytes. Restates the ADR-017
/// "Exact-length validation" value for `client_nonce` and `server_nonce`;
/// `mw-crypto` cannot depend on `mw-proto`, so the caller wraps the result in
/// its exact-length wire type.
pub const NONCE_LEN: usize = 32;

/// Returns exactly [`NONCE_LEN`] fresh bytes from the OS CSPRNG.
///
/// The return type is a `Vec<u8>`, never a fixed-size array (crypto-boundary
/// rule). Length and freshness are proven by the tests in `tests/nonce.rs`.
/// An OS entropy failure maps to [`Error::EntropyUnavailable`] through
/// `try_fill_bytes`, so it never panics and never yields a partly filled
/// nonce. That path is shown by inspection only: no test can make the OS
/// CSPRNG fail.
pub fn random_nonce() -> Result<Vec<u8>> {
    let mut nonce = vec![0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::EntropyUnavailable)?;
    Ok(nonce)
}
