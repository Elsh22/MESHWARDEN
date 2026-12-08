//! TLS exporter channel binding (ADR-017 §Channel binding, §Status of the
//! exporter value).
//!
//! The value is channel-binding material, not a key. ADR-017 INV-2 (never
//! transmitted, never used as key material) is a design and review
//! invariant, not a tested property. It should not be logged.
//! Zeroization is not adopted (ADR-017 §Status of the exporter value calls
//! it optional hygiene that needs separate justification).

use std::fmt;

use mw_proto::{BoundedBytes, EXPORTER_LABEL_V1};

use crate::{Error, Result};

/// Exporter output length in bytes, from the ADR-017 §Channel binding table
/// ("Length: exactly 32 bytes").
pub const CHANNEL_BINDING_LEN: usize = 32;

/// The 32-byte TLS exporter value for one TLS session (ADR-017 §Channel
/// binding). Obtained only from `Unauthenticated::channel_binding`.
///
/// Every value holds exactly [`CHANNEL_BINDING_LEN`] bytes: the only
/// constructor rejects any other length
/// (`exporter_output_off_by_one_is_rejected_with_exact_length_error`).
/// `Debug` is redacted (`debug_does_not_reveal_binding_bytes`).
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelBinding(BoundedBytes<CHANNEL_BINDING_LEN>);

impl ChannelBinding {
    /// Exact-length gate on raw exporter output. A wrong length maps to the
    /// ADR-017 §Failure behavior row "Exporter unavailable or wrong length".
    fn from_exporter_output(bytes: Vec<u8>) -> Result<Self> {
        let actual = bytes.len();
        let wrong_length = || Error::ChannelBindingLength {
            expected: CHANNEL_BINDING_LEN,
            actual,
        };
        let bounded = BoundedBytes::new(bytes).map_err(|_| wrong_length())?;
        bounded
            .require_exact_len(CHANNEL_BINDING_LEN)
            .map_err(|_| wrong_length())?;
        Ok(Self(bounded))
    }

    /// The exporter bytes. Always exactly [`CHANNEL_BINDING_LEN`] long.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Converts into the bounded type `mw-session::machine` takes as its
    /// channel-binding input.
    pub fn into_bounded_bytes(self) -> BoundedBytes<CHANNEL_BINDING_LEN> {
        self.0
    }
}

impl fmt::Debug for ChannelBinding {
    /// Redacted: never prints the bytes (ADR-017 §Status of the exporter
    /// value: "should not be logged, printed, or persisted").
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelBinding(<redacted>)")
    }
}

/// Runs `export_keying_material` with the v1 label, context `None`, and a
/// [`CHANNEL_BINDING_LEN`]-byte output (ADR-017 §Channel binding).
pub(crate) fn export<D>(conn: &rustls::ConnectionCommon<D>) -> Result<ChannelBinding> {
    let output = conn
        .export_keying_material(
            vec![0u8; CHANNEL_BINDING_LEN],
            EXPORTER_LABEL_V1.as_bytes(),
            None,
        )
        .map_err(Error::ChannelBindingUnavailable)?;
    ChannelBinding::from_exporter_output(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ADR-017 §Failure behavior, row "Exporter unavailable or wrong length".
    // The public API cannot reach the private constructor with a wrong
    // length, so its bound edge is pinned here: 32 passes, 31 and 33 fail
    // with the exact variant and fields.
    #[test]
    fn exporter_output_off_by_one_is_rejected_with_exact_length_error() {
        let at_bound = ChannelBinding::from_exporter_output(vec![0xA5; 32])
            .expect("exactly 32 bytes is accepted");
        assert_eq!(at_bound.as_slice(), &vec![0xA5; 32][..]);

        for actual in [31usize, 33] {
            match ChannelBinding::from_exporter_output(vec![0xA5; actual]) {
                Err(Error::ChannelBindingLength {
                    expected: 32,
                    actual: got,
                }) => assert_eq!(got, actual),
                other => panic!("{actual} bytes: expected ChannelBindingLength, got {other:?}"),
            }
        }
    }
}
