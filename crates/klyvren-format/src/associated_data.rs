// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Construction of the AEAD associated data (AAD).
//!
//! AAD is data that is **not encrypted but is covered by the authentication
//! tag**: change one bit of it and decryption fails. Sealing and opening must
//! build it byte for byte the same way, so it is written once, here.

use crate::constants::CONTEXT_LENGTH_PREFIX_SIZE_BYTES;
use crate::error::FormatError;

/// Build the associated data: `header || u64(len(context)) || context`.
///
/// - The header is authenticated so it cannot be altered or downgraded.
/// - The context is a label chosen by the caller (for example `"user-42/avatar"`).
///   It is authenticated but never stored in the blob, so a blob sealed for one
///   purpose cannot be opened under another.
/// - The length prefix makes the join unambiguous: two different
///   header/context splits can never produce the same bytes.
///
/// # Examples
/// ```
/// use klyvren_format::build_associated_data;
/// let aad = build_associated_data(b"HDR", b"ctx").unwrap();
/// assert_eq!(aad.len(), 3 + 8 + 3);
/// ```
///
/// # Errors
/// Returns [`FormatError`] only if the context length does not fit in a `u64`.
pub fn build_associated_data(header_bytes: &[u8], context: &[u8]) -> Result<Vec<u8>, FormatError> {
    let context_len = u64::try_from(context.len()).map_err(|_| FormatError)?;
    let mut out = Vec::new();
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(&context_len.to_be_bytes());
    out.extend_from_slice(context);
    Ok(out)
}

// Compile-time check that the constant matches the integer we actually write.
const _: () = assert!(CONTEXT_LENGTH_PREFIX_SIZE_BYTES == size_of::<u64>());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_header_then_length_then_context() {
        let aad = build_associated_data(b"HDR", b"ctx").unwrap();
        assert_eq!(
            aad,
            [b"HDR".as_slice(), &3u64.to_be_bytes(), b"ctx"].concat()
        );
    }

    #[test]
    fn different_contexts_give_different_aad() {
        assert_ne!(
            build_associated_data(b"H", b"").unwrap(),
            build_associated_data(b"H", b"x").unwrap()
        );
    }
}
