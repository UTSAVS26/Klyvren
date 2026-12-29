// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Steps shared by key mode and passphrase mode: build the authenticated data,
//! encrypt, and assemble the blob (and the reverse when opening).

use klyvren_format::constants::{AUTH_TAG_SIZE_BYTES, NONCE_SIZE_BYTES};
use klyvren_format::{Header, ParsedBlob, build_associated_data, build_blob};

use super::cipher::{decrypt_with_xchacha20poly1305, encrypt_with_xchacha20poly1305};
use crate::constants::{KEY_SIZE_BYTES, MAX_PLAINTEXT_SIZE_BYTES};
use crate::error::Error;

/// True if `length` bytes of plaintext (or ciphertext, which is the same
/// length) are within the limit of format version 1, 2^32 - 1 bytes.
pub(crate) const fn data_length_is_allowed(length: u64) -> bool {
    length <= MAX_PLAINTEXT_SIZE_BYTES
}

/// Seal `plaintext` into a blob using the already-prepared encryption key.
///
/// `nonce` must be fresh random bytes. Callers outside this crate never
/// choose it; only the public sealing functions and the tests do.
pub(crate) fn seal_into_blob(
    header: &Header,
    encryption_key: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, Error> {
    let plaintext_length = u64::try_from(plaintext.len()).map_err(|_| Error::OperationFailed)?;
    if !data_length_is_allowed(plaintext_length) {
        return Err(Error::InvalidArgument);
    }
    let associated_data = build_associated_data(&header.to_bytes(), context)?;
    let ciphertext_and_tag =
        encrypt_with_xchacha20poly1305(encryption_key, nonce, &associated_data, plaintext)?;
    Ok(build_blob(header, nonce, &ciphertext_and_tag)?)
}

/// Check the tag of an already-parsed blob and return the plaintext.
pub(crate) fn open_parsed_blob(
    parsed: &ParsedBlob<'_>,
    encryption_key: &[u8; KEY_SIZE_BYTES],
    context: &[u8],
) -> Result<Vec<u8>, Error> {
    // A blob that could not have been produced by sealing is refused before
    // any decryption work, mirroring the limit enforced when sealing.
    let ciphertext_length = u64::try_from(parsed.ciphertext_and_tag.len())
        .map_err(|_| Error::OperationFailed)?
        .saturating_sub(AUTH_TAG_SIZE_BYTES as u64);
    if !data_length_is_allowed(ciphertext_length) {
        return Err(Error::OperationFailed);
    }
    let associated_data = build_associated_data(parsed.header_bytes, context)?;
    decrypt_with_xchacha20poly1305(
        encryption_key,
        &parsed.nonce,
        &associated_data,
        parsed.ciphertext_and_tag,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_limit_is_checked_at_the_exact_edge() {
        assert!(data_length_is_allowed(0));
        assert!(data_length_is_allowed(MAX_PLAINTEXT_SIZE_BYTES));
        assert!(!data_length_is_allowed(MAX_PLAINTEXT_SIZE_BYTES + 1));
        assert!(!data_length_is_allowed(u64::MAX));
        assert_eq!(MAX_PLAINTEXT_SIZE_BYTES, 4_294_967_295);
    }
}
