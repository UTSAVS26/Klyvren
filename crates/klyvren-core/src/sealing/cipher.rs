// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The one place that calls the XChaCha20-Poly1305 library.
//!
//! Everything else in Klyvren goes through these two functions, so the
//! algorithm choice and its parameters are defined in a single spot.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::constants::KEY_SIZE_BYTES;
use crate::error::Error;
use klyvren_format::constants::NONCE_SIZE_BYTES;

/// Encrypt `plaintext`. Returns the ciphertext with the tag appended.
pub(crate) fn encrypt_with_xchacha20poly1305(
    key: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::OperationFailed)?;
    cipher
        .encrypt(
            &(*nonce).into(),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| Error::OperationFailed)
}

/// Check the tag and decrypt. `ciphertext_and_tag` has the tag at the end.
pub(crate) fn decrypt_with_xchacha20poly1305(
    key: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    associated_data: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::OperationFailed)?;
    cipher
        .decrypt(
            &(*nonce).into(),
            Payload {
                msg: ciphertext_and_tag,
                aad: associated_data,
            },
        )
        .map_err(|_| Error::OperationFailed)
}
