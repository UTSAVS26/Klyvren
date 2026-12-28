// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The header of a sealed blob: everything before the nonce.
//!
//! Byte layout (all integers big-endian):
//!
//! ```text
//! "KLV1" | version | suite | mode | [Argon2 block, passphrase mode only] | kem_len
//!   4        1         1       1             28 bytes                          2
//! ```
//!
//! The Argon2 block is `memory_kib (4) | iterations (4) | lanes (4) | salt (16)`.

use crate::constants::{
    ALGORITHM_SUITE_CLASSICAL, BLOB_FORMAT_VERSION, BLOB_START_MARKER,
    RESERVED_HYBRID_FIELD_LENGTH_SIZE_BYTES, SEAL_MODE_PASSPHRASE, SEAL_MODE_RAW_KEY,
};
mod password_params;

pub use password_params::PasswordParams;

/// How the blob's encryption key is obtained. This is the decoded form of the
/// header; [`Header::to_bytes`] turns it back into bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Header {
    /// Sealed directly with a 32-byte key.
    Key,
    /// Sealed with a key derived from a passphrase.
    Passphrase(PasswordParams),
}

impl Header {
    /// Serialise the header to the bytes that go at the start of a blob.
    ///
    /// These exact bytes are also fed into the AAD, so they are authenticated.
    ///
    /// # Examples
    /// ```
    /// use klyvren_format::Header;
    /// assert_eq!(Header::Key.to_bytes(), b"KLV1\x01\x01\x01\x00\x00");
    /// ```
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&BLOB_START_MARKER);
        out.push(BLOB_FORMAT_VERSION);
        out.push(ALGORITHM_SUITE_CLASSICAL);
        match self {
            Self::Key => out.push(SEAL_MODE_RAW_KEY),
            Self::Passphrase(params) => {
                out.push(SEAL_MODE_PASSPHRASE);
                out.extend_from_slice(&params.memory_kib.to_be_bytes());
                out.extend_from_slice(&params.iterations.to_be_bytes());
                out.extend_from_slice(&params.lanes.to_be_bytes());
                out.extend_from_slice(&params.salt);
            }
        }
        // kem_len is zero in the classical suite and no kem field follows.
        out.extend_from_slice(&[0; RESERVED_HYBRID_FIELD_LENGTH_SIZE_BYTES]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        ARGON2_DEFAULT_ITERATIONS, ARGON2_DEFAULT_LANES, ARGON2_DEFAULT_MEMORY_KIB,
        PASSWORD_SALT_SIZE_BYTES,
    };

    #[test]
    fn key_header_bytes() {
        assert_eq!(
            Header::Key.to_bytes(),
            [b'K', b'L', b'V', b'1', 1, 1, 1, 0, 0]
        );
    }

    #[test]
    fn passphrase_header_layout() {
        let params = PasswordParams {
            memory_kib: ARGON2_DEFAULT_MEMORY_KIB,
            iterations: ARGON2_DEFAULT_ITERATIONS,
            lanes: ARGON2_DEFAULT_LANES,
            salt: [7; PASSWORD_SALT_SIZE_BYTES],
        };
        let bytes = Header::Passphrase(params).to_bytes();
        assert_eq!(bytes.len(), 37);
        assert_eq!(bytes.get(6), Some(&SEAL_MODE_PASSPHRASE));
        assert_eq!(
            bytes.get(7..11),
            Some(&ARGON2_DEFAULT_MEMORY_KIB.to_be_bytes()[..])
        );
    }
}
