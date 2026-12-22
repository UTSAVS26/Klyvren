// SPDX-License-Identifier: Apache-2.0 OR MIT
//! SHA-256 hashing.

use sha2::{Digest, Sha256};

use crate::constants::SHA256_HASH_SIZE_BYTES;

/// Compute the SHA-256 hash of `data` (FIPS 180-4).
///
/// # Examples
/// ```
/// let hash = klyvren_core::sha256(b"abc");
/// assert_eq!(hash[0], 0xba);
/// ```
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; SHA256_HASH_SIZE_BYTES] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_nist_known_answers() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
