// SPDX-License-Identifier: Apache-2.0 OR MIT
//! SHA-256 hashing.

use sha2::{Digest, Sha256};

use crate::constants::{HASH_READ_CHUNK_SIZE_BYTES, SHA256_HASH_SIZE_BYTES};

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

/// Compute the SHA-256 hash of everything `reader` yields, without holding
/// it all in memory. The result equals [`sha256`] of the same bytes.
///
/// # Errors
/// Any error the reader returns.
///
/// # Examples
/// ```
/// let hash = klyvren_core::sha256_reader(&b"abc"[..]).unwrap();
/// assert_eq!(hash, klyvren_core::sha256(b"abc"));
/// ```
pub fn sha256_reader<R: std::io::Read>(
    mut reader: R,
) -> std::io::Result<[u8; SHA256_HASH_SIZE_BYTES]> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; HASH_READ_CHUNK_SIZE_BYTES];
    loop {
        let count = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(chunk.get(..count).unwrap_or_default());
    }
    Ok(hasher.finalize().into())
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

    #[test]
    fn streaming_hash_equals_one_shot_hash_across_chunk_boundaries() {
        let data = vec![7u8; HASH_READ_CHUNK_SIZE_BYTES * 2 + 5];
        assert_eq!(sha256_reader(&data[..]).unwrap(), sha256(&data));
        assert_eq!(sha256_reader(&b""[..]).unwrap(), sha256(b""));
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
