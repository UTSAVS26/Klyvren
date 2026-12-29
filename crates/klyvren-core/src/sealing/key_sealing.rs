// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing and opening data with a 32-byte [`Key`].

use klyvren_format::constants::NONCE_SIZE_BYTES;
use klyvren_format::{Header, parse_blob};

use super::blob_sealing::{open_parsed_blob, seal_into_blob};
use crate::error::Error;
use crate::keys::Key;
use crate::random::{FillStep, fill_with_random_bytes, generate_random_array_from};

/// Encrypt and authenticate `plaintext` with `key`.
///
/// - A fresh random nonce is drawn on every call; you cannot supply one.
/// - `context` is any bytes you choose (it may be empty). It is authenticated
///   but not stored, so you must pass the same value to [`open_with_key`].
///   Use it to bind a blob to its purpose, for example `b"user-42/avatar"`.
///
/// # Errors
/// [`Error::OperationFailed`] if the system random generator fails, and
/// [`Error::InvalidArgument`] if the plaintext is larger than 2^32 - 1 bytes.
///
/// # Examples
/// ```
/// use klyvren_core::{Key, open_with_key, seal_with_key};
/// let key = Key::generate().unwrap();
/// let blob = seal_with_key(&key, b"hello", b"greeting").unwrap();
/// assert_eq!(open_with_key(&key, &blob, b"greeting").unwrap(), b"hello");
/// // The wrong context fails:
/// assert!(open_with_key(&key, &blob, b"other").is_err());
/// ```
pub fn seal_with_key(key: &Key, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    seal_with_key_from(key, plaintext, context, fill_with_random_bytes)
}

/// Seal with a nonce drawn through `fill_step`, so a test can prove that a
/// failing generator stops sealing.
pub(crate) fn seal_with_key_from(
    key: &Key,
    plaintext: &[u8],
    context: &[u8],
    fill_step: FillStep,
) -> Result<Vec<u8>, Error> {
    let nonce = generate_random_array_from::<NONCE_SIZE_BYTES>(fill_step)?;
    seal_into_blob(&Header::Key, key.as_bytes(), &nonce, plaintext, context)
}

/// Check and decrypt a blob made by [`seal_with_key`].
///
/// # Errors
/// [`Error::OperationFailed`] for every failure: a wrong key, a wrong context,
/// a modified or truncated blob, or a blob that is not a key-mode Klyvren blob.
/// The cause is deliberately not revealed.
pub fn open_with_key(key: &Key, blob: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let parsed = parse_blob(blob)?;
    if parsed.header != Header::Key {
        return Err(Error::OperationFailed);
    }
    open_parsed_blob(&parsed, key.as_bytes(), context)
}

/// Seal with a caller-chosen nonce. Used only by the self-test and the tests,
/// to reproduce the published vectors; no public function accepts a nonce.
pub(crate) fn seal_with_key_and_nonce(
    key: &Key,
    nonce: &[u8; NONCE_SIZE_BYTES],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_into_blob(&Header::Key, key.as_bytes(), nonce, plaintext, context)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key::from_bytes([1; 32])
    }

    fn failing_fill_step(_buffer: &mut [u8]) -> Result<(), Error> {
        Err(Error::OperationFailed)
    }

    #[test]
    fn sealing_fails_if_the_random_source_fails() {
        assert_eq!(
            seal_with_key_from(&key(), b"secret", b"context", failing_fill_step),
            Err(Error::OperationFailed)
        );
    }

    #[test]
    fn ten_thousand_seals_never_repeat_a_nonce() {
        use klyvren_format::parse_blob;
        use std::collections::HashSet;
        let mut seen_nonces = HashSet::new();
        for _ in 0..10_000 {
            let blob = seal_with_key(&key(), b"same plaintext", b"same context").unwrap();
            let parsed = parse_blob(&blob).unwrap();
            assert!(seen_nonces.insert(parsed.nonce), "a nonce was used twice");
        }
    }

    #[test]
    fn roundtrip_with_various_lengths() {
        for len in [0usize, 1, 15, 16, 17, 1000] {
            let data = vec![0x5a; len];
            let blob = seal_with_key(&key(), &data, b"c").unwrap();
            assert_eq!(open_with_key(&key(), &blob, b"c").unwrap(), data);
        }
    }

    #[test]
    fn two_seals_of_the_same_data_differ() {
        let a = seal_with_key(&key(), b"x", b"").unwrap();
        let b = seal_with_key(&key(), b"x", b"").unwrap();
        assert_ne!(a, b, "nonce must be fresh each time");
    }

    #[test]
    fn wrong_key_and_wrong_context_fail_identically() {
        let blob = seal_with_key(&key(), b"secret", b"ctx").unwrap();
        let wrong_key = Key::from_bytes([2; 32]);
        let e1 = open_with_key(&wrong_key, &blob, b"ctx").unwrap_err();
        let e2 = open_with_key(&key(), &blob, b"other").unwrap_err();
        assert_eq!(e1, e2);
        assert_eq!(e1.to_string(), "klyvren: operation failed");
    }

    #[test]
    fn every_single_byte_change_and_truncation_is_rejected() {
        let blob = seal_with_key(&key(), b"abc", b"ctx").unwrap();
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 0x01;
            assert!(open_with_key(&key(), &bad, b"ctx").is_err(), "flip at {i}");
        }
        for n in 0..blob.len() {
            assert!(open_with_key(&key(), &blob[..n], b"ctx").is_err());
        }
    }

    #[test]
    fn empty_and_garbage_input_is_rejected() {
        assert!(open_with_key(&key(), b"", b"").is_err());
        assert!(open_with_key(&key(), &[0xff; 200], b"").is_err());
    }
}
