// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Splitting a sealed blob into parts, and putting the parts back together.
//!
//! Full layout of a sealed blob:
//!
//! ```text
//! header (see the header module) | nonce (24) | ciphertext (n) | tag (16)
//! ```
//!
//! [`parse_blob`] checks structure only. It does not decrypt anything, so nothing
//! it returns can be trusted until the AEAD tag has been verified.
//! [`parse_header`] does the same for just the front of a blob (header and
//! nonce), for callers that must not read the whole thing.

use super::byte_reader::Reader;
use crate::constants::{
    ALGORITHM_SUITE_CLASSICAL, AUTH_TAG_SIZE_BYTES, BLOB_FORMAT_VERSION, BLOB_START_MARKER,
    NONCE_SIZE_BYTES, PASSWORD_SALT_SIZE_BYTES, SEAL_MODE_PASSPHRASE, SEAL_MODE_RAW_KEY,
};
use crate::error::FormatError;
use crate::header::Header;
use crate::header::PasswordParams;

/// A blob split into borrowed parts. Nothing here is authenticated yet.
///
/// The slices point into the input blob; no data is copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBlob<'a> {
    /// The decoded header.
    pub header: Header,
    /// The exact header bytes as found in the blob. They are needed unchanged
    /// to rebuild the AAD (see [`crate::build_associated_data`]).
    pub header_bytes: &'a [u8],
    /// The random nonce that was used to encrypt.
    pub nonce: [u8; NONCE_SIZE_BYTES],
    /// The ciphertext followed by the tag. At least [`AUTH_TAG_SIZE_BYTES`] bytes long;
    /// an empty plaintext gives exactly the tag.
    pub ciphertext_and_tag: &'a [u8],
}

/// The front of a blob: the header and the nonce. Nothing here is
/// authenticated yet.
///
/// Made by [`parse_header`]; [`parse_blob`] uses the same code and then
/// adds the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHeader<'a> {
    /// The decoded header.
    pub header: Header,
    /// The exact header bytes as found in the input (see [`ParsedBlob::header_bytes`]).
    pub header_bytes: &'a [u8],
    /// The nonce that follows the header.
    pub nonce: [u8; NONCE_SIZE_BYTES],
    /// How many bytes the header and the nonce take together, that is where
    /// the ciphertext starts: `header_bytes.len() + 24`.
    pub prefix_length: usize,
}

/// Read and validate only the header and the nonce from the front of a blob.
///
/// Applies exactly the checks [`parse_blob`] applies to those bytes (magic,
/// version, suite, mode, Argon2 limits, zero `kem_len`, a full nonce), but
/// needs only the first [`ParsedHeader::prefix_length`] bytes, so it works on a
/// blob that is cut off after the nonce. It says nothing about the ciphertext:
/// whether a tag follows is not checked. Anything after the nonce is ignored.
///
/// # Examples
/// ```
/// use klyvren_format::{Header, build_blob, parse_header};
/// let blob = build_blob(&Header::Key, &[7; 24], &[0; 100]).unwrap();
/// let front = parse_header(&blob[..33]).unwrap(); // 9 header + 24 nonce bytes
/// assert_eq!(front.header, Header::Key);
/// assert_eq!(front.nonce, [7; 24]);
/// assert_eq!(front.prefix_length, 33);
/// assert!(parse_header(&blob[..32]).is_err());
/// ```
///
/// # Errors
/// Returns [`FormatError`] for any malformed, truncated, unknown-version,
/// unknown-suite, unknown-mode or out-of-limits input.
pub fn parse_header(bytes: &[u8]) -> Result<ParsedHeader<'_>, FormatError> {
    try_parse_header(bytes).ok_or(FormatError)
}

/// Split and validate a blob (structure and parameter limits only).
///
/// Checks, in order: magic bytes, version, suite, mode, the Argon2 limits
/// (passphrase mode), a zero `kem_len`, and that a full nonce and tag are
/// present.
///
/// # Examples
/// ```
/// use klyvren_format::{Header, build_blob, parse_blob};
/// let blob = build_blob(&Header::Key, &[0; 24], &[0; 16]).unwrap();
/// let parsed = parse_blob(&blob).unwrap();
/// assert_eq!(parsed.header, Header::Key);
/// assert!(parse_blob(&blob[..10]).is_err());
/// ```
///
/// # Errors
/// Returns [`FormatError`] for any malformed, truncated, unknown-version,
/// unknown-suite, unknown-mode or out-of-limits input.
pub fn parse_blob(blob: &[u8]) -> Result<ParsedBlob<'_>, FormatError> {
    try_parse_blob(blob).ok_or(FormatError)
}

/// The real parser. It returns `None` on any problem; [`parse_blob`] converts that
/// to the public error so no detail leaks.
fn try_parse_blob(blob: &[u8]) -> Option<ParsedBlob<'_>> {
    let front = try_parse_header(blob)?;
    let ciphertext_and_tag = blob.get(front.prefix_length..)?;
    if ciphertext_and_tag.len() < AUTH_TAG_SIZE_BYTES {
        return None;
    }
    Some(ParsedBlob {
        header: front.header,
        header_bytes: front.header_bytes,
        nonce: front.nonce,
        ciphertext_and_tag,
    })
}

/// The shared parser for the front of a blob. Returns `None` on any problem.
fn try_parse_header(bytes: &[u8]) -> Option<ParsedHeader<'_>> {
    let mut reader = Reader::new(bytes);
    if reader.read_array::<{ BLOB_START_MARKER.len() }>()? != BLOB_START_MARKER {
        return None;
    }
    if reader.read_u8()? != BLOB_FORMAT_VERSION || reader.read_u8()? != ALGORITHM_SUITE_CLASSICAL {
        return None;
    }
    let header = read_header_mode(&mut reader)?;
    if reader.read_u16()? != 0 {
        return None; // kem_len must be zero in the classical suite
    }
    let header_length = bytes.len().checked_sub(reader.unread_bytes().len())?;
    let header_bytes = bytes.get(..header_length)?;
    let nonce = reader.read_array::<NONCE_SIZE_BYTES>()?;
    let prefix_length = header_length.checked_add(NONCE_SIZE_BYTES)?;
    Some(ParsedHeader {
        header,
        header_bytes,
        nonce,
        prefix_length,
    })
}

/// Read the mode byte and, in passphrase mode, the Argon2 block that follows.
fn read_header_mode(reader: &mut Reader<'_>) -> Option<Header> {
    match reader.read_u8()? {
        SEAL_MODE_RAW_KEY => Some(Header::Key),
        SEAL_MODE_PASSPHRASE => {
            let memory_kib = reader.read_u32()?;
            let iterations = reader.read_u32()?;
            let lanes = reader.read_u32()?;
            let salt = reader.read_array::<PASSWORD_SALT_SIZE_BYTES>()?;
            let params = PasswordParams::new(memory_kib, iterations, lanes, salt).ok()?;
            Some(Header::Passphrase(params))
        }
        _ => None,
    }
}

/// Assemble a blob: `header || nonce || ciphertext || tag`.
///
/// `ciphertext_and_tag` is what the AEAD returns, with the tag already at the
/// end. This is the inverse of [`parse_blob`].
///
/// # Examples
/// ```
/// use klyvren_format::{Header, build_blob};
/// let blob = build_blob(&Header::Key, &[0; 24], &[0; 16]).unwrap();
/// assert_eq!(blob.len(), 49); // smallest possible key-mode blob
/// assert!(build_blob(&Header::Key, &[0; 24], &[0; 15]).is_err()); // no room for a tag
/// ```
///
/// # Errors
/// Returns [`FormatError`] if `ciphertext_and_tag` is shorter than the
/// authentication tag ([`AUTH_TAG_SIZE_BYTES`] bytes): such a blob could never
/// be parsed back.
pub fn build_blob(
    header: &Header,
    nonce: &[u8; NONCE_SIZE_BYTES],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, FormatError> {
    if ciphertext_and_tag.len() < AUTH_TAG_SIZE_BYTES {
        return Err(FormatError);
    }
    let mut out = header.to_bytes();
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext_and_tag);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        ARGON2_DEFAULT_ITERATIONS, ARGON2_DEFAULT_LANES, ARGON2_DEFAULT_MEMORY_KIB,
        ARGON2_MIN_MEMORY_KIB,
    };

    const NONCE: [u8; NONCE_SIZE_BYTES] = [3; NONCE_SIZE_BYTES];

    fn passphrase_header() -> Header {
        Header::Passphrase(
            PasswordParams::new(
                ARGON2_DEFAULT_MEMORY_KIB,
                ARGON2_DEFAULT_ITERATIONS,
                ARGON2_DEFAULT_LANES,
                [7; PASSWORD_SALT_SIZE_BYTES],
            )
            .unwrap(),
        )
    }

    fn sample(header: &Header, payload_len: usize) -> Vec<u8> {
        build_blob(header, &NONCE, &vec![9; payload_len + AUTH_TAG_SIZE_BYTES]).unwrap()
    }

    #[test]
    fn a_blob_without_room_for_the_tag_cannot_be_built() {
        for length in 0..AUTH_TAG_SIZE_BYTES {
            let result = build_blob(&Header::Key, &NONCE, &vec![0; length]);
            assert!(result.is_err(), "{length} bytes accepted");
        }
        assert!(build_blob(&Header::Key, &NONCE, &[0; AUTH_TAG_SIZE_BYTES]).is_ok());
    }

    #[test]
    fn parse_header_agrees_with_parse_blob() {
        for header in [Header::Key, passphrase_header()] {
            let blob = sample(&header, 5);
            let whole = parse_blob(&blob).unwrap();
            let front = parse_header(&blob).unwrap();
            assert_eq!(front.header, whole.header);
            assert_eq!(front.header_bytes, whole.header_bytes);
            assert_eq!(front.nonce, whole.nonce);
            assert_eq!(
                front.prefix_length,
                blob.len() - whole.ciphertext_and_tag.len()
            );
        }
    }

    #[test]
    fn parse_header_needs_only_the_header_and_the_nonce() {
        for header in [Header::Key, passphrase_header()] {
            let blob = sample(&header, 5);
            let prefix_length = parse_header(&blob).unwrap().prefix_length;
            assert!(parse_header(&blob[..prefix_length]).is_ok());
            assert!(parse_blob(&blob[..prefix_length]).is_err());
            for cut in 0..prefix_length {
                assert!(parse_header(&blob[..cut]).is_err(), "prefix {cut} accepted");
            }
        }
    }

    #[test]
    fn parse_header_applies_the_same_limits() {
        // Weak Argon2 memory written by hand, because PasswordParams::new
        // refuses to make it.
        let mut bytes = passphrase_header().to_bytes();
        bytes[7..11].copy_from_slice(&(ARGON2_MIN_MEMORY_KIB - 1).to_be_bytes());
        bytes.extend_from_slice(&NONCE);
        assert!(parse_header(&bytes).is_err());
    }

    #[test]
    fn minimum_sizes_match_the_spec() {
        assert_eq!(sample(&Header::Key, 0).len(), 49);
        assert_eq!(sample(&passphrase_header(), 0).len(), 77);
    }

    #[test]
    fn roundtrip() {
        for header in [Header::Key, passphrase_header()] {
            let blob = sample(&header, 5);
            let parsed = parse_blob(&blob).unwrap();
            assert_eq!(parsed.header, header);
            assert_eq!(parsed.header_bytes, header.to_bytes().as_slice());
            assert_eq!(parsed.nonce, NONCE);
            assert_eq!(parsed.ciphertext_and_tag.len(), 5 + AUTH_TAG_SIZE_BYTES);
        }
    }

    #[test]
    fn every_truncation_is_rejected() {
        for header in [Header::Key, passphrase_header()] {
            let blob = sample(&header, 0);
            for n in 0..blob.len() {
                assert!(
                    parse_blob(&blob[..n]).is_err(),
                    "prefix of {n} bytes accepted"
                );
            }
            assert!(parse_blob(&blob).is_ok());
        }
    }

    #[test]
    fn unknown_header_fields_are_rejected() {
        // (offset, new value) in a key-mode blob: magic, version, suite, mode, kem_len.
        let edits = [(0, b'X'), (4, 2), (5, 2), (6, 0), (6, 3), (7, 1), (8, 1)];
        let good = sample(&Header::Key, 1);
        for (offset, value) in edits {
            let mut bad = good.clone();
            bad[offset] = value;
            assert!(
                parse_blob(&bad).is_err(),
                "byte {offset} = {value} accepted"
            );
        }
    }

    #[test]
    fn out_of_limit_password_params_are_rejected_at_parse() {
        // Weak Argon2 memory written by hand, because PasswordParams::new
        // refuses to make it.
        let mut bytes = sample(&passphrase_header(), 0);
        bytes[7..11].copy_from_slice(&(ARGON2_MIN_MEMORY_KIB - 1).to_be_bytes());
        assert!(parse_blob(&bytes).is_err());
    }

    #[test]
    fn changing_any_byte_never_panics() {
        for header in [Header::Key, passphrase_header()] {
            let blob = sample(&header, 3);
            for i in 0..blob.len() {
                for value in [0u8, 1, 2, 0x7f, 0xff] {
                    let mut mutated = blob.clone();
                    mutated[i] = value;
                    let _ = parse_blob(&mutated);
                }
            }
        }
    }
}
