// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Reading and writing key and signature files.
//!
//! Each file is one line of text: a fixed prefix, a space, then the bytes in
//! URL-safe base64 without padding. See `docs/FORMAT.md` section 7.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use klyvren_core::{Key, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::cli_error::CliError;
use crate::constants::{
    KEY_FILE_PREFIX, SIGNATURE_FILE_PREFIX, SIGNING_KEY_FILE_PREFIX, VERIFYING_KEY_FILE_PREFIX,
};
use crate::file_io::{read_small_input, write_new_file};

/// Turn bytes into the one-line file text.
fn encode_line(prefix: &str, bytes: &[u8]) -> String {
    format!("{prefix} {}\n", URL_SAFE_NO_PAD.encode(bytes))
}

/// Parse the one-line file text back into exactly `N` bytes.
fn decode_line<const N: usize>(prefix: &str, text: &str) -> Result<Zeroizing<[u8; N]>, CliError> {
    let bad = || CliError::file("not a valid Klyvren key or signature file");
    let (found_prefix, encoded) = text.trim().split_once(' ').ok_or_else(bad)?;
    if found_prefix != prefix {
        return Err(bad());
    }
    let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded.trim()).map_err(|_| bad())?);
    let array: [u8; N] = decoded.as_slice().try_into().map_err(|_| bad())?;
    Ok(Zeroizing::new(array))
}

fn read_text(path: &Path) -> Result<Zeroizing<String>, CliError> {
    let bytes = Zeroizing::new(read_small_input(path)?);
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| CliError::file("not a valid Klyvren key or signature file"))?;
    Ok(Zeroizing::new(text))
}

/// Read a symmetric key file.
pub fn read_key(path: &Path) -> Result<Key, CliError> {
    let bytes = decode_line::<32>(KEY_FILE_PREFIX, &read_text(path)?)?;
    Ok(Key::from_bytes(*bytes))
}

/// Read a signing key file.
pub fn read_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    let bytes = decode_line::<32>(SIGNING_KEY_FILE_PREFIX, &read_text(path)?)?;
    Ok(SigningKey::from_bytes(*bytes))
}

/// Read a verifying (public) key file.
pub fn read_verifying_key(path: &Path) -> Result<VerifyingKey, CliError> {
    let bytes = decode_line::<32>(VERIFYING_KEY_FILE_PREFIX, &read_text(path)?)?;
    Ok(VerifyingKey::from_bytes(*bytes))
}

/// Read a signature file.
pub fn read_signature(path: &Path) -> Result<Signature, CliError> {
    let bytes = decode_line::<64>(SIGNATURE_FILE_PREFIX, &read_text(path)?)?;
    Ok(Signature::from_bytes(*bytes))
}

/// Save a symmetric key (owner-only permissions, never overwrites).
pub fn write_key(path: &Path, key: &Key) -> Result<(), CliError> {
    let line = Zeroizing::new(encode_line(KEY_FILE_PREFIX, key.as_bytes()));
    write_new_file(path, line.as_bytes(), true)
}

/// Save a signing key (owner-only permissions, never overwrites).
pub fn write_signing_key(path: &Path, key: &SigningKey) -> Result<(), CliError> {
    let line = Zeroizing::new(encode_line(SIGNING_KEY_FILE_PREFIX, key.as_bytes()));
    write_new_file(path, line.as_bytes(), true)
}

/// Save a verifying (public) key. It is not secret, so permissions are normal.
pub fn write_verifying_key(path: &Path, key: &VerifyingKey) -> Result<(), CliError> {
    write_new_file(
        path,
        encode_line(VERIFYING_KEY_FILE_PREFIX, key.as_bytes()).as_bytes(),
        false,
    )
}

/// Save a signature file.
pub fn write_signature(path: &Path, signature: &Signature) -> Result<(), CliError> {
    write_new_file(
        path,
        encode_line(SIGNATURE_FILE_PREFIX, signature.as_bytes()).as_bytes(),
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_roundtrip() {
        let line = encode_line("P", &[1, 2, 3, 250]);
        assert_eq!(*decode_line::<4>("P", &line).unwrap(), [1, 2, 3, 250]);
    }

    #[test]
    fn wrong_prefix_length_or_text_is_rejected() {
        let line = encode_line("P", &[1, 2, 3]);
        assert!(decode_line::<3>("Q", &line).is_err());
        assert!(decode_line::<4>("P", &line).is_err());
        assert!(decode_line::<3>("P", "P not-base64!!").is_err());
        assert!(decode_line::<3>("P", "").is_err());
    }
}
