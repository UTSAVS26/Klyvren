// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Digital signatures (Ed25519), bound to a context.
//!
//! A signature proves that the holder of a [`SigningKey`] approved a message.
//! Anyone with the matching [`VerifyingKey`] can check it. Every signature
//! covers a fixed Klyvren tag and your `context`, so a signature made for one
//! purpose, or by another program, is not valid for another.
//!
//! Ed25519 is **not** resistant to quantum computers.

use core::fmt;

use ed25519_dalek::Signer;
use zeroize::Zeroize;

use crate::constants::{
    SIGNATURE_DOMAIN_TAG, SIGNATURE_SEPARATOR_BYTE, SIGNATURE_SIZE_BYTES, SIGNING_KEY_SIZE_BYTES,
    VERIFYING_KEY_SIZE_BYTES,
};
use crate::error::Error;
use crate::random::generate_random_array;

/// A secret signing key (an Ed25519 seed). Wiped on drop; never printed.
pub struct SigningKey([u8; SIGNING_KEY_SIZE_BYTES]);

/// The public key that checks signatures. Safe to share.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey([u8; VERIFYING_KEY_SIZE_BYTES]);

/// A 64-byte detached signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_SIZE_BYTES]);

impl SigningKey {
    /// Create a new random signing key.
    ///
    /// # Errors
    /// [`Error::OperationFailed`] if the system random generator fails.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(generate_random_array()?))
    }

    /// Wrap an existing 32-byte seed, for example one loaded from a file.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SIGNING_KEY_SIZE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the secret seed bytes, for example to save them. Handle as a secret.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNING_KEY_SIZE_BYTES] {
        &self.0
    }

    /// The public key that matches this signing key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let inner = ed25519_dalek::SigningKey::from_bytes(&self.0);
        VerifyingKey(inner.verifying_key().to_bytes())
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

impl VerifyingKey {
    /// Wrap 32 public-key bytes. The bytes are checked when verifying.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; VERIFYING_KEY_SIZE_BYTES]) -> Self {
        Self(bytes)
    }

    /// The 32 public-key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; VERIFYING_KEY_SIZE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyingKey(..)")
    }
}

impl Signature {
    /// Wrap 64 signature bytes. The bytes are checked when verifying.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SIGNATURE_SIZE_BYTES]) -> Self {
        Self(bytes)
    }

    /// The 64 signature bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_SIZE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(..)")
    }
}

/// Build what is actually signed:
/// `"KLYVREN-SIG-V1" || 0x00 || u64(len(context)) || context || message`.
fn build_signed_input(context: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let context_len = u64::try_from(context.len()).map_err(|_| Error::OperationFailed)?;
    let mut input = Vec::new();
    input.extend_from_slice(SIGNATURE_DOMAIN_TAG);
    input.push(SIGNATURE_SEPARATOR_BYTE);
    input.extend_from_slice(&context_len.to_be_bytes());
    input.extend_from_slice(context);
    input.extend_from_slice(message);
    Ok(input)
}

/// Sign `message` under `context`.
///
/// # Errors
/// [`Error::OperationFailed`] only if the input length cannot be represented.
///
/// # Examples
/// ```
/// use klyvren_core::{SigningKey, sign, verify};
/// let key = SigningKey::generate().unwrap();
/// let signature = sign(&key, b"release.tar.gz", b"hello").unwrap();
/// assert!(verify(&key.verifying_key(), b"release.tar.gz", b"hello", &signature).is_ok());
/// assert!(verify(&key.verifying_key(), b"release.tar.gz", b"HELLO", &signature).is_err());
/// ```
pub fn sign(key: &SigningKey, context: &[u8], message: &[u8]) -> Result<Signature, Error> {
    let input = build_signed_input(context, message)?;
    let inner = ed25519_dalek::SigningKey::from_bytes(&key.0);
    Ok(Signature(inner.sign(&input).to_bytes()))
}

/// Check a signature, strictly (non-canonical signatures and weak public keys
/// are rejected).
///
/// # Errors
/// [`Error::OperationFailed`] for every failure, without saying why.
pub fn verify(
    key: &VerifyingKey,
    context: &[u8],
    message: &[u8],
    signature: &Signature,
) -> Result<(), Error> {
    let input = build_signed_input(context, message)?;
    let inner_key =
        ed25519_dalek::VerifyingKey::from_bytes(&key.0).map_err(|_| Error::OperationFailed)?;
    let inner_signature = ed25519_dalek::Signature::from_bytes(&signature.0);
    inner_key
        .verify_strict(&input, &inner_signature)
        .map_err(|_| Error::OperationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes([5; SIGNING_KEY_SIZE_BYTES])
    }

    #[test]
    fn sign_and_verify() {
        let sig = sign(&key(), b"ctx", b"msg").unwrap();
        assert!(verify(&key().verifying_key(), b"ctx", b"msg", &sig).is_ok());
    }

    #[test]
    fn signing_is_deterministic() {
        assert_eq!(
            sign(&key(), b"c", b"m").unwrap(),
            sign(&key(), b"c", b"m").unwrap()
        );
    }

    #[test]
    fn wrong_context_message_key_or_signature_fail() {
        let vk = key().verifying_key();
        let sig = sign(&key(), b"ctx", b"msg").unwrap();
        assert!(verify(&vk, b"other", b"msg", &sig).is_err());
        assert!(verify(&vk, b"ctx", b"other", &sig).is_err());
        let other = SigningKey::from_bytes([6; SIGNING_KEY_SIZE_BYTES]).verifying_key();
        assert!(verify(&other, b"ctx", b"msg", &sig).is_err());
        let mut bytes = *sig.as_bytes();
        bytes[0] ^= 1;
        assert!(verify(&vk, b"ctx", b"msg", &Signature::from_bytes(bytes)).is_err());
    }

    #[test]
    fn context_and_message_cannot_be_shifted_into_each_other() {
        let sig = sign(&key(), b"ab", b"c").unwrap();
        assert!(verify(&key().verifying_key(), b"a", b"bc", &sig).is_err());
    }

    #[test]
    fn debug_output_hides_key_material() {
        assert_eq!(format!("{:?}", key()), "SigningKey(..)");
    }
}
