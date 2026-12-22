// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Every fixed number and fixed text used by the cryptographic code.
//!
//! Byte layouts of the sealed blob (magic bytes, nonce size, Argon2 limits and
//! so on) live in the `klyvren-format` crate. This file holds the values that
//! belong to the algorithms themselves: key sizes, labels and limits.
//!
//! Naming: a name says what the value is and its unit, for example
//! `KEY_SIZE_BYTES`.

// ---------------------------------------------------------------------------
// 1. Sizes of keys, hashes and signatures
// ---------------------------------------------------------------------------

/// Size of a symmetric [`Key`](crate::Key) in bytes (256 bits).
pub const KEY_SIZE_BYTES: usize = 32;
/// Size of the secret seed of a [`SigningKey`](crate::SigningKey) in bytes.
pub const SIGNING_KEY_SIZE_BYTES: usize = 32;
/// Size of a [`VerifyingKey`](crate::VerifyingKey) (public key) in bytes.
pub const VERIFYING_KEY_SIZE_BYTES: usize = 32;
/// Size of a [`Signature`](crate::Signature) in bytes.
pub const SIGNATURE_SIZE_BYTES: usize = 64;
/// Size of a SHA-256 hash in bytes.
pub const SHA256_HASH_SIZE_BYTES: usize = 32;

// ---------------------------------------------------------------------------
// 2. Sealing limits
// ---------------------------------------------------------------------------

/// Largest plaintext that can be sealed, in bytes (2^32 - 1).
pub const MAX_PLAINTEXT_SIZE_BYTES: u64 = u32::MAX as u64;

// ---------------------------------------------------------------------------
// 3. Key derivation (`derive_key`)
// ---------------------------------------------------------------------------

/// Fixed text placed in front of the caller's label when deriving a key.
/// It keeps Klyvren-derived keys separate from keys derived by other programs.
pub const DERIVE_KEY_DOMAIN_TAG: &[u8] = b"klyvren v1 derive";
/// Byte that separates the domain tag from the caller's label.
pub const DERIVE_KEY_SEPARATOR_BYTE: u8 = 0;
/// Shortest allowed derivation label, in bytes.
pub const DERIVE_KEY_LABEL_MIN_BYTES: usize = 1;
/// Longest allowed derivation label, in bytes.
pub const DERIVE_KEY_LABEL_MAX_BYTES: usize = 255;

// ---------------------------------------------------------------------------
// 4. Signatures
// ---------------------------------------------------------------------------

/// Fixed text placed in front of every signed message, so a Klyvren signature
/// is never valid for another protocol.
pub const SIGNATURE_DOMAIN_TAG: &[u8] = b"KLYVREN-SIG-V1";
/// Byte that separates the domain tag from the rest of the signed input.
pub const SIGNATURE_SEPARATOR_BYTE: u8 = 0;
