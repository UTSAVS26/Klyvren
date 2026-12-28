// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The functions exposed to Python, grouped by job.
//!
//! - `sealing`: keys, and encrypting and decrypting with a key or a passphrase.
//! - `signing`: signing keys, signing and verifying.
//! - `hashing`: hashing, key derivation and the built-in self-test.

pub(crate) mod hashing;
pub(crate) mod sealing;
pub(crate) mod signing;
