// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Klyvren core: a small, hard-to-misuse cryptographic toolkit
//! (experimental, not audited; do not use it to protect real secrets yet).
//!
//! Layout: `keys/` (the key type and key derivation), `sealing/` (encrypting
//! and opening blobs), and one file each for hashing, signing, randomness, the
//! self-test, errors and constants. Only the names exported from this file are
//! public; the modules themselves are private.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod constants;
mod error;
mod hashing;
mod keys;
mod passphrase;
mod random;
mod sealing;
mod self_test;
mod signing;

pub use error::Error;
pub use hashing::{sha256, sha256_reader};
pub use keys::{Key, derive_key};
pub use passphrase::normalise_passphrase;
pub use sealing::{
    OpenPolicy, PassphraseCost, open_with_key, open_with_passphrase,
    open_with_passphrase_and_policy, seal_with_key, seal_with_passphrase,
    seal_with_passphrase_and_cost,
};
pub use self_test::{SelfTestFailure, SelfTestReport, run_self_test};
pub use signing::{Signature, SigningKey, VerifyingKey, sign, verify};
