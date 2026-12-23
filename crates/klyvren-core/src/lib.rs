// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Klyvren core: a small, hard-to-misuse cryptographic toolkit
//! (experimental, not audited; do not use it to protect real secrets yet).
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod blob_sealing;
mod cipher;
pub mod constants;
pub mod error;
pub mod hashing;
pub mod key;
pub mod key_derivation;
pub mod key_sealing;
pub mod passphrase_sealing;
pub mod random;
pub mod self_test;
pub mod signing;

pub use error::Error;
pub use hashing::{sha256, sha256_reader};
pub use key::Key;
pub use key_derivation::derive_key;
pub use key_sealing::{open_with_key, seal_with_key};
pub use passphrase_sealing::{
    OpenPolicy, PassphraseCost, open_with_passphrase, open_with_passphrase_and_policy,
    seal_with_passphrase, seal_with_passphrase_and_cost,
};
pub use self_test::{SelfTestFailure, SelfTestReport, run_self_test};
pub use signing::{Signature, SigningKey, VerifyingKey, sign, verify};
