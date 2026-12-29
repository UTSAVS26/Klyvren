// SPDX-License-Identifier: Apache-2.0 OR MIT
//! # Klyvren
//!
//! A small, hard-to-misuse cryptography toolkit. **Experimental and not
//! independently audited: do not use it to protect real secrets yet.**
//!
//! This is the crate to depend on. It re-exports the public API of
//! `klyvren-core`, item by item, so internal helpers of that crate (such as
//! its random-number module) are not part of this crate's API.
//!
//! | Job | Functions |
//! |---|---|
//! | Encrypt with a key | [`seal_with_key`], [`open_with_key`] |
//! | Encrypt with a passphrase | [`seal_with_passphrase`], [`open_with_passphrase`], [`PassphraseCost`], [`OpenPolicy`] |
//! | Hash | [`sha256`], [`sha256_reader`] (for large files) |
//! | Derive sub-keys | [`derive_key`] |
//! | Normalise a typed passphrase | [`normalise_passphrase`] |
//! | Read a blob header without a key | [`parse_header`] |
//! | Sign and verify | [`sign`], [`verify`] |
//! | Check this build | [`run_self_test`] |
//!
//! # Example
//! ```
//! use klyvren::{Key, open_with_key, seal_with_key};
//!
//! let key = Key::generate().unwrap();
//! let blob = seal_with_key(&key, b"attack at dawn", b"orders/1").unwrap();
//! let plain = open_with_key(&key, &blob, b"orders/1").unwrap();
//! assert_eq!(plain, b"attack at dawn");
//! ```
//!
//! The internal random-number helpers are deliberately not exported:
//! ```compile_fail
//! use klyvren::random::fill_with_random_bytes;
//! ```
//!
//! No exported function accepts a nonce from the caller; the functions that
//! take one exist only inside `klyvren-core`, for the test vectors:
//! ```compile_fail
//! use klyvren::seal_with_key_and_nonce;
//! ```
//! ```compile_fail
//! use klyvren_core::seal_with_key_and_nonce;
//! ```
//! ```compile_fail
//! use klyvren::seal_with_params_and_nonce;
//! ```
#![forbid(unsafe_code)]

pub use klyvren_core::{
    Error, Key, OpenPolicy, PassphraseCost, SelfTestFailure, SelfTestReport, Signature, SigningKey,
    VerifyingKey, derive_key, normalise_passphrase, open_with_key, open_with_passphrase,
    open_with_passphrase_and_policy, run_self_test, seal_with_key, seal_with_passphrase,
    seal_with_passphrase_and_cost, sha256, sha256_reader, sign, verify,
};
pub use klyvren_format::{Header, PasswordParams, parse_header};
