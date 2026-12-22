// SPDX-License-Identifier: Apache-2.0 OR MIT
//! # Klyvren
//!
//! A small, hard-to-misuse cryptography toolkit. **Experimental and not
//! independently audited: do not use it to protect real secrets yet.**
//!
//! This is the crate to depend on. It re-exports the public API of
//! `klyvren-core`.
//!
//! | Job | Functions |
//! |---|---|
//! | Encrypt with a key | [`seal_with_key`], [`open_with_key`] |
//! | Encrypt with a passphrase | [`seal_with_passphrase`], [`open_with_passphrase`] |
//! | Hash | [`sha256`] |
//! | Derive sub-keys | [`derive_key`] |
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
#![forbid(unsafe_code)]

pub use klyvren_core::*;
