// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Keys: the secret 32-byte [`Key`] type and deriving subkeys from it.
//!
//! - `key`: the [`Key`] type (wiped from memory when dropped).
//! - `key_derivation`: [`derive_key`], which turns one key into independent keys.

mod key;
mod key_derivation;

pub use key::Key;
pub use key_derivation::derive_key;
