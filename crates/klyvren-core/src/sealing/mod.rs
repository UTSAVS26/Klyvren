// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing: encrypting data into a blob and opening it again.
//!
//! - `cipher`: the one authenticated cipher used for everything (private).
//! - `blob_sealing`: the shared code that builds and opens blobs (private).
//! - `key_sealing`: sealing with a 32-byte key.
//! - `passphrase_sealing`: sealing with a passphrase, including the Argon2
//!   cost settings and the limits applied when opening.

mod blob_sealing;
mod cipher;
mod key_sealing;
mod passphrase_sealing;

pub use key_sealing::{open_with_key, seal_with_key};
pub use passphrase_sealing::{
    OpenPolicy, PassphraseCost, open_with_passphrase, open_with_passphrase_and_policy,
    seal_with_passphrase, seal_with_passphrase_and_cost,
};

pub(crate) use key_sealing::seal_with_key_and_nonce;
pub(crate) use passphrase_sealing::seal_with_params_and_nonce;
