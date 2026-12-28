// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What each command does. Each function maps one command to library calls;
//! one file per command (or pair of related commands).

mod generate_keys;
mod hash_and_derive;
mod inspect;
mod seal_and_open;
mod self_test;
mod sign_and_verify;

pub use generate_keys::{generate_key, generate_signing_key};
pub use hash_and_derive::{derive, hash};
pub use inspect::inspect;
pub use seal_and_open::{open, seal};
pub use self_test::self_test;
pub use sign_and_verify::{sign_file, verify_file};
