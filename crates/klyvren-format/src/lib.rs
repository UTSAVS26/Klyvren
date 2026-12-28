// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Klyvren wire format, version 1 (experimental, not audited).
//!
//! This crate only reads and writes bytes. It performs no cryptography and
//! never panics on untrusted input: every failure is returned as
//! [`FormatError`]. The layout is specified in `docs/FORMAT.md`.
//!
//! Modules:
//! - [`constants`]: every fixed number of the format.
//! - `header/`: the header and the Argon2 parameters in it.
//! - `blob/`: splitting a blob into parts, assembling one, and building the
//!   authenticated associated data.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod blob;
pub mod constants;
pub mod error;
mod header;

pub use blob::{
    ParsedBlob, ParsedHeader, build_associated_data, build_blob, parse_blob, parse_header,
};
pub use error::FormatError;
pub use header::{Header, PasswordParams};
