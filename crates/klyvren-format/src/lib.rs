// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Klyvren wire format, version 1 (experimental, not audited).
//!
//! This crate only reads and writes bytes. It performs no cryptography and
//! never panics on untrusted input: every failure is returned as
//! [`FormatError`]. The layout is specified in `docs/FORMAT.md`.
//!
//! Modules:
//! - [`constants`]: every fixed number of the format.
//! - [`header`] and [`password_params`]: the header and the Argon2 parameters in it.
//! - [`sealed_blob`]: splitting a blob into parts and assembling one.
//! - [`associated_data`]: building the authenticated associated data.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod associated_data;
mod byte_reader;
pub mod constants;
pub mod error;
pub mod header;
pub mod password_params;
pub mod sealed_blob;

pub use associated_data::build_associated_data;
pub use error::FormatError;
pub use header::Header;
pub use password_params::PasswordParams;
pub use sealed_blob::{ParsedBlob, build_blob, parse_blob};
