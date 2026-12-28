// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Whole sealed blobs: splitting one into parts, assembling one, and building
//! the authenticated associated data.
//!
//! - `sealed_blob`: [`parse_blob`], [`parse_header`] and [`build_blob`].
//! - `associated_data`: [`build_associated_data`].
//! - `byte_reader`: a bounds-checked reader used by the parser (private).

mod associated_data;
mod byte_reader;
mod sealed_blob;

pub use associated_data::build_associated_data;
pub use sealed_blob::{ParsedBlob, ParsedHeader, build_blob, parse_blob, parse_header};
