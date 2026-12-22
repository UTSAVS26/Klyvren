// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The single error type of this crate.
//!
//! Every failure in Klyvren looks the same on purpose. If "wrong key",
//! "tampered data" and "truncated data" gave different messages, an attacker
//! could use the difference to learn about secret data.

use core::fmt;

/// The one, detail-free failure value of this crate.
///
/// It deliberately says nothing about which check failed, so callers and
/// attackers cannot tell the failure modes apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatError;

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("klyvren: operation failed")
    }
}

impl std::error::Error for FormatError {}
