// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The error type of the Klyvren library.
//!
//! Failures that depend on secret or attacker-controlled data (a wrong key, a
//! tampered blob, a bad signature) all produce the same [`Error::OperationFailed`]
//! with the same message, so an observer cannot tell them apart. Only mistakes
//! that happen before any secret is touched, such as an empty label, use the
//! separate [`Error::InvalidArgument`].

use core::fmt;

use klyvren_format::FormatError;

/// Everything that can go wrong in Klyvren.
///
/// More kinds may be added in a later version, so a `match` on this type needs
/// a catch-all arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The operation failed. Deliberately gives no reason.
    OperationFailed,
    /// An argument was invalid regardless of any secret data
    /// (for example an empty derivation label).
    InvalidArgument,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationFailed => f.write_str("klyvren: operation failed"),
            Self::InvalidArgument => f.write_str("klyvren: invalid argument"),
        }
    }
}

impl std::error::Error for Error {}

impl From<FormatError> for Error {
    fn from(_: FormatError) -> Self {
        Self::OperationFailed
    }
}
