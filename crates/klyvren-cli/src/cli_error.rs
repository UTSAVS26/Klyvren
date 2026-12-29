// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Errors of the command-line tool and their exit codes.

use core::fmt;

use crate::constants::{EXIT_CODE_FILE_ERROR, EXIT_CODE_OPERATION_FAILED, EXIT_CODE_USAGE};

/// What is printed for an invalid argument. The library does not say which
/// argument, so the text names every possible cause.
const INVALID_ARGUMENT_MESSAGE: &str = "klyvren: invalid argument (an empty passphrase, a label that is not 1 to 255 bytes, Argon2 settings outside the allowed limits, or input over the size limit; see docs/LIMITS.md)";

/// Why a command did not succeed.
#[derive(Debug)]
pub enum CliError {
    /// The cryptographic operation failed. Never says why.
    OperationFailed,
    /// An argument was refused before any secret was touched. It is the
    /// same for every such case, because it depends on no secret data.
    InvalidArgument,
    /// A file or the terminal could not be used. The text is safe to show
    /// because it never contains key, passphrase or plaintext data.
    File(String),
}

impl CliError {
    /// Build a [`CliError::File`] from a message.
    pub fn file(message: impl Into<String>) -> Self {
        Self::File(message.into())
    }

    /// The process exit code for this error.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::OperationFailed => EXIT_CODE_OPERATION_FAILED,
            Self::InvalidArgument => EXIT_CODE_USAGE,
            Self::File(_) => EXIT_CODE_FILE_ERROR,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationFailed => f.write_str("klyvren: operation failed"),
            Self::InvalidArgument => f.write_str(INVALID_ARGUMENT_MESSAGE),
            Self::File(message) => write!(f, "klyvren: {message}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<klyvren_core::Error> for CliError {
    fn from(error: klyvren_core::Error) -> Self {
        match error {
            klyvren_core::Error::InvalidArgument => Self::InvalidArgument,
            // Any other kind, including one added later, is reported without a reason.
            _ => Self::OperationFailed,
        }
    }
}
