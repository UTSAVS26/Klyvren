// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Errors of the command-line tool and their exit codes.

use core::fmt;

use crate::constants::{EXIT_CODE_FILE_ERROR, EXIT_CODE_OPERATION_FAILED};

/// Why a command did not succeed.
#[derive(Debug)]
pub enum CliError {
    /// The cryptographic operation failed. Never says why.
    OperationFailed,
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
            Self::File(_) => EXIT_CODE_FILE_ERROR,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationFailed => f.write_str("klyvren: operation failed"),
            Self::File(message) => write!(f, "klyvren: {message}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<klyvren_core::Error> for CliError {
    fn from(_: klyvren_core::Error) -> Self {
        Self::OperationFailed
    }
}
