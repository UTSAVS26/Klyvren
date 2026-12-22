// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Getting a passphrase from the user.
//!
//! A passphrase is never taken from a command-line argument, because arguments
//! are visible to other programs and saved in shell history. It is typed at a
//! prompt (hidden), or read from a file.

use std::path::Path;

use zeroize::Zeroizing;

use crate::cli_error::CliError;
use crate::constants::{PASSPHRASE_CONFIRM_PROMPT, PASSPHRASE_PROMPT};
use crate::file_io::read_input;

/// Get a passphrase. With `file`, read it from there (one trailing newline is
/// removed). Otherwise ask at the terminal; when `confirm` is set (sealing),
/// ask twice and require the two to match.
pub fn read_passphrase(file: Option<&Path>, confirm: bool) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if let Some(path) = file {
        let mut bytes = Zeroizing::new(read_input(path)?);
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        return Ok(bytes);
    }
    let first = prompt(PASSPHRASE_PROMPT)?;
    if confirm && *first != *prompt(PASSPHRASE_CONFIRM_PROMPT)? {
        return Err(CliError::file("the two passphrases do not match"));
    }
    Ok(Zeroizing::new(first.as_bytes().to_vec()))
}

fn prompt(text: &str) -> Result<Zeroizing<String>, CliError> {
    rpassword::prompt_password(text)
        .map(Zeroizing::new)
        .map_err(|_| CliError::file("could not read a passphrase from the terminal"))
}
