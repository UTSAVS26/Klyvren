// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Getting a passphrase from the user.
//!
//! A passphrase is never taken from a command-line argument, because arguments
//! are visible to other programs and saved in shell history. It is typed at a
//! prompt (hidden), or read from a file.

use std::io::IsTerminal;
use std::path::Path;

use zeroize::Zeroizing;

use super::file_io::read_small_input;
use crate::cli_error::CliError;
use crate::constants::{PASSPHRASE_CONFIRM_PROMPT, PASSPHRASE_PROMPT};

/// Get a passphrase. With `file`, read it from there (one trailing newline is
/// removed). Otherwise ask at the terminal; when `confirm` is set (sealing),
/// ask twice and require the two to match.
pub fn read_passphrase(file: Option<&Path>, confirm: bool) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if let Some(path) = file {
        let mut bytes = Zeroizing::new(read_small_input(path)?);
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        return Ok(normalise_passphrase(&bytes));
    }
    let first = prompt(PASSPHRASE_PROMPT)?;
    if confirm && *first != *prompt(PASSPHRASE_CONFIRM_PROMPT)? {
        return Err(CliError::file("the two passphrases do not match"));
    }
    Ok(normalise_passphrase(first.as_bytes()))
}

/// Convert typed text to Unicode NFKC form, so the same visible passphrase
/// gives the same bytes on every system (for example an accented letter typed
/// as one character on one computer and as two on another). Bytes that are not
/// valid UTF-8 are used exactly as given. The library itself never changes
/// passphrase bytes; this step belongs to the command-line tool.
pub fn normalise_passphrase(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    match std::str::from_utf8(bytes) {
        Ok(text) => klyvren_core::normalise_passphrase(text),
        Err(_) => Zeroizing::new(bytes.to_vec()),
    }
}

fn prompt(text: &str) -> Result<Zeroizing<String>, CliError> {
    // With no terminal at all nobody can answer, so fail at once instead of waiting.
    if !std::io::stdin().is_terminal()
        && !std::io::stdout().is_terminal()
        && !std::io::stderr().is_terminal()
    {
        return Err(CliError::file(
            "could not read a passphrase from the terminal; there is no terminal, use --passphrase-file",
        ));
    }
    rpassword::prompt_password(text)
        .map(Zeroizing::new)
        .map_err(|_| CliError::file("could not read a passphrase from the terminal"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_visible_text_gives_the_same_bytes() {
        // "é" as one character versus "e" plus a combining accent.
        assert_eq!(
            *normalise_passphrase("caf\u{e9}".as_bytes()),
            *normalise_passphrase("cafe\u{301}".as_bytes())
        );
    }

    #[test]
    fn plain_ascii_and_invalid_utf8_are_unchanged() {
        assert_eq!(*normalise_passphrase(b"hunter2"), b"hunter2");
        assert_eq!(*normalise_passphrase(&[0xff, 0xfe]), [0xff, 0xfe]);
    }
}
