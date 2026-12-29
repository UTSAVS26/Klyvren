// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Making typed passphrase text the same on every system.

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Convert passphrase text to Unicode NFKC form and return its bytes.
///
/// The sealing and opening functions use passphrase bytes exactly as given.
/// The same visible text can be different bytes on different systems (an
/// accented letter can be one character or two), so a file sealed with a
/// passphrase typed on one computer might not open on another. The Python
/// package and the command-line tool call this function for text; Rust code
/// that takes a passphrase from a person should do the same.
///
/// # Examples
/// ```
/// use klyvren_core::normalise_passphrase;
/// // "é" as one character, and "e" followed by a combining accent.
/// assert_eq!(
///     *normalise_passphrase("caf\u{e9}"),
///     *normalise_passphrase("cafe\u{301}")
/// );
/// ```
#[must_use]
pub fn normalise_passphrase(text: &str) -> Zeroizing<Vec<u8>> {
    let normalised = Zeroizing::new(text.nfkc().collect::<String>());
    Zeroizing::new(normalised.as_bytes().to_vec())
}
