// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The symmetric encryption key.

use core::fmt;

use zeroize::Zeroize;

use crate::constants::KEY_SIZE_BYTES;
use crate::error::Error;
use crate::random::{FillStep, generate_random_array_from};

/// A 256-bit secret key used to seal and open data.
///
/// - It is wiped from memory when dropped (best effort).
/// - It is never printed: `Debug` shows only `Key(..)`.
/// - It is deliberately not `Clone` or `Copy`, so copies of a secret are
///   made on purpose, never by accident.
pub struct Key([u8; KEY_SIZE_BYTES]);

impl Key {
    /// Create a new random key from the operating system's random generator.
    ///
    /// # Errors
    /// Returns [`Error::OperationFailed`] if the system generator fails.
    ///
    /// # Examples
    /// ```
    /// let key = klyvren_core::Key::generate().unwrap();
    /// assert_eq!(key.as_bytes().len(), 32);
    /// ```
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with(crate::random::fill_with_random_bytes)
    }

    /// Create a new random key through `fill_step`, so a test can prove that a
    /// failing generator stops key creation.
    pub(crate) fn generate_with(fill_step: FillStep) -> Result<Self, Error> {
        Ok(Self(generate_random_array_from(fill_step)?))
    }

    /// Wrap existing key bytes, for example a key loaded from a file.
    /// The bytes must come from a strong random source, never a human-chosen
    /// password (use passphrase mode for those).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_SIZE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw key bytes, for example to save the key to a file.
    /// Handle the result like any secret.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_SIZE_BYTES] {
        &self.0
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing_fill_step(_buffer: &mut [u8]) -> Result<(), Error> {
        Err(Error::OperationFailed)
    }

    #[test]
    fn key_is_not_made_if_the_random_source_fails() {
        assert!(matches!(
            Key::generate_with(failing_fill_step),
            Err(Error::OperationFailed)
        ));
    }

    #[test]
    fn debug_output_hides_the_secret() {
        let key = Key::from_bytes([0xAB; KEY_SIZE_BYTES]);
        let shown = format!("{key:?}");
        assert_eq!(shown, "Key(..)");
        assert!(!shown.to_lowercase().contains("ab"));
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(
            Key::generate().unwrap().as_bytes(),
            Key::generate().unwrap().as_bytes()
        );
    }
}
