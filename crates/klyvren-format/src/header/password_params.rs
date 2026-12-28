// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Argon2id parameters carried in a passphrase-mode header.
//!
//! Argon2id turns a passphrase into an encryption key. It is deliberately slow
//! and memory-hungry so guessing passphrases is expensive. The settings are
//! stored in the blob, so they must be checked before use: a tampered blob
//! must not be able to weaken them or demand unbounded memory.

use crate::constants::{
    ARGON2_MAX_ITERATIONS, ARGON2_MAX_LANES, ARGON2_MAX_MEMORY_KIB, ARGON2_MIN_ITERATIONS,
    ARGON2_MIN_LANES, ARGON2_MIN_MEMORY_KIB, ARGON2_MIN_MEMORY_KIB_PER_LANE,
    PASSWORD_SALT_SIZE_BYTES,
};
use crate::error::FormatError;

/// Argon2id parameters and salt stored in a passphrase-mode header.
///
/// A value of this type is always within the limits of `docs/FORMAT.md`
/// section 3.3: the only way to make one is [`PasswordParams::new`], which
/// checks them, so a header can never be built with weak or absurd settings.
///
/// Defaults for new blobs are in [`crate::constants`]
/// (`ARGON2_DEFAULT_MEMORY_KIB`, `ARGON2_DEFAULT_ITERATIONS`, `ARGON2_DEFAULT_LANES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordParams {
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    salt: [u8; PASSWORD_SALT_SIZE_BYTES],
}

impl PasswordParams {
    /// Make parameters, checking them against the floors and ceilings in
    /// `docs/FORMAT.md` section 3.3.
    ///
    /// Each value must lie within its range, and memory must be at least
    /// eight times the lane count (an Argon2 rule).
    ///
    /// # Examples
    /// ```
    /// use klyvren_format::{PasswordParams, constants::*};
    /// let salt = [0; PASSWORD_SALT_SIZE_BYTES];
    /// let ok = PasswordParams::new(
    ///     ARGON2_DEFAULT_MEMORY_KIB,
    ///     ARGON2_DEFAULT_ITERATIONS,
    ///     ARGON2_DEFAULT_LANES,
    ///     salt,
    /// );
    /// assert!(ok.is_ok());
    /// let weak = PasswordParams::new(8, ARGON2_DEFAULT_ITERATIONS, ARGON2_DEFAULT_LANES, salt);
    /// assert!(weak.is_err());
    /// ```
    ///
    /// # Errors
    /// Returns [`FormatError`] if any value is outside its allowed range.
    pub fn new(
        memory_kib: u32,
        iterations: u32,
        lanes: u32,
        salt: [u8; PASSWORD_SALT_SIZE_BYTES],
    ) -> Result<Self, FormatError> {
        let in_range = (ARGON2_MIN_MEMORY_KIB..=ARGON2_MAX_MEMORY_KIB).contains(&memory_kib)
            && (ARGON2_MIN_ITERATIONS..=ARGON2_MAX_ITERATIONS).contains(&iterations)
            && (ARGON2_MIN_LANES..=ARGON2_MAX_LANES).contains(&lanes);
        let enough_memory_per_lane =
            memory_kib >= lanes.saturating_mul(ARGON2_MIN_MEMORY_KIB_PER_LANE);
        if in_range && enough_memory_per_lane {
            Ok(Self {
                memory_kib,
                iterations,
                lanes,
                salt,
            })
        } else {
            Err(FormatError)
        }
    }

    /// Memory cost in KiB: how much memory one key derivation uses.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Number of iterations (passes over that memory).
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Number of lanes (degree of parallelism).
    #[must_use]
    pub const fn lanes(&self) -> u32 {
        self.lanes
    }

    /// The random salt, unique per blob.
    #[must_use]
    pub const fn salt(&self) -> &[u8; PASSWORD_SALT_SIZE_BYTES] {
        &self.salt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        ARGON2_DEFAULT_ITERATIONS, ARGON2_DEFAULT_LANES, ARGON2_DEFAULT_MEMORY_KIB,
    };

    fn make_parameters(
        memory_kib: u32,
        iterations: u32,
        lanes: u32,
    ) -> Result<PasswordParams, FormatError> {
        PasswordParams::new(memory_kib, iterations, lanes, [0; PASSWORD_SALT_SIZE_BYTES])
    }

    #[test]
    fn defaults_are_valid() {
        assert!(
            make_parameters(
                ARGON2_DEFAULT_MEMORY_KIB,
                ARGON2_DEFAULT_ITERATIONS,
                ARGON2_DEFAULT_LANES
            )
            .is_ok()
        );
    }

    #[test]
    fn floors_and_ceilings_are_inclusive() {
        assert!(
            make_parameters(
                ARGON2_MIN_MEMORY_KIB,
                ARGON2_MIN_ITERATIONS,
                ARGON2_MIN_LANES
            )
            .is_ok()
        );
        assert!(
            make_parameters(
                ARGON2_MAX_MEMORY_KIB,
                ARGON2_MAX_ITERATIONS,
                ARGON2_MAX_LANES
            )
            .is_ok()
        );
    }

    #[test]
    fn the_getters_return_what_was_given() {
        let made = PasswordParams::new(ARGON2_MIN_MEMORY_KIB, 4, 2, [5; PASSWORD_SALT_SIZE_BYTES])
            .unwrap();
        assert_eq!(made.memory_kib(), ARGON2_MIN_MEMORY_KIB);
        assert_eq!(made.iterations(), 4);
        assert_eq!(made.lanes(), 2);
        assert_eq!(made.salt(), &[5; PASSWORD_SALT_SIZE_BYTES]);
    }

    #[test]
    fn values_outside_the_range_are_rejected() {
        let bad = [
            make_parameters(ARGON2_MIN_MEMORY_KIB - 1, ARGON2_DEFAULT_ITERATIONS, 1),
            make_parameters(ARGON2_MAX_MEMORY_KIB + 1, ARGON2_DEFAULT_ITERATIONS, 1),
            make_parameters(ARGON2_DEFAULT_MEMORY_KIB, ARGON2_MIN_ITERATIONS - 1, 1),
            make_parameters(ARGON2_DEFAULT_MEMORY_KIB, ARGON2_MAX_ITERATIONS + 1, 1),
            make_parameters(ARGON2_DEFAULT_MEMORY_KIB, ARGON2_DEFAULT_ITERATIONS, 0),
            make_parameters(
                ARGON2_DEFAULT_MEMORY_KIB,
                ARGON2_DEFAULT_ITERATIONS,
                ARGON2_MAX_LANES + 1,
            ),
        ];
        for candidate in bad {
            assert!(candidate.is_err(), "{candidate:?} accepted");
        }
    }
}
