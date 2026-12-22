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
/// Defaults for new blobs are in [`crate::constants`]
/// (`ARGON2_DEFAULT_MEMORY_KIB`, `ARGON2_DEFAULT_ITERATIONS`, `ARGON2_DEFAULT_LANES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory cost in KiB: how much memory one key derivation uses.
    pub memory_kib: u32,
    /// Number of iterations (passes over that memory).
    pub iterations: u32,
    /// Number of lanes (degree of parallelism).
    pub lanes: u32,
    /// Random salt, unique per blob.
    pub salt: [u8; PASSWORD_SALT_SIZE_BYTES],
}

impl PasswordParams {
    /// Check the parameters against the floors and ceilings in
    /// `docs/FORMAT.md` section 3.3.
    ///
    /// Each value must lie within its range, and memory must be at least
    /// eight times the lane count (an Argon2 rule).
    ///
    /// # Examples
    /// ```
    /// use klyvren_format::{PasswordParams, constants::*};
    /// let ok = PasswordParams { memory_kib: ARGON2_DEFAULT_MEMORY_KIB, iterations: ARGON2_DEFAULT_ITERATIONS,
    ///                      lanes: ARGON2_DEFAULT_LANES, salt: [0; PASSWORD_SALT_SIZE_BYTES] };
    /// assert!(ok.check_limits().is_ok());
    /// let weak = PasswordParams { memory_kib: 8, ..ok };
    /// assert!(weak.check_limits().is_err());
    /// ```
    ///
    /// # Errors
    /// Returns [`FormatError`] if any value is outside its allowed range.
    pub fn check_limits(&self) -> Result<(), FormatError> {
        let in_range = (ARGON2_MIN_MEMORY_KIB..=ARGON2_MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (ARGON2_MIN_ITERATIONS..=ARGON2_MAX_ITERATIONS).contains(&self.iterations)
            && (ARGON2_MIN_LANES..=ARGON2_MAX_LANES).contains(&self.lanes);
        let enough_memory_per_lane =
            self.memory_kib >= self.lanes.saturating_mul(ARGON2_MIN_MEMORY_KIB_PER_LANE);
        if in_range && enough_memory_per_lane {
            Ok(())
        } else {
            Err(FormatError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        ARGON2_DEFAULT_ITERATIONS, ARGON2_DEFAULT_LANES, ARGON2_DEFAULT_MEMORY_KIB,
    };

    fn params(memory_kib: u32, iterations: u32, lanes: u32) -> PasswordParams {
        PasswordParams {
            memory_kib,
            iterations,
            lanes,
            salt: [0; PASSWORD_SALT_SIZE_BYTES],
        }
    }

    #[test]
    fn defaults_are_valid() {
        assert!(
            params(
                ARGON2_DEFAULT_MEMORY_KIB,
                ARGON2_DEFAULT_ITERATIONS,
                ARGON2_DEFAULT_LANES
            )
            .check_limits()
            .is_ok()
        );
    }

    #[test]
    fn floors_and_ceilings_are_inclusive() {
        assert!(
            params(
                ARGON2_MIN_MEMORY_KIB,
                ARGON2_MIN_ITERATIONS,
                ARGON2_MIN_LANES
            )
            .check_limits()
            .is_ok()
        );
        assert!(
            params(
                ARGON2_MAX_MEMORY_KIB,
                ARGON2_MAX_ITERATIONS,
                ARGON2_MAX_LANES
            )
            .check_limits()
            .is_ok()
        );
    }

    #[test]
    fn values_outside_the_range_are_rejected() {
        let bad = [
            params(ARGON2_MIN_MEMORY_KIB - 1, ARGON2_DEFAULT_ITERATIONS, 1),
            params(ARGON2_MAX_MEMORY_KIB + 1, ARGON2_DEFAULT_ITERATIONS, 1),
            params(ARGON2_DEFAULT_MEMORY_KIB, ARGON2_MIN_ITERATIONS - 1, 1),
            params(ARGON2_DEFAULT_MEMORY_KIB, ARGON2_MAX_ITERATIONS + 1, 1),
            params(ARGON2_DEFAULT_MEMORY_KIB, ARGON2_DEFAULT_ITERATIONS, 0),
            params(
                ARGON2_DEFAULT_MEMORY_KIB,
                ARGON2_DEFAULT_ITERATIONS,
                ARGON2_MAX_LANES + 1,
            ),
        ];
        for p in bad {
            assert!(p.check_limits().is_err(), "{p:?} accepted");
        }
    }
}
