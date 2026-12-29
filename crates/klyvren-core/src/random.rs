// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Randomness from the operating system.
//!
//! Every random value in Klyvren (keys, nonces, salts) comes from here, which
//! asks the operating system's cryptographic random generator. If the
//! generator fails, the operation fails: nothing falls back to a weaker source.

use crate::error::Error;

/// Fill `buffer` with random bytes from the operating system.
///
/// # Errors
/// Returns [`Error::OperationFailed`] if the system generator is unavailable.
pub fn fill_with_random_bytes(buffer: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buffer).map_err(|_| Error::OperationFailed)
}

/// The step that fills a buffer with random bytes. In production it is
/// [`fill_with_random_bytes`]; tests pass a step that fails, to prove that a
/// failing generator stops the operation instead of producing a weak value.
pub(crate) type FillStep = fn(&mut [u8]) -> Result<(), Error>;

/// Return `N` random bytes from the operating system.
///
/// # Errors
/// Returns [`Error::OperationFailed`] if the system generator is unavailable.
pub fn generate_random_array<const N: usize>() -> Result<[u8; N], Error> {
    generate_random_array_from(fill_with_random_bytes)
}

/// Return `N` random bytes obtained through `fill_step`.
///
/// # Errors
/// Returns whatever error `fill_step` returns; no bytes are produced then.
pub(crate) fn generate_random_array_from<const N: usize>(
    fill_step: FillStep,
) -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    fill_step(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_draws_differ() {
        let first_draw = generate_random_array::<32>().unwrap();
        let second_draw = generate_random_array::<32>().unwrap();
        assert_ne!(first_draw, second_draw);
    }

    /// A generator that always fails, standing in for an unavailable system
    /// generator.
    fn failing_fill_step(_buffer: &mut [u8]) -> Result<(), Error> {
        Err(Error::OperationFailed)
    }

    #[test]
    fn failed_random_source_gives_no_bytes() {
        assert_eq!(
            generate_random_array_from::<32>(failing_fill_step),
            Err(Error::OperationFailed)
        );
    }
}
