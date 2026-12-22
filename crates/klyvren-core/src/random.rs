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

/// Return `N` random bytes from the operating system.
///
/// # Errors
/// Returns [`Error::OperationFailed`] if the system generator is unavailable.
pub fn generate_random_array<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    fill_with_random_bytes(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_draws_differ() {
        let a = generate_random_array::<32>().unwrap();
        let b = generate_random_array::<32>().unwrap();
        assert_ne!(a, b);
    }
}
