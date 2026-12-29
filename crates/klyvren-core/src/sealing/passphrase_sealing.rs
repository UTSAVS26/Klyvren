// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing and opening data with a passphrase.
//!
//! The passphrase is turned into a 32-byte key with Argon2id (slow and
//! memory-hungry on purpose, so guessing is expensive). The Argon2 settings
//! and a random salt are stored in the blob header, which is authenticated.

use argon2::{Algorithm, Argon2, Params, Version};
use klyvren_format::constants::{
    ARGON2_DEFAULT_ITERATIONS, ARGON2_DEFAULT_LANES, ARGON2_DEFAULT_MEMORY_KIB, NONCE_SIZE_BYTES,
    PASSWORD_SALT_SIZE_BYTES,
};
use klyvren_format::{Header, PasswordParams, parse_blob};
use zeroize::Zeroizing;

use super::blob_sealing::{data_length_is_allowed, open_parsed_blob, seal_into_blob};
use crate::constants::{
    KEY_SIZE_BYTES, OPEN_DEFAULT_MAX_ITERATIONS, OPEN_DEFAULT_MAX_LANES,
    OPEN_DEFAULT_MAX_MEMORY_KIB,
};
use crate::error::Error;
use crate::random::{FillStep, fill_with_random_bytes, generate_random_array_from};

/// How expensive passphrase hashing is. Higher numbers make guessing harder
/// and sealing and opening slower.
///
/// The defaults (64 MiB of memory, 3 iterations, 1 lane) suit most programs.
/// Values outside the limits in `docs/FORMAT.md` are rejected.
///
/// The fields can be read, but code outside this crate builds a value with
/// [`PassphraseCost::new`] and the `with_` methods, so a setting added later
/// does not break existing code.
///
/// # Examples
/// ```
/// use klyvren_core::PassphraseCost;
/// let cost = PassphraseCost::new().with_memory_kib(128 * 1024).with_iterations(4);
/// assert_eq!(cost.lanes, 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PassphraseCost {
    /// Memory to use, in KiB.
    pub memory_kib: u32,
    /// Number of passes over that memory.
    pub iterations: u32,
    /// Number of parallel lanes.
    pub lanes: u32,
}

impl PassphraseCost {
    /// The default settings: 64 MiB of memory, 3 iterations, 1 lane.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            memory_kib: ARGON2_DEFAULT_MEMORY_KIB,
            iterations: ARGON2_DEFAULT_ITERATIONS,
            lanes: ARGON2_DEFAULT_LANES,
        }
    }

    /// The same settings with a different amount of memory, in KiB.
    #[must_use]
    pub const fn with_memory_kib(mut self, memory_kib: u32) -> Self {
        self.memory_kib = memory_kib;
        self
    }

    /// The same settings with a different number of passes.
    #[must_use]
    pub const fn with_iterations(mut self, iterations: u32) -> Self {
        self.iterations = iterations;
        self
    }

    /// The same settings with a different number of parallel lanes.
    #[must_use]
    pub const fn with_lanes(mut self, lanes: u32) -> Self {
        self.lanes = lanes;
        self
    }
}

impl Default for PassphraseCost {
    fn default() -> Self {
        Self::new()
    }
}

/// The most Argon2 work a blob may ask for when it is opened.
///
/// The settings are read from the blob, and Argon2 runs *before* the blob can
/// be checked, so a hostile blob could otherwise demand a gigabyte of memory.
/// A blob asking for more than the policy allows is refused without running
/// Argon2. The defaults (256 MiB, 10 iterations, 4 lanes) comfortably cover
/// anything sealed with the default [`PassphraseCost`].
///
/// Code outside this crate builds a value with [`OpenPolicy::new`] and the
/// `with_` methods, so a limit added later does not break existing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenPolicy {
    /// Most memory accepted, in KiB.
    pub max_memory_kib: u32,
    /// Most iterations accepted.
    pub max_iterations: u32,
    /// Most lanes accepted.
    pub max_lanes: u32,
}

impl Default for OpenPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenPolicy {
    /// The default limits: 256 MiB of memory, 10 iterations, 4 lanes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_memory_kib: OPEN_DEFAULT_MAX_MEMORY_KIB,
            max_iterations: OPEN_DEFAULT_MAX_ITERATIONS,
            max_lanes: OPEN_DEFAULT_MAX_LANES,
        }
    }

    /// The same policy with a different most memory accepted, in KiB.
    #[must_use]
    pub const fn with_max_memory_kib(mut self, max_memory_kib: u32) -> Self {
        self.max_memory_kib = max_memory_kib;
        self
    }

    /// The same policy with a different most iterations accepted.
    #[must_use]
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// The same policy with a different most lanes accepted.
    #[must_use]
    pub const fn with_max_lanes(mut self, max_lanes: u32) -> Self {
        self.max_lanes = max_lanes;
        self
    }

    /// True if `params` asks for no more work than this policy allows.
    fn allows(&self, params: &PasswordParams) -> bool {
        params.memory_kib() <= self.max_memory_kib
            && params.iterations() <= self.max_iterations
            && params.lanes() <= self.max_lanes
    }
}

/// Encrypt `plaintext` with a key derived from `passphrase`, using the
/// default [`PassphraseCost`].
///
/// The passphrase bytes are used exactly as given, with no Unicode
/// normalisation; normalise text (NFKC is recommended, see
/// [`normalise_passphrase`](crate::normalise_passphrase)) before calling.
///
/// # Errors
/// [`Error::OperationFailed`] if the random generator fails;
/// [`Error::InvalidArgument`] if the passphrase is empty or the plaintext is
/// larger than 2^32 - 1 bytes. Both are checked before any Argon2 work.
/// Opening still accepts a blob that an older version sealed with an empty
/// passphrase.
///
/// # Examples
/// ```
/// use klyvren_core::{open_with_passphrase, seal_with_passphrase};
/// let blob = seal_with_passphrase(b"correct horse", b"hello", b"note").unwrap();
/// let plain = open_with_passphrase(b"correct horse", &blob, b"note").unwrap();
/// assert_eq!(plain, b"hello");
/// ```
pub fn seal_with_passphrase(
    passphrase: &[u8],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_with_passphrase_and_cost(passphrase, plaintext, context, PassphraseCost::default())
}

/// Like [`seal_with_passphrase`], with explicit Argon2 settings.
///
/// # Errors
/// As [`seal_with_passphrase`], plus [`Error::InvalidArgument`] if `cost` is
/// outside the allowed limits.
pub fn seal_with_passphrase_and_cost(
    passphrase: &[u8],
    plaintext: &[u8],
    context: &[u8],
    cost: PassphraseCost,
) -> Result<Vec<u8>, Error> {
    seal_with_passphrase_and_cost_from(passphrase, plaintext, context, cost, fill_with_random_bytes)
}

/// Seal with the salt and nonce drawn through `fill_step`, so a test can prove
/// that a failing generator stops sealing.
pub(crate) fn seal_with_passphrase_and_cost_from(
    passphrase: &[u8],
    plaintext: &[u8],
    context: &[u8],
    cost: PassphraseCost,
    fill_step: FillStep,
) -> Result<Vec<u8>, Error> {
    // Cheap argument checks come first, so a refused call costs no Argon2 work.
    if passphrase.is_empty() {
        return Err(Error::InvalidArgument);
    }
    let plaintext_length = u64::try_from(plaintext.len()).map_err(|_| Error::InvalidArgument)?;
    if !data_length_is_allowed(plaintext_length) {
        return Err(Error::InvalidArgument);
    }
    let params = PasswordParams::new(
        cost.memory_kib,
        cost.iterations,
        cost.lanes,
        generate_random_array_from::<PASSWORD_SALT_SIZE_BYTES>(fill_step)?,
    )
    .map_err(|_| Error::InvalidArgument)?;
    let nonce = generate_random_array_from::<NONCE_SIZE_BYTES>(fill_step)?;
    seal_with_params_and_nonce(passphrase, plaintext, context, params, &nonce)
}

/// Seal with fully chosen parameters, salt and nonce. The salt and nonce are
/// caller-chosen only inside this crate (public functions draw them randomly).
pub(crate) fn seal_with_params_and_nonce(
    passphrase: &[u8],
    plaintext: &[u8],
    context: &[u8],
    params: PasswordParams,
    nonce: &[u8; NONCE_SIZE_BYTES],
) -> Result<Vec<u8>, Error> {
    let encryption_key = derive_key_from_passphrase(passphrase, &params)?;
    seal_into_blob(
        &Header::Passphrase(params),
        &encryption_key,
        nonce,
        plaintext,
        context,
    )
}

/// Check and decrypt a blob made by [`seal_with_passphrase`].
///
/// # Errors
/// [`Error::OperationFailed`] for every failure: a wrong passphrase or
/// context, a modified or truncated blob, Argon2 settings outside the allowed
/// limits or above the default [`OpenPolicy`], or a blob that is not a
/// passphrase-mode Klyvren blob. Use [`open_with_passphrase_and_policy`] to
/// accept blobs sealed with heavier settings.
pub fn open_with_passphrase(
    passphrase: &[u8],
    blob: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, Error> {
    open_with_passphrase_and_policy(passphrase, blob, context, OpenPolicy::default())
}

/// Like [`open_with_passphrase`], with an explicit [`OpenPolicy`].
///
/// # Errors
/// As [`open_with_passphrase`]; the policy replaces the default one.
///
/// # Examples
/// ```
/// use klyvren_core::{OpenPolicy, open_with_passphrase_and_policy, seal_with_passphrase};
/// let blob = seal_with_passphrase(b"pw", b"hi", b"").unwrap();
/// let strict = OpenPolicy::new().with_max_memory_kib(1024);
/// assert!(open_with_passphrase_and_policy(b"pw", &blob, b"", strict).is_err());
/// ```
pub fn open_with_passphrase_and_policy(
    passphrase: &[u8],
    blob: &[u8],
    context: &[u8],
    policy: OpenPolicy,
) -> Result<Vec<u8>, Error> {
    let parsed = parse_blob(blob)?;
    let Header::Passphrase(params) = &parsed.header else {
        return Err(Error::OperationFailed);
    };
    if !policy.allows(params) {
        return Err(Error::OperationFailed);
    }
    let encryption_key = derive_key_from_passphrase(passphrase, params)?;
    open_parsed_blob(&parsed, &encryption_key, context)
}

/// Run Argon2id to turn the passphrase into a wiped-on-drop 32-byte key.
fn derive_key_from_passphrase(
    passphrase: &[u8],
    params: &PasswordParams,
) -> Result<Zeroizing<[u8; KEY_SIZE_BYTES]>, Error> {
    let argon2_params = Params::new(
        params.memory_kib(),
        params.iterations(),
        params.lanes(),
        Some(KEY_SIZE_BYTES),
    )
    .map_err(|_| Error::OperationFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut key = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    argon2
        .hash_password_into(passphrase, params.salt(), key.as_mut())
        .map_err(|_| Error::OperationFailed)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use klyvren_format::constants::{ARGON2_MAX_MEMORY_KIB, ARGON2_MIN_MEMORY_KIB};

    fn failing_fill_step(_buffer: &mut [u8]) -> Result<(), Error> {
        Err(Error::OperationFailed)
    }

    #[test]
    fn passphrase_sealing_fails_if_the_random_source_fails() {
        assert_eq!(
            seal_with_passphrase_and_cost_from(
                b"passphrase",
                b"secret",
                b"context",
                PassphraseCost::default(),
                failing_fill_step,
            ),
            Err(Error::OperationFailed)
        );
    }

    /// Cheapest allowed settings, so the tests run fast.
    const CHEAP: PassphraseCost = PassphraseCost {
        memory_kib: ARGON2_MIN_MEMORY_KIB,
        iterations: 2,
        lanes: 1,
    };

    #[test]
    fn roundtrip() {
        let blob = seal_with_passphrase_and_cost(b"pw", b"data", b"ctx", CHEAP).unwrap();
        assert_eq!(open_with_passphrase(b"pw", &blob, b"ctx").unwrap(), b"data");
    }

    #[test]
    fn wrong_passphrase_and_context_fail_identically() {
        let blob = seal_with_passphrase_and_cost(b"pw", b"data", b"ctx", CHEAP).unwrap();
        let e1 = open_with_passphrase(b"nope", &blob, b"ctx").unwrap_err();
        let e2 = open_with_passphrase(b"pw", &blob, b"other").unwrap_err();
        assert_eq!(e1, e2);
    }

    #[test]
    fn tampering_with_any_byte_is_rejected() {
        let blob = seal_with_passphrase_and_cost(b"pw", b"x", b"", CHEAP).unwrap();
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 0x01;
            assert!(
                open_with_passphrase(b"pw", &bad, b"").is_err(),
                "flip at {i}"
            );
        }
    }

    #[test]
    fn too_weak_or_too_heavy_settings_are_refused() {
        for memory_kib in [ARGON2_MIN_MEMORY_KIB - 1, ARGON2_MAX_MEMORY_KIB + 1] {
            let cost = PassphraseCost {
                memory_kib,
                ..CHEAP
            };
            let r = seal_with_passphrase_and_cost(b"pw", b"x", b"", cost);
            assert_eq!(r.unwrap_err(), Error::InvalidArgument);
        }
    }

    #[test]
    fn a_hand_built_blob_with_cheap_settings_does_not_open() {
        // A blob with a zero tag fails authentication whatever its header says.
        // That the Argon2 floor itself is enforced, before any Argon2 work, is
        // tested in tests/weakened_header_refusal.rs.
        // PasswordParams::new refuses these settings, so write the header
        // bytes by hand: marker, version, suite, mode, then the Argon2 block,
        // the zero kem_len, the nonce and a tag-sized body.
        let mut blob = b"KLV1\x01\x01\x02".to_vec();
        for setting in [8u32, 1, 1] {
            blob.extend_from_slice(&setting.to_be_bytes());
        }
        blob.extend_from_slice(&[0; PASSWORD_SALT_SIZE_BYTES]);
        blob.extend_from_slice(&[0, 0]);
        blob.extend_from_slice(&[0; NONCE_SIZE_BYTES]);
        blob.extend_from_slice(&[0; 16]);
        assert!(open_with_passphrase(b"pw", &blob, b"").is_err());
    }

    #[test]
    fn a_blob_above_the_open_policy_is_refused_before_argon2_runs() {
        // 1 GiB of memory is legal in the format but far above the default
        // policy. If Argon2 ran, this test would take seconds and gigabytes.
        let heavy = PasswordParams::new(
            klyvren_format::constants::ARGON2_MAX_MEMORY_KIB,
            100,
            1,
            [0; PASSWORD_SALT_SIZE_BYTES],
        )
        .unwrap();
        let blob = klyvren_format::build_blob(
            &Header::Passphrase(heavy),
            &[0; NONCE_SIZE_BYTES],
            &[0; 16],
        )
        .unwrap();
        let started = std::time::Instant::now();
        assert!(open_with_passphrase(b"pw", &blob, b"").is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn a_custom_policy_can_allow_or_refuse() {
        let blob = seal_with_passphrase_and_cost(b"pw", b"x", b"", CHEAP).unwrap();
        let strict = OpenPolicy {
            max_iterations: 1,
            ..OpenPolicy::default()
        };
        assert!(open_with_passphrase_and_policy(b"pw", &blob, b"", strict).is_err());
        let ok = open_with_passphrase_and_policy(b"pw", &blob, b"", OpenPolicy::default());
        assert_eq!(ok.unwrap(), b"x");
    }

    #[test]
    fn key_mode_blob_does_not_open_as_passphrase_and_vice_versa() {
        let key = crate::Key::from_bytes([1; 32]);
        let key_blob = crate::seal_with_key(&key, b"x", b"").unwrap();
        assert!(open_with_passphrase(b"pw", &key_blob, b"").is_err());
        let pass_blob = seal_with_passphrase_and_cost(b"pw", b"x", b"", CHEAP).unwrap();
        assert!(crate::open_with_key(&key, &pass_blob, b"").is_err());
    }
}
