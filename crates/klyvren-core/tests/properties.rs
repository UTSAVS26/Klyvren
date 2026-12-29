// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Property tests: statements that must hold for *every* input, checked on
//! many random inputs. They complement the fixed test vectors, which check
//! specific inputs.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_core::{
    Key, OpenPolicy, PassphraseCost, SigningKey, derive_key, open_with_key,
    open_with_passphrase_and_policy, seal_with_key, seal_with_passphrase_and_cost, sha256,
    sha256_reader, sign, verify,
};
use proptest::prelude::*;

/// Cheapest allowed passphrase settings, so the properties run quickly.
const CHEAP: PassphraseCost = PassphraseCost::new()
    .with_memory_kib(19_456)
    .with_iterations(2)
    .with_lanes(1);

proptest! {
    #[test]
    fn sealing_then_opening_returns_the_plaintext(
        key_bytes in any::<[u8; 32]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..2048),
        context in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let key = Key::from_bytes(key_bytes);
        let blob = seal_with_key(&key, &plaintext, &context).unwrap();
        prop_assert_eq!(open_with_key(&key, &blob, &context).unwrap(), plaintext);
    }

    #[test]
    fn changing_any_single_bit_of_a_blob_makes_opening_fail(
        key_bytes in any::<[u8; 32]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..256),
        position in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let key = Key::from_bytes(key_bytes);
        let mut blob = seal_with_key(&key, &plaintext, b"").unwrap();
        let at = position.index(blob.len());
        blob[at] ^= 1 << bit;
        prop_assert!(open_with_key(&key, &blob, b"").is_err());
    }

    #[test]
    fn a_different_context_never_opens_the_blob(
        key_bytes in any::<[u8; 32]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..128),
        context in proptest::collection::vec(any::<u8>(), 0..32),
        other in proptest::collection::vec(any::<u8>(), 0..32),
    ) {
        prop_assume!(context != other);
        let key = Key::from_bytes(key_bytes);
        let blob = seal_with_key(&key, &plaintext, &context).unwrap();
        prop_assert!(open_with_key(&key, &blob, &other).is_err());
    }

    #[test]
    fn opening_arbitrary_bytes_never_panics_and_never_succeeds(
        key_bytes in any::<[u8; 32]>(),
        junk in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let key = Key::from_bytes(key_bytes);
        prop_assert!(open_with_key(&key, &junk, b"").is_err());
    }

    #[test]
    fn streaming_sha256_equals_one_shot_sha256(
        data in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        prop_assert_eq!(sha256_reader(&data[..]).unwrap(), sha256(&data));
    }

    #[test]
    fn derived_keys_depend_on_the_label(
        parent in any::<[u8; 32]>(),
        label in proptest::collection::vec(any::<u8>(), 1..32),
        other in proptest::collection::vec(any::<u8>(), 1..32),
    ) {
        let parent = Key::from_bytes(parent);
        let first = derive_key(&parent, &label).unwrap();
        let again = derive_key(&parent, &label).unwrap();
        prop_assert_eq!(first.as_bytes(), again.as_bytes());
        prop_assume!(label != other);
        let different = derive_key(&parent, &other).unwrap();
        prop_assert_ne!(first.as_bytes(), different.as_bytes());
    }

    #[test]
    fn signatures_verify_only_for_the_same_message_and_context(
        seed in any::<[u8; 32]>(),
        message in proptest::collection::vec(any::<u8>(), 0..256),
        context in proptest::collection::vec(any::<u8>(), 0..32),
        other in proptest::collection::vec(any::<u8>(), 0..32),
    ) {
        let key = SigningKey::from_bytes(seed);
        let signature = sign(&key, &message, &context).unwrap();
        prop_assert!(verify(&key.verifying_key(), &message, &signature, &context).is_ok());
        prop_assume!(context != other);
        prop_assert!(verify(&key.verifying_key(), &message, &signature, &other).is_err());
    }
}

proptest! {
    // Argon2 is slow on purpose, so only a few cases.
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn passphrase_round_trip_and_wrong_passphrase(
        passphrase in proptest::collection::vec(any::<u8>(), 0..40),
        other in proptest::collection::vec(any::<u8>(), 0..40),
        plaintext in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let blob = seal_with_passphrase_and_cost(&passphrase, &plaintext, b"c", CHEAP).unwrap();
        let policy = OpenPolicy::default();
        prop_assert_eq!(
            open_with_passphrase_and_policy(&passphrase, &blob, b"c", policy).unwrap(),
            plaintext
        );
        prop_assume!(passphrase != other);
        prop_assert!(open_with_passphrase_and_policy(&other, &blob, b"c", policy).is_err());
    }
}
