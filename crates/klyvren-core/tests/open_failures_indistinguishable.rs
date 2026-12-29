// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Every way of failing to open a blob, or to verify a signature, gives the
//! same error with the same text.
//!
//! These tests check claim C7 of `docs/THREAT_MODEL.md`. Many differently
//! broken inputs are tried (wrong key, wrong context, a flipped byte, a cut-off
//! blob, a cost outside the open policy, a bad marker, the wrong mode, a bad
//! signature) and the error values, their `Display` text and their `Debug`
//! text are compared byte for byte.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_core::{
    Error, Key, OpenPolicy, PassphraseCost, Signature, SigningKey, VerifyingKey, open_with_key,
    open_with_passphrase, open_with_passphrase_and_policy, seal_with_key,
    seal_with_passphrase_and_cost,
};
use klyvren_format::constants::{ARGON2_MIN_ITERATIONS, ARGON2_MIN_LANES, ARGON2_MIN_MEMORY_KIB};

/// Size of a signing key seed in bytes.
const SIGNING_KEY_SIZE_BYTES: usize = 32;
const PASSPHRASE: &[u8] = b"correct horse battery staple";
const CONTEXT: &[u8] = b"open failure tests";
const PLAINTEXT: &[u8] = b"some secret data";

/// Where the settings start in a passphrase blob (section 3 of `docs/FORMAT.md`).
const MEMORY_OFFSET: usize = 7;
const ITERATIONS_OFFSET: usize = 11;
const WORD_SIZE_BYTES: usize = 4;

/// The only place in this file that calls `sign`. If the argument order of
/// `sign` changes, change this function and nothing else.
fn sign_message(key: &SigningKey, message: &[u8], context: &[u8]) -> Result<Signature, Error> {
    klyvren_core::sign(key, message, context)
}

/// The only place in this file that calls `verify`. If the argument order of
/// `verify` changes, change this function and nothing else.
fn verify_signature(
    key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
    context: &[u8],
) -> Result<(), Error> {
    klyvren_core::verify(key, message, signature, context)
}

fn cheapest_cost() -> PassphraseCost {
    PassphraseCost::new()
        .with_memory_kib(ARGON2_MIN_MEMORY_KIB)
        .with_iterations(ARGON2_MIN_ITERATIONS)
        .with_lanes(ARGON2_MIN_LANES)
}

fn test_key() -> Key {
    Key::from_bytes([9; 32])
}

fn with_byte_changed(blob: &[u8], position: usize) -> Vec<u8> {
    let mut changed = blob.to_vec();
    changed[position] ^= 0x01;
    changed
}

fn with_word_written(blob: &[u8], offset: usize, value: u32) -> Vec<u8> {
    let mut changed = blob.to_vec();
    changed[offset..offset + WORD_SIZE_BYTES].copy_from_slice(&value.to_be_bytes());
    changed
}

/// The error of every way of failing to open a key-mode blob, with a label.
fn key_mode_failures() -> Vec<(&'static str, Result<Vec<u8>, Error>)> {
    let blob = seal_with_key(&test_key(), PLAINTEXT, CONTEXT).unwrap();
    let passphrase_blob =
        seal_with_passphrase_and_cost(PASSPHRASE, PLAINTEXT, CONTEXT, cheapest_cost()).unwrap();
    let wrong_key = Key::from_bytes([10; 32]);
    let middle = blob.len() / 2;
    vec![
        ("wrong key", open_with_key(&wrong_key, &blob, CONTEXT)),
        ("wrong context", open_with_key(&test_key(), &blob, b"other")),
        (
            "flipped header byte",
            open_with_key(&test_key(), &with_byte_changed(&blob, 5), CONTEXT),
        ),
        (
            "flipped nonce byte",
            open_with_key(&test_key(), &with_byte_changed(&blob, 12), CONTEXT),
        ),
        (
            "flipped ciphertext byte",
            open_with_key(&test_key(), &with_byte_changed(&blob, middle), CONTEXT),
        ),
        (
            "flipped tag byte",
            open_with_key(
                &test_key(),
                &with_byte_changed(&blob, blob.len() - 1),
                CONTEXT,
            ),
        ),
        (
            "truncated by one byte",
            open_with_key(&test_key(), &blob[..blob.len() - 1], CONTEXT),
        ),
        (
            "truncated inside the header",
            open_with_key(&test_key(), &blob[..3], CONTEXT),
        ),
        ("empty blob", open_with_key(&test_key(), &[], CONTEXT)),
        (
            "bad marker",
            open_with_key(&test_key(), &with_byte_changed(&blob, 0), CONTEXT),
        ),
        (
            "unknown version",
            open_with_key(&test_key(), &with_byte_changed(&blob, 4), CONTEXT),
        ),
        (
            "unknown suite",
            open_with_key(&test_key(), &with_byte_changed(&blob, 5), CONTEXT),
        ),
        (
            "blob of the other mode",
            open_with_key(&test_key(), &passphrase_blob, CONTEXT),
        ),
        (
            "bytes that are not a blob",
            open_with_key(&test_key(), &[0xAB; 100], CONTEXT),
        ),
    ]
}

/// The error of every way of failing to open a passphrase-mode blob.
fn passphrase_mode_failures() -> Vec<(&'static str, Result<Vec<u8>, Error>)> {
    let blob =
        seal_with_passphrase_and_cost(PASSPHRASE, PLAINTEXT, CONTEXT, cheapest_cost()).unwrap();
    let key_blob = seal_with_key(&test_key(), PLAINTEXT, CONTEXT).unwrap();
    let middle = blob.len() / 2;
    let strict_policy = OpenPolicy::new().with_max_iterations(ARGON2_MIN_ITERATIONS - 1);
    vec![
        (
            "wrong passphrase",
            open_with_passphrase(b"wrong", &blob, CONTEXT),
        ),
        (
            "wrong context",
            open_with_passphrase(PASSPHRASE, &blob, b"other"),
        ),
        (
            "flipped salt byte",
            open_with_passphrase(PASSPHRASE, &with_byte_changed(&blob, 20), CONTEXT),
        ),
        (
            "flipped ciphertext byte",
            open_with_passphrase(PASSPHRASE, &with_byte_changed(&blob, middle), CONTEXT),
        ),
        (
            "truncated by one byte",
            open_with_passphrase(PASSPHRASE, &blob[..blob.len() - 1], CONTEXT),
        ),
        (
            "truncated inside the header",
            open_with_passphrase(PASSPHRASE, &blob[..10], CONTEXT),
        ),
        (
            "cost above the open policy",
            open_with_passphrase_and_policy(PASSPHRASE, &blob, CONTEXT, strict_policy),
        ),
        (
            "memory below the format floor",
            open_with_passphrase(
                PASSPHRASE,
                &with_word_written(&blob, MEMORY_OFFSET, ARGON2_MIN_MEMORY_KIB - 1),
                CONTEXT,
            ),
        ),
        (
            "iterations below the format floor",
            open_with_passphrase(
                PASSPHRASE,
                &with_word_written(&blob, ITERATIONS_OFFSET, 1),
                CONTEXT,
            ),
        ),
        (
            "bad marker",
            open_with_passphrase(PASSPHRASE, &with_byte_changed(&blob, 1), CONTEXT),
        ),
        (
            "blob of the other mode",
            open_with_passphrase(PASSPHRASE, &key_blob, CONTEXT),
        ),
    ]
}

/// The error of every way of failing to verify a signature.
fn verification_failures() -> Vec<(&'static str, Result<(), Error>)> {
    let signing_key = SigningKey::from_bytes([5; SIGNING_KEY_SIZE_BYTES]);
    let verifying_key = signing_key.verifying_key();
    let other_key = SigningKey::from_bytes([6; SIGNING_KEY_SIZE_BYTES]).verifying_key();
    let signature = sign_message(&signing_key, PLAINTEXT, CONTEXT).unwrap();
    let mut damaged_bytes = *signature.as_bytes();
    damaged_bytes[10] ^= 0x01;
    let damaged = Signature::from_bytes(damaged_bytes);
    vec![
        (
            "wrong message",
            verify_signature(&verifying_key, b"other", &signature, CONTEXT),
        ),
        (
            "wrong context",
            verify_signature(&verifying_key, PLAINTEXT, &signature, b"other"),
        ),
        (
            "wrong key",
            verify_signature(&other_key, PLAINTEXT, &signature, CONTEXT),
        ),
        (
            "damaged signature",
            verify_signature(&verifying_key, PLAINTEXT, &damaged, CONTEXT),
        ),
        (
            "key that is not a point",
            verify_signature(
                &VerifyingKey::from_bytes([0xFF; 32]),
                PLAINTEXT,
                &signature,
                CONTEXT,
            ),
        ),
    ]
}

#[test]
fn every_way_of_failing_to_open_gives_the_same_error_and_text() {
    let mut errors: Vec<(&str, Error)> = Vec::new();
    for (label, result) in key_mode_failures() {
        assert!(result.is_err(), "`{label}` was accepted");
        errors.push((label, result.unwrap_err()));
    }
    for (label, result) in passphrase_mode_failures() {
        assert!(result.is_err(), "`{label}` was accepted");
        errors.push((label, result.unwrap_err()));
    }
    for (label, result) in verification_failures() {
        assert!(result.is_err(), "`{label}` was accepted");
        errors.push((label, result.unwrap_err()));
    }
    assert!(errors.len() >= 30, "only {} cases were tried", errors.len());

    let (first_label, first_error) = errors[0];
    for (label, error) in &errors {
        assert_eq!(
            *error, first_error,
            "`{label}` differs from `{first_label}`"
        );
        assert_eq!(error.to_string(), first_error.to_string(), "{label}");
        assert_eq!(format!("{error:?}"), format!("{first_error:?}"), "{label}");
        assert_eq!(error.to_string(), "klyvren: operation failed", "{label}");
    }
}

#[test]
fn the_unbroken_inputs_still_open_so_the_failures_are_caused_by_the_breaks() {
    // The control: the same blobs and signature, left alone, are accepted.
    let blob = seal_with_key(&test_key(), PLAINTEXT, CONTEXT).unwrap();
    assert_eq!(
        open_with_key(&test_key(), &blob, CONTEXT).unwrap(),
        PLAINTEXT
    );
    let passphrase_blob =
        seal_with_passphrase_and_cost(PASSPHRASE, PLAINTEXT, CONTEXT, cheapest_cost()).unwrap();
    assert_eq!(
        open_with_passphrase(PASSPHRASE, &passphrase_blob, CONTEXT).unwrap(),
        PLAINTEXT
    );
    let signing_key = SigningKey::from_bytes([5; SIGNING_KEY_SIZE_BYTES]);
    let signature = sign_message(&signing_key, PLAINTEXT, CONTEXT).unwrap();
    assert!(verify_signature(&signing_key.verifying_key(), PLAINTEXT, &signature, CONTEXT).is_ok());
}
