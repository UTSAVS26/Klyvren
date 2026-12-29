// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Hostile and malformed blobs: every way a header or a blob can be wrong is
//! refused, nothing panics, and the parser never reads beyond what is there.
//!
//! These tests check claim C2 (changes and cut-short blobs are detected) and the
//! parameter limits of claim C5 at the level of the byte format.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_format::constants::{
    ARGON2_MAX_ITERATIONS, ARGON2_MAX_LANES, ARGON2_MAX_MEMORY_KIB, ARGON2_MIN_ITERATIONS,
    ARGON2_MIN_LANES, ARGON2_MIN_MEMORY_KIB, AUTH_TAG_SIZE_BYTES, NONCE_SIZE_BYTES,
    PASSWORD_SALT_SIZE_BYTES,
};
use klyvren_format::{Header, PasswordParams, build_blob, parse_blob, parse_header};

/// Where each field starts in a blob (see section 3 of `docs/FORMAT.md`).
const VERSION_OFFSET: usize = 4;
const SUITE_OFFSET: usize = 5;
const MODE_OFFSET: usize = 6;
const MEMORY_OFFSET: usize = 7;
const ITERATIONS_OFFSET: usize = 11;
const LANES_OFFSET: usize = 15;
const KEY_MODE_KEM_LENGTH_OFFSET: usize = 7;
const PASSPHRASE_MODE_KEM_LENGTH_OFFSET: usize = 35;
const WORD_SIZE_BYTES: usize = 4;

/// A valid key-mode blob with `ciphertext_length` bytes of ciphertext.
fn key_mode_blob(ciphertext_length: usize) -> Vec<u8> {
    let ciphertext_and_tag = vec![0xAB; ciphertext_length + AUTH_TAG_SIZE_BYTES];
    build_blob(&Header::Key, &[7; NONCE_SIZE_BYTES], &ciphertext_and_tag).unwrap()
}

/// A valid passphrase-mode blob with the given Argon2 settings.
fn passphrase_mode_blob(memory_kib: u32, iterations: u32, lanes: u32) -> Vec<u8> {
    let parameters =
        PasswordParams::new(memory_kib, iterations, lanes, [3; PASSWORD_SALT_SIZE_BYTES]).unwrap();
    build_blob(
        &Header::Passphrase(parameters),
        &[7; NONCE_SIZE_BYTES],
        &[0xAB; 20 + AUTH_TAG_SIZE_BYTES],
    )
    .unwrap()
}

/// Overwrite a big-endian 32-bit number inside a blob.
fn write_word(blob: &mut [u8], offset: usize, value: u32) {
    blob[offset..offset + WORD_SIZE_BYTES].copy_from_slice(&value.to_be_bytes());
}

#[test]
fn blob_cut_short_at_every_length_is_refused() {
    for blob in [key_mode_blob(32), passphrase_mode_blob(19_456, 2, 1)] {
        let prefix_length = parse_header(&blob).unwrap().prefix_length;
        for length in 0..=blob.len() {
            let prefix = &blob[..length];
            // The header parser needs the header and the nonce, nothing more.
            assert_eq!(
                parse_header(prefix).is_ok(),
                length >= prefix_length,
                "parse_header at length {length}"
            );
            // The blob parser also needs a complete tag after the nonce.
            assert_eq!(
                parse_blob(prefix).is_ok(),
                length >= prefix_length + AUTH_TAG_SIZE_BYTES,
                "parse_blob at length {length}"
            );
        }
    }
}

#[test]
fn unknown_version_suite_or_mode_is_refused() {
    let key_blob = key_mode_blob(8);
    let passphrase_blob = passphrase_mode_blob(19_456, 2, 1);
    for blob in [&key_blob, &passphrase_blob] {
        for (offset, wrong_values) in [
            (VERSION_OFFSET, [0x00_u8, 0x02, 0xFF]),
            (SUITE_OFFSET, [0x00, 0x02, 0xFF]),
            (MODE_OFFSET, [0x00, 0x03, 0xFF]),
        ] {
            for wrong_value in wrong_values {
                let mut changed = blob.clone();
                changed[offset] = wrong_value;
                assert!(
                    parse_blob(&changed).is_err() && parse_header(&changed).is_err(),
                    "byte {offset} set to {wrong_value:#04x} was accepted"
                );
            }
        }
    }
}

#[test]
fn wrong_start_marker_is_refused() {
    let blob = key_mode_blob(8);
    for offset in 0..4 {
        let mut changed = blob.clone();
        changed[offset] ^= 0x01;
        assert!(parse_blob(&changed).is_err(), "magic byte {offset}");
        assert!(parse_header(&changed).is_err(), "magic byte {offset}");
    }
}

#[test]
fn nonzero_reserved_field_length_is_refused() {
    for (blob, offset) in [
        (key_mode_blob(8), KEY_MODE_KEM_LENGTH_OFFSET),
        (
            passphrase_mode_blob(19_456, 2, 1),
            PASSPHRASE_MODE_KEM_LENGTH_OFFSET,
        ),
    ] {
        for wrong_length in [1_u16, 2, 255, 256, u16::MAX] {
            let mut changed = blob.clone();
            changed[offset..offset + 2].copy_from_slice(&wrong_length.to_be_bytes());
            assert!(
                parse_blob(&changed).is_err() && parse_header(&changed).is_err(),
                "kem_len {wrong_length} was accepted at offset {offset}"
            );
        }
    }
}

#[test]
fn least_and_most_allowed_settings_are_accepted() {
    for (memory_kib, iterations, lanes) in [
        (
            ARGON2_MIN_MEMORY_KIB,
            ARGON2_MIN_ITERATIONS,
            ARGON2_MIN_LANES,
        ),
        (
            ARGON2_MAX_MEMORY_KIB,
            ARGON2_MAX_ITERATIONS,
            ARGON2_MAX_LANES,
        ),
    ] {
        let blob = passphrase_mode_blob(memory_kib, iterations, lanes);
        assert!(parse_blob(&blob).is_ok());
        assert!(parse_header(&blob).is_ok());
    }
}

#[test]
fn settings_just_outside_the_limits_are_refused() {
    let salt = [3; PASSWORD_SALT_SIZE_BYTES];
    let valid_blob = passphrase_mode_blob(ARGON2_MIN_MEMORY_KIB, ARGON2_MIN_ITERATIONS, 1);
    let cases = [
        (
            "memory less than allowed",
            ARGON2_MIN_MEMORY_KIB - 1,
            ARGON2_MIN_ITERATIONS,
            1,
        ),
        (
            "memory more than allowed",
            ARGON2_MAX_MEMORY_KIB + 1,
            ARGON2_MIN_ITERATIONS,
            1,
        ),
        (
            "iterations fewer than allowed",
            ARGON2_MIN_MEMORY_KIB,
            ARGON2_MIN_ITERATIONS - 1,
            1,
        ),
        (
            "iterations more than allowed",
            ARGON2_MIN_MEMORY_KIB,
            ARGON2_MAX_ITERATIONS + 1,
            1,
        ),
        (
            "lanes fewer than allowed",
            ARGON2_MIN_MEMORY_KIB,
            ARGON2_MIN_ITERATIONS,
            ARGON2_MIN_LANES - 1,
        ),
        (
            "lanes more than allowed",
            ARGON2_MIN_MEMORY_KIB,
            ARGON2_MIN_ITERATIONS,
            ARGON2_MAX_LANES + 1,
        ),
        // Argon2 needs at least 8 KiB of memory per lane; the least allowed memory
        // is far above that, so this is also refused as less than the least allowed.
        (
            "memory too small for the number of lanes",
            127,
            ARGON2_MIN_ITERATIONS,
            16,
        ),
    ];
    for (description, memory_kib, iterations, lanes) in cases {
        assert!(
            PasswordParams::new(memory_kib, iterations, lanes, salt).is_err(),
            "{description}: construction was accepted"
        );
        // The same values written straight into the bytes of a valid blob.
        let mut changed = valid_blob.clone();
        write_word(&mut changed, MEMORY_OFFSET, memory_kib);
        write_word(&mut changed, ITERATIONS_OFFSET, iterations);
        write_word(&mut changed, LANES_OFFSET, lanes);
        assert!(parse_blob(&changed).is_err(), "{description}: parse_blob");
        assert!(
            parse_header(&changed).is_err(),
            "{description}: parse_header"
        );
    }
}

#[test]
fn extreme_settings_in_the_bytes_are_refused() {
    let valid_blob = passphrase_mode_blob(ARGON2_MIN_MEMORY_KIB, ARGON2_MIN_ITERATIONS, 1);
    for offset in [MEMORY_OFFSET, ITERATIONS_OFFSET, LANES_OFFSET] {
        for extreme_value in [0_u32, u32::MAX, u32::MAX / 2] {
            let mut changed = valid_blob.clone();
            write_word(&mut changed, offset, extreme_value);
            assert!(
                parse_blob(&changed).is_err(),
                "offset {offset} value {extreme_value}"
            );
            assert!(
                parse_header(&changed).is_err(),
                "offset {offset} value {extreme_value}"
            );
        }
    }
}

#[test]
fn ciphertext_without_room_for_the_tag_is_refused() {
    for length in 0..AUTH_TAG_SIZE_BYTES {
        let short_ciphertext = vec![0; length];
        assert!(build_blob(&Header::Key, &[0; NONCE_SIZE_BYTES], &short_ciphertext).is_err());
    }
}
