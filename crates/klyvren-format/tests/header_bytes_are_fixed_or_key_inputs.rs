// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Which header bytes the parser lets a blob change.
//!
//! These tests support claim C4 of `docs/THREAT_MODEL.md`. Every header byte
//! is either fixed by the parser (any other value is refused) or is an input
//! to key derivation (the mode, which decides where the key comes from, and the
//! Argon2 settings and salt of a passphrase blob). The authenticated
//! associated data therefore repeats protection that parsing and key
//! derivation already give today; it is there for future suites.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_format::constants::{AUTH_TAG_SIZE_BYTES, NONCE_SIZE_BYTES, PASSWORD_SALT_SIZE_BYTES};
use klyvren_format::{Header, PasswordParams, build_blob, parse_blob};

/// Position of the mode byte, and the range of the Argon2 settings and salt.
const MODE_OFFSET: usize = 6;
const PASSPHRASE_INPUTS: std::ops::Range<usize> = 7..35;

/// Positions that may change in a key-mode blob and still parse: only the mode.
fn changeable_in_key_mode(position: usize) -> bool {
    position == MODE_OFFSET
}

/// Positions that may change in a passphrase blob and still parse.
fn changeable_in_passphrase_mode(position: usize) -> bool {
    position == MODE_OFFSET || PASSPHRASE_INPUTS.contains(&position)
}

fn assert_only_allowed_bytes_change(blob: &[u8], header_length: usize, allowed: fn(usize) -> bool) {
    assert!(parse_blob(blob).is_ok());
    for position in 0..header_length {
        for value in 0..=u8::MAX {
            if value == blob[position] {
                continue;
            }
            let mut changed = blob.to_vec();
            changed[position] = value;
            if parse_blob(&changed).is_ok() {
                assert!(
                    allowed(position),
                    "header byte {position} accepted the value {value} but is not an input to key selection or derivation"
                );
            }
        }
    }
}

#[test]
fn key_mode_header_bytes_are_fixed_except_the_mode() {
    let blob = build_blob(
        &Header::Key,
        &[7; NONCE_SIZE_BYTES],
        &[0xAB; 10 + AUTH_TAG_SIZE_BYTES],
    )
    .unwrap();
    assert_only_allowed_bytes_change(&blob, 9, changeable_in_key_mode);
}

#[test]
fn passphrase_mode_header_bytes_are_fixed_except_the_mode_settings_and_salt() {
    let parameters = PasswordParams::new(19_456, 2, 1, [3; PASSWORD_SALT_SIZE_BYTES]).unwrap();
    let blob = build_blob(
        &Header::Passphrase(parameters),
        &[7; NONCE_SIZE_BYTES],
        &[0xAB; 10 + AUTH_TAG_SIZE_BYTES],
    )
    .unwrap();
    assert_only_allowed_bytes_change(&blob, 37, changeable_in_passphrase_mode);
}
