// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The authentication tag of a sealed blob covers the header.
//!
//! These tests check claim C4 of `docs/THREAT_MODEL.md`. The sealing code that
//! builds the associated data is private to `klyvren-core`, so the check works
//! from the outside: a key-mode blob is taken apart with the public parser,
//! and the cipher is run by hand over the blob's own nonce and ciphertext. It
//! opens with the associated data that `docs/FORMAT.md` specifies, and with
//! the header changed in any single byte it does not. That shows the tag
//! covers every header byte, whatever the parser would accept.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use klyvren_core::{Key, seal_with_key};
use klyvren_format::{build_associated_data, parse_blob};

/// Size of a symmetric key in bytes.
const KEY_SIZE_BYTES: usize = 32;
const KEY_BYTES: [u8; KEY_SIZE_BYTES] = [9; KEY_SIZE_BYTES];
const CONTEXT: &[u8] = b"header authentication tests";
const PLAINTEXT: &[u8] = b"secret data";

/// Open the pieces of a blob by hand with the given associated data.
fn decrypt_by_hand(
    nonce: &[u8; 24],
    ciphertext_and_tag: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, chacha20poly1305::Error> {
    let cipher = XChaCha20Poly1305::new_from_slice(&KEY_BYTES).unwrap();
    cipher.decrypt(
        &(*nonce).into(),
        Payload {
            msg: ciphertext_and_tag,
            aad: associated_data,
        },
    )
}

#[test]
fn the_tag_covers_every_byte_of_the_header_and_the_context() {
    let blob = seal_with_key(&Key::from_bytes(KEY_BYTES), PLAINTEXT, CONTEXT).unwrap();
    let parsed = parse_blob(&blob).unwrap();
    let header = parsed.header_bytes.to_vec();
    assert!(!header.is_empty());

    // The associated data of docs/FORMAT.md section 4 opens the blob.
    let associated_data = build_associated_data(&header, CONTEXT).unwrap();
    assert_eq!(
        decrypt_by_hand(&parsed.nonce, parsed.ciphertext_and_tag, &associated_data).unwrap(),
        PLAINTEXT
    );

    // A change to any one header byte, with the context left alone, does not.
    for position in 0..header.len() {
        let mut changed_header = header.clone();
        changed_header[position] ^= 0x01;
        let changed_data = build_associated_data(&changed_header, CONTEXT).unwrap();
        assert!(
            decrypt_by_hand(&parsed.nonce, parsed.ciphertext_and_tag, &changed_data).is_err(),
            "a change to header byte {position} was not detected by the tag"
        );
    }

    // Nor does a missing header, or another context.
    let without_header = build_associated_data(&[], CONTEXT).unwrap();
    assert!(decrypt_by_hand(&parsed.nonce, parsed.ciphertext_and_tag, &without_header).is_err());
    let other_context = build_associated_data(&header, b"another context").unwrap();
    assert!(decrypt_by_hand(&parsed.nonce, parsed.ciphertext_and_tag, &other_context).is_err());
}
