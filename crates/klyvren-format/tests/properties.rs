// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Property tests for the blob format: parsing never panics, and anything
//! that is built can be parsed back unchanged.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_format::constants::{AUTH_TAG_SIZE_BYTES, NONCE_SIZE_BYTES};
use klyvren_format::{Header, PasswordParams, build_blob, parse_blob, parse_header};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parsing_arbitrary_bytes_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let _ = parse_blob(&bytes);
    }

    #[test]
    fn parsing_a_header_from_arbitrary_bytes_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let _ = parse_header(&bytes);
    }

    #[test]
    fn parse_header_agrees_with_parse_blob_on_valid_blobs(
        nonce in any::<[u8; NONCE_SIZE_BYTES]>(),
        salt in any::<[u8; 16]>(),
        memory_kib in 19_456u32..=1_048_576,
        iterations in 2u32..=100,
        passphrase_mode in any::<bool>(),
        body in proptest::collection::vec(any::<u8>(), AUTH_TAG_SIZE_BYTES..300),
    ) {
        let header = if passphrase_mode {
            Header::Passphrase(PasswordParams::new(memory_kib, iterations, 1, salt).unwrap())
        } else {
            Header::Key
        };
        let blob = build_blob(&header, &nonce, &body).unwrap();
        let whole = parse_blob(&blob).unwrap();
        let front = parse_header(&blob).unwrap();
        prop_assert_eq!(&front.header, &whole.header);
        prop_assert_eq!(front.header_bytes, whole.header_bytes);
        prop_assert_eq!(front.nonce, whole.nonce);
        prop_assert_eq!(front.prefix_length, blob.len() - whole.ciphertext_and_tag.len());
        // Cutting the blob right after the nonce still parses the front.
        prop_assert_eq!(parse_header(&blob[..front.prefix_length]).unwrap(), front);
    }

    #[test]
    fn a_key_mode_blob_parses_back_to_what_was_built(
        nonce in any::<[u8; NONCE_SIZE_BYTES]>(),
        body in proptest::collection::vec(any::<u8>(), AUTH_TAG_SIZE_BYTES..300),
    ) {
        let blob = build_blob(&Header::Key, &nonce, &body).unwrap();
        let parsed = parse_blob(&blob).unwrap();
        prop_assert_eq!(parsed.header, Header::Key);
        prop_assert_eq!(parsed.nonce, nonce);
        prop_assert_eq!(parsed.ciphertext_and_tag, &body[..]);
    }

    #[test]
    fn a_passphrase_blob_parses_back_to_what_was_built(
        nonce in any::<[u8; NONCE_SIZE_BYTES]>(),
        salt in any::<[u8; 16]>(),
        memory_kib in 19_456u32..=1_048_576,
        iterations in 2u32..=100,
        body in proptest::collection::vec(any::<u8>(), AUTH_TAG_SIZE_BYTES..300),
    ) {
        let make = || PasswordParams::new(memory_kib, iterations, 1, salt).unwrap();
        let blob = build_blob(&Header::Passphrase(make()), &nonce, &body).unwrap();
        let parsed = parse_blob(&blob).unwrap();
        prop_assert_eq!(parsed.header, Header::Passphrase(make()));
        prop_assert_eq!(parsed.ciphertext_and_tag, &body[..]);
    }
}
