// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Property tests for the blob format: parsing never panics, and anything
//! that is built can be parsed back unchanged.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_format::constants::{AUTH_TAG_SIZE_BYTES, NONCE_SIZE_BYTES};
use klyvren_format::{Header, PasswordParams, build_blob, parse_blob};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parsing_arbitrary_bytes_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let _ = parse_blob(&bytes);
    }

    #[test]
    fn a_key_mode_blob_parses_back_to_what_was_built(
        nonce in any::<[u8; NONCE_SIZE_BYTES]>(),
        body in proptest::collection::vec(any::<u8>(), AUTH_TAG_SIZE_BYTES..300),
    ) {
        let blob = build_blob(&Header::Key, &nonce, &body);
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
        let make = || PasswordParams { memory_kib, iterations, lanes: 1, salt };
        let blob = build_blob(&Header::Passphrase(make()), &nonce, &body);
        let parsed = parse_blob(&blob).unwrap();
        prop_assert_eq!(parsed.header, Header::Passphrase(make()));
        prop_assert_eq!(parsed.ciphertext_and_tag, &body[..]);
    }
}
