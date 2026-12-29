// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Strict signature verification: signatures that a lenient Ed25519 verifier
//! accepts, or that mean the same as a real signature, are refused.
//!
//! These tests check claim C9 of `docs/THREAT_MODEL.md` and section 5 of
//! `docs/FORMAT.md` ("verification MUST use strict Ed25519 verification").
//! Every bad signature is built by hand, with plain byte arithmetic, from a
//! real one, so each test states exactly what is wrong with its signature.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_core::{Error, Signature, SigningKey, VerifyingKey};

/// Size of a signature, of a signing key seed and of a verifying key, in bytes.
const SIGNATURE_SIZE_BYTES: usize = 64;
const SIGNING_KEY_SIZE_BYTES: usize = 32;
const VERIFYING_KEY_SIZE_BYTES: usize = 32;

/// Size of each half of a signature: the point `R` and the scalar `S`.
const HALF_SIGNATURE_SIZE_BYTES: usize = SIGNATURE_SIZE_BYTES / 2;

/// The order `L` of the Ed25519 base point group, 2^252 +
/// 27742317777372353535851937790883648493, as 32 little-endian bytes.
const GROUP_ORDER_LITTLE_ENDIAN: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// The identity point (the point with `y = 1`), the simplest small-order point.
const IDENTITY_POINT_ENCODING: [u8; 32] = {
    let mut encoding = [0u8; 32];
    encoding[0] = 1;
    encoding
};

/// The identity point written in a second, non-canonical way: the sign bit of
/// `x` is set although `x` is 0.
const IDENTITY_WITH_SIGN_BIT_ENCODING: [u8; 32] = {
    let mut encoding = IDENTITY_POINT_ENCODING;
    encoding[31] = 0x80;
    encoding
};

/// The identity point written in a third, non-canonical way: `y = p + 1`
/// (with `p = 2^255 - 19`) instead of `y = 1`.
const IDENTITY_WITH_UNREDUCED_Y_ENCODING: [u8; 32] = {
    let mut encoding = [0xff; 32];
    encoding[0] = 0xee;
    encoding[31] = 0x7f;
    encoding
};

const CONTEXT: &[u8] = b"strict signature tests";
const MESSAGE: &[u8] = b"a message that was really signed";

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

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes([5; SIGNING_KEY_SIZE_BYTES])
}

/// A real signature of `MESSAGE` under `CONTEXT`, as 64 bytes.
fn real_signature_bytes() -> [u8; SIGNATURE_SIZE_BYTES] {
    *sign_message(&test_signing_key(), MESSAGE, CONTEXT)
        .unwrap()
        .as_bytes()
}

/// Add the group order to a 256-bit little-endian number, byte by byte with a
/// carry. Panics (fails the test) if the sum needs more than 256 bits.
fn add_group_order(scalar: [u8; 32]) -> [u8; 32] {
    let mut sum = [0u8; 32];
    let mut carry = 0u16;
    for position in 0..32 {
        let total =
            u16::from(scalar[position]) + u16::from(GROUP_ORDER_LITTLE_ENDIAN[position]) + carry;
        sum[position] = (total & 0xff) as u8;
        carry = total >> 8;
    }
    assert_eq!(carry, 0, "the sum does not fit in 256 bits");
    sum
}

/// Compare two little-endian 256-bit numbers: true if `left >= right`.
fn is_at_least(left: &[u8; 32], right: &[u8; 32]) -> bool {
    for position in (0..32).rev() {
        if left[position] != right[position] {
            return left[position] > right[position];
        }
    }
    true
}

/// Put `half_r` and `half_s` together into a signature.
fn join_signature(
    half_r: &[u8; HALF_SIGNATURE_SIZE_BYTES],
    half_s: &[u8; HALF_SIGNATURE_SIZE_BYTES],
) -> Signature {
    let mut bytes = [0u8; SIGNATURE_SIZE_BYTES];
    bytes[..HALF_SIGNATURE_SIZE_BYTES].copy_from_slice(half_r);
    bytes[HALF_SIGNATURE_SIZE_BYTES..].copy_from_slice(half_s);
    Signature::from_bytes(bytes)
}

fn split_signature(
    bytes: &[u8; SIGNATURE_SIZE_BYTES],
) -> (
    [u8; HALF_SIGNATURE_SIZE_BYTES],
    [u8; HALF_SIGNATURE_SIZE_BYTES],
) {
    let mut half_r = [0u8; HALF_SIGNATURE_SIZE_BYTES];
    let mut half_s = [0u8; HALF_SIGNATURE_SIZE_BYTES];
    half_r.copy_from_slice(&bytes[..HALF_SIGNATURE_SIZE_BYTES]);
    half_s.copy_from_slice(&bytes[HALF_SIGNATURE_SIZE_BYTES..]);
    (half_r, half_s)
}

#[test]
fn the_real_signature_verifies() {
    // The control: everything below is built from this signature.
    let signature = Signature::from_bytes(real_signature_bytes());
    let verifying_key = test_signing_key().verifying_key();
    assert_eq!(
        verify_signature(&verifying_key, MESSAGE, &signature, CONTEXT),
        Ok(())
    );
}

#[test]
fn a_signature_with_s_shifted_by_the_group_order_is_refused() {
    // S and S + L are the same number modulo L, so the signature equation
    // still holds, but the bytes are a second valid-looking signature of the
    // same message. A verifier must accept only the canonical S (below L).
    let (half_r, half_s) = split_signature(&real_signature_bytes());
    assert!(
        !is_at_least(&half_s, &GROUP_ORDER_LITTLE_ENDIAN),
        "a real signature has S below L"
    );
    let shifted_s = add_group_order(half_s);
    assert!(is_at_least(&shifted_s, &GROUP_ORDER_LITTLE_ENDIAN));
    assert_ne!(shifted_s, half_s);

    let malleable = join_signature(&half_r, &shifted_s);
    let verifying_key = test_signing_key().verifying_key();
    assert_eq!(
        verify_signature(&verifying_key, MESSAGE, &malleable, CONTEXT),
        Err(Error::OperationFailed)
    );
}

#[test]
fn an_identity_verifying_key_with_a_forged_signature_is_refused() {
    // With the identity as public key, R = identity and S = 0, the equation
    // [S]B = R + [k]A reads identity = identity + identity, true for every
    // message and context. A strict verifier refuses small-order keys.
    let weak_key = VerifyingKey::from_bytes(IDENTITY_POINT_ENCODING);
    let forged = join_signature(&IDENTITY_POINT_ENCODING, &[0u8; HALF_SIGNATURE_SIZE_BYTES]);
    for (message, context) in [
        (MESSAGE, CONTEXT),
        (b"" as &[u8], b"" as &[u8]),
        (b"any other message", b"any other context"),
    ] {
        assert_eq!(
            verify_signature(&weak_key, message, &forged, context),
            Err(Error::OperationFailed)
        );
    }
}

#[test]
fn small_order_verifying_keys_are_refused_for_every_signature_of_the_all_zero_kind() {
    // The identity (order 1) and the point (0, -1) (order 2), also with the
    // sign bit set on the identity: none may verify a forged signature.
    let mut order_two = [0xff; VERIFYING_KEY_SIZE_BYTES];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    for weak_encoding in [
        IDENTITY_POINT_ENCODING,
        IDENTITY_WITH_SIGN_BIT_ENCODING,
        IDENTITY_WITH_UNREDUCED_Y_ENCODING,
        order_two,
    ] {
        let weak_key = VerifyingKey::from_bytes(weak_encoding);
        let forged = join_signature(&IDENTITY_POINT_ENCODING, &[0u8; HALF_SIGNATURE_SIZE_BYTES]);
        assert_eq!(
            verify_signature(&weak_key, MESSAGE, &forged, CONTEXT),
            Err(Error::OperationFailed),
            "weak key {weak_encoding:02x?}"
        );
    }
}

#[test]
fn a_signature_with_a_non_canonical_r_encoding_is_refused() {
    // R is replaced by the identity written in non-canonical ways, keeping the
    // real S. These cannot verify: the equation fails, and a strict verifier
    // also refuses the encodings themselves. (The vectors file adds the
    // isolating cases, built so that the equation holds.)
    let (_, half_s) = split_signature(&real_signature_bytes());
    let verifying_key = test_signing_key().verifying_key();
    for r_encoding in [
        IDENTITY_POINT_ENCODING,
        IDENTITY_WITH_SIGN_BIT_ENCODING,
        IDENTITY_WITH_UNREDUCED_Y_ENCODING,
    ] {
        let signature = join_signature(&r_encoding, &half_s);
        assert_eq!(
            verify_signature(&verifying_key, MESSAGE, &signature, CONTEXT),
            Err(Error::OperationFailed),
            "R encoding {r_encoding:02x?}"
        );
    }
}

#[test]
fn every_failure_of_a_hand_built_signature_is_the_same_error() {
    let (half_r, half_s) = split_signature(&real_signature_bytes());
    let verifying_key = test_signing_key().verifying_key();
    let shifted = join_signature(&half_r, &add_group_order(half_s));
    let weak = VerifyingKey::from_bytes(IDENTITY_POINT_ENCODING);
    let forged = join_signature(&IDENTITY_POINT_ENCODING, &[0u8; HALF_SIGNATURE_SIZE_BYTES]);
    let errors = [
        verify_signature(&verifying_key, MESSAGE, &shifted, CONTEXT).unwrap_err(),
        verify_signature(&weak, MESSAGE, &forged, CONTEXT).unwrap_err(),
        verify_signature(
            &verifying_key,
            MESSAGE,
            &Signature::from_bytes([0; SIGNATURE_SIZE_BYTES]),
            CONTEXT,
        )
        .unwrap_err(),
    ];
    for error in &errors {
        assert_eq!(error, &errors[0]);
        assert_eq!(error.to_string(), errors[0].to_string());
        assert_eq!(format!("{error:?}"), format!("{:?}", errors[0]));
    }
}
