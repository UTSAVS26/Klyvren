// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The published vectors that the built-in self-test does not read yet: the
//! signatures a strict verifier must refuse, the derivation labels that must
//! be refused, and a guard that the coverage listed in `docs/REVIEW_GUIDE.md`
//! is really in the vectors file.
//!
//! The file is `crates/klyvren-core/vectors/vectors.json`, made by
//! `tools/generate_vectors.py` and checked by the independent
//! `tools/verify_vectors.py`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_core::{Error, Key, Signature, SigningKey, VerifyingKey, derive_key};
use serde_json::Value;

/// The vectors file, compiled into this test.
const VECTORS_JSON: &str = include_str!("../vectors/vectors.json");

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

fn vectors() -> Value {
    serde_json::from_str(VECTORS_JSON).unwrap()
}

fn entries(root: &Value, list: &str) -> Vec<Value> {
    root[list].as_array().unwrap().clone()
}

fn hex_bytes(entry: &Value, field: &str) -> Vec<u8> {
    let text = entry[field].as_str().unwrap();
    assert_eq!(text.len() % 2, 0, "odd-length hex in `{field}`");
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
        .collect()
}

fn fixed<const SIZE: usize>(entry: &Value, field: &str) -> [u8; SIZE] {
    hex_bytes(entry, field).try_into().unwrap()
}

#[test]
fn every_signature_the_vectors_mark_as_forged_is_refused() {
    let root = vectors();
    let forged = entries(&root, "signature_must_fail");
    assert!(forged.len() >= 5, "the forgery vectors are missing");
    for entry in &forged {
        let verifying_key = VerifyingKey::from_bytes(fixed(entry, "public"));
        let signature = Signature::from_bytes(fixed(entry, "signature"));
        assert_eq!(
            verify_signature(
                &verifying_key,
                &hex_bytes(entry, "message"),
                &signature,
                &hex_bytes(entry, "context"),
            ),
            Err(Error::OperationFailed),
            "{} must be refused",
            entry["name"]
        );
    }
}

#[test]
fn the_genuine_signatures_in_the_vectors_are_accepted_by_the_same_helper() {
    // The control for the test above: the helper passes its arguments in the
    // right order, so the refusals are about the signatures.
    let root = vectors();
    for entry in &entries(&root, "signatures") {
        let verifying_key = VerifyingKey::from_bytes(fixed(entry, "public"));
        let signature = Signature::from_bytes(fixed(entry, "signature"));
        assert_eq!(
            verify_signature(
                &verifying_key,
                &hex_bytes(entry, "message"),
                &signature,
                &hex_bytes(entry, "context"),
            ),
            Ok(())
        );
        let signing_key = SigningKey::from_bytes(fixed(entry, "seed"));
        assert_eq!(
            sign_message(
                &signing_key,
                &hex_bytes(entry, "message"),
                &hex_bytes(entry, "context")
            )
            .unwrap(),
            signature
        );
    }
}

#[test]
fn every_derivation_label_the_vectors_mark_as_invalid_is_refused() {
    let root = vectors();
    let invalid = entries(&root, "derive_key_must_fail");
    assert!(invalid.len() >= 2, "the invalid label vectors are missing");
    for entry in &invalid {
        let parent = Key::from_bytes(fixed(entry, "parent"));
        assert_eq!(
            derive_key(&parent, &hex_bytes(entry, "label")).err(),
            Some(Error::InvalidArgument),
            "{} must be refused",
            entry["name"]
        );
    }
}

#[test]
fn the_vectors_cover_a_long_context() {
    let root = vectors();
    let passphrase_entries = entries(&root, "seal_passphrase");
    assert!(
        passphrase_entries
            .iter()
            .any(|entry| hex_bytes(entry, "context").len() >= 1000),
        "no passphrase vector has a long context"
    );
    assert!(
        entries(&root, "seal_key")
            .iter()
            .any(|entry| hex_bytes(entry, "context").len() >= 1000),
        "no key vector has a long context"
    );
    assert!(
        entries(&root, "signatures")
            .iter()
            .any(|entry| hex_bytes(entry, "context").len() >= 1000),
        "no signature vector has a long context"
    );
}
