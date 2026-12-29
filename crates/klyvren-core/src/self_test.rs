// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The built-in self-test: checks this build against the published vectors.
//!
//! The vectors in `vectors/vectors.json` were produced by an independent
//! implementation (`tools/klyvren_reference.py`, which uses libsodium). If this
//! build reproduces every one of them, it agrees with that implementation on
//! the exact bytes of every blob, hash, derived key and signature, and it
//! rejects every blob in the `must_fail` list.
//!
//! This is evidence that the code follows the specification. It is not a proof
//! that the code is free of bugs.

use core::fmt;

use klyvren_format::PasswordParams;
use serde_json::Value;

use crate::constants::{KEY_SIZE_BYTES, SIGNING_KEY_SIZE_BYTES};
use crate::error::Error;
use crate::hashing::sha256;
use crate::keys::Key;
use crate::keys::derive_key;
use crate::sealing::{open_with_key, seal_with_key_and_nonce};
use crate::sealing::{open_with_passphrase, seal_with_params_and_nonce};
use crate::signing::{Signature, SigningKey, VerifyingKey, sign, verify};

/// The published vectors, compiled into the library.
const VECTORS_JSON: &str = include_str!("../vectors/vectors.json");

/// What a successful self-test reports.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SelfTestReport {
    /// How many individual checks passed.
    pub checks_passed: usize,
    /// SHA-256 of the vectors file, to compare with the one in the repository.
    pub vectors_sha256: [u8; 32],
}

/// A self-test check that did not pass. This is the one place where Klyvren
/// names the failing step, because no secret data is involved.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SelfTestFailure {
    /// Which check failed.
    pub description: String,
}

impl fmt::Display for SelfTestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "klyvren self-test failed: {}", self.description)
    }
}

impl std::error::Error for SelfTestFailure {}

type Outcome<T> = Result<T, SelfTestFailure>;

fn fail<T>(description: impl Into<String>) -> Outcome<T> {
    Err(SelfTestFailure {
        description: description.into(),
    })
}

/// Run every check against the published vectors.
///
/// # Errors
/// Returns [`SelfTestFailure`] naming the first check that did not pass.
///
/// # Examples
/// ```
/// let report = klyvren_core::run_self_test().unwrap();
/// assert!(report.checks_passed > 100);
/// ```
pub fn run_self_test() -> Outcome<SelfTestReport> {
    let vectors: Value = serde_json::from_str(VECTORS_JSON).map_err(|_| SelfTestFailure {
        description: "vectors unreadable".into(),
    })?;
    let mut passed = 0usize;
    check_sha256(&vectors, &mut passed)?;
    check_derive_key(&vectors, &mut passed)?;
    check_signatures(&vectors, &mut passed)?;
    check_signature_must_fail(&vectors, &mut passed)?;
    check_derive_key_must_fail(&vectors, &mut passed)?;
    check_seal_key(&vectors, &mut passed)?;
    check_seal_passphrase(&vectors, &mut passed)?;
    check_must_fail(&vectors, &mut passed)?;
    Ok(SelfTestReport {
        checks_passed: passed,
        vectors_sha256: sha256(VECTORS_JSON.as_bytes()),
    })
}

// ---- helpers to read the JSON without ever panicking ----

fn list<'a>(root: &'a Value, name: &str) -> Outcome<&'a Vec<Value>> {
    match root.get(name).and_then(Value::as_array) {
        Some(items) => Ok(items),
        None => fail(format!("vectors: missing list `{name}`")),
    }
}

fn text<'a>(item: &'a Value, name: &str) -> Outcome<&'a str> {
    match item.get(name).and_then(Value::as_str) {
        Some(value) => Ok(value),
        None => fail(format!("vectors: missing text `{name}`")),
    }
}

fn number(item: &Value, name: &str) -> Outcome<u32> {
    match item
        .get(name)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        Some(value) => Ok(value),
        None => fail(format!("vectors: missing number `{name}`")),
    }
}

fn bytes(item: &Value, name: &str) -> Outcome<Vec<u8>> {
    decode_hex(text(item, name)?)
}

fn array<const N: usize>(item: &Value, name: &str) -> Outcome<[u8; N]> {
    match bytes(item, name)?.try_into() {
        Ok(array) => Ok(array),
        Err(_) => fail(format!("vectors: `{name}` has the wrong length")),
    }
}

fn decode_hex(text: &str) -> Outcome<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .bytes()
        .map(|c| match c {
            b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
            _ => None,
        })
        .collect();
    let Some(digits) = digits else {
        return fail("vectors: invalid hex");
    };
    if digits.len() % 2 != 0 {
        return fail("vectors: odd-length hex");
    }
    let (pairs, _) = digits.as_chunks::<2>();
    Ok(pairs
        .iter()
        .map(|[high, low]| high.wrapping_shl(4) | low)
        .collect())
}

fn expect(condition: bool, passed: &mut usize, description: impl Into<String>) -> Outcome<()> {
    if condition {
        *passed = passed.saturating_add(1);
        Ok(())
    } else {
        fail(description)
    }
}

// ---- the checks ----

fn check_sha256(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "sha256")? {
        let ok = sha256(&bytes(item, "input")?).as_slice() == bytes(item, "output")?;
        expect(ok, passed, "sha256 known answer")?;
    }
    Ok(())
}

fn check_derive_key(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "derive_key")? {
        let parent = Key::from_bytes(array::<KEY_SIZE_BYTES>(item, "parent")?);
        let derived = derive_key(&parent, &bytes(item, "label")?);
        let ok = derived
            .is_ok_and(|k| k.as_bytes().as_slice() == bytes(item, "output").unwrap_or_default());
        expect(ok, passed, "derive_key known answer")?;
    }
    Ok(())
}

fn check_derive_key_must_fail(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "derive_key_must_fail")? {
        let parent = Key::from_bytes(array::<KEY_SIZE_BYTES>(item, "parent")?);
        let refused = matches!(
            derive_key(&parent, &bytes(item, "label")?),
            Err(Error::InvalidArgument)
        );
        expect(refused, passed, "derive_key refuses a bad label")?;
    }
    Ok(())
}

fn check_signature_must_fail(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "signature_must_fail")? {
        let public = VerifyingKey::from_bytes(array(item, "public")?);
        let signature = Signature::from_bytes(array(item, "signature")?);
        let refused = verify(
            &public,
            &bytes(item, "message")?,
            &signature,
            &bytes(item, "context")?,
        )
        .is_err();
        expect(refused, passed, "ed25519 refuses a forged signature")?;
    }
    Ok(())
}

fn check_signatures(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "signatures")? {
        let seed = SigningKey::from_bytes(array::<SIGNING_KEY_SIZE_BYTES>(item, "seed")?);
        let context = bytes(item, "context")?;
        let message = bytes(item, "message")?;
        let public = VerifyingKey::from_bytes(array(item, "public")?);
        let expected = Signature::from_bytes(array(item, "signature")?);
        expect(
            seed.verifying_key() == public,
            passed,
            "ed25519 public key from seed",
        )?;
        let made = sign(&seed, &message, &context);
        expect(
            made.is_ok_and(|s| s == expected),
            passed,
            "ed25519 signature bytes",
        )?;
        expect(
            verify(&public, &message, &expected, &context).is_ok(),
            passed,
            "ed25519 verify",
        )?;
        let mut other_context = context.clone();
        other_context.push(b'x');
        expect(
            verify(&public, &message, &expected, &other_context).is_err(),
            passed,
            "ed25519 rejects another context",
        )?;
    }
    Ok(())
}

fn check_seal_key(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "seal_key")? {
        let key = Key::from_bytes(array(item, "key")?);
        let context = bytes(item, "context")?;
        let plaintext = bytes(item, "plaintext")?;
        let blob = bytes(item, "blob")?;
        let sealed = seal_with_key_and_nonce(&key, &array(item, "nonce")?, &plaintext, &context);
        expect(
            sealed.is_ok_and(|b| b == blob),
            passed,
            "key-mode blob bytes",
        )?;
        let opened = open_with_key(&key, &blob, &context);
        expect(
            opened.is_ok_and(|p| p == plaintext),
            passed,
            "key-mode open",
        )?;
    }
    Ok(())
}

fn check_seal_passphrase(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "seal_passphrase")? {
        let passphrase = bytes(item, "passphrase")?;
        let context = bytes(item, "context")?;
        let plaintext = bytes(item, "plaintext")?;
        let blob = bytes(item, "blob")?;
        let Ok(params) = PasswordParams::new(
            number(item, "memory_kib")?,
            number(item, "iterations")?,
            number(item, "lanes")?,
            array(item, "salt")?,
        ) else {
            return fail("vectors: passphrase settings outside the format limits");
        };
        let sealed = seal_with_params_and_nonce(
            &passphrase,
            &plaintext,
            &context,
            params,
            &array(item, "nonce")?,
        );
        expect(
            sealed.is_ok_and(|b| b == blob),
            passed,
            "passphrase-mode blob bytes",
        )?;
        let opened = open_with_passphrase(&passphrase, &blob, &context);
        expect(
            opened.is_ok_and(|p| p == plaintext),
            passed,
            "passphrase-mode open",
        )?;
    }
    Ok(())
}

fn check_must_fail(vectors: &Value, passed: &mut usize) -> Outcome<()> {
    for item in list(vectors, "must_fail")? {
        let secret = bytes(item, "secret")?;
        let context = bytes(item, "context")?;
        let blob = bytes(item, "blob")?;
        let rejected = match text(item, "kind")? {
            "key" => {
                let key = Key::from_bytes(match secret.try_into() {
                    Ok(array) => array,
                    Err(_) => return fail("vectors: key has the wrong length"),
                });
                open_with_key(&key, &blob, &context).is_err()
            }
            _ => open_with_passphrase(&secret, &blob, &context).is_err(),
        };
        expect(
            rejected,
            passed,
            format!("must be rejected: {}", text(item, "name")?),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_agrees_with_every_published_vector() {
        let report = run_self_test().unwrap();
        assert!(report.checks_passed >= 150, "{}", report.checks_passed);
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(decode_hex("00ff10").unwrap(), [0, 255, 16]);
        assert!(decode_hex("0").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("00FF").is_err(), "vectors use lowercase only");
    }
}
