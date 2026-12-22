// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Python bindings for Klyvren. This is a thin layer: every function converts
//! its arguments, calls `klyvren-core`, and converts the result. All the
//! cryptography is in the Rust crates.
//!
//! Python cannot wipe secrets from memory (its `bytes` objects are immutable),
//! so keys and passphrases handled in Python may linger until garbage
//! collection. See `docs/THREAT_MODEL.md`.

use klyvren_core as core;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(
    _klyvren,
    KlyvrenError,
    PyException,
    "Raised when an operation fails (wrong key, tampered data, bad signature). It never says why."
);

/// Convert a library error into the matching Python exception.
fn to_py_error(error: core::Error) -> PyErr {
    match error {
        core::Error::InvalidArgument => PyValueError::new_err(error.to_string()),
        core::Error::OperationFailed => KlyvrenError::new_err(error.to_string()),
    }
}

/// Convert a Python `bytes` value into a fixed-size array, or raise `ValueError`.
fn fixed_size<const N: usize>(bytes: &[u8], what: &str) -> PyResult<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{what} must be exactly {N} bytes")))
}

fn to_bytes<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, data)
}

/// Create a new random 32-byte key.
#[pyfunction]
fn generate_key(py: Python<'_>) -> PyResult<Bound<'_, PyBytes>> {
    let key = core::Key::generate().map_err(to_py_error)?;
    Ok(to_bytes(py, key.as_bytes()))
}

/// Encrypt and authenticate `plaintext` with a 32-byte `key`.
#[pyfunction]
#[pyo3(signature = (key, plaintext, context=None))]
fn seal_with_key<'py>(
    py: Python<'py>,
    key: &[u8],
    plaintext: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = core::Key::from_bytes(fixed_size(key, "key")?);
    let blob =
        core::seal_with_key(&key, plaintext, context.unwrap_or_default()).map_err(to_py_error)?;
    Ok(to_bytes(py, &blob))
}

/// Check and decrypt a blob made by `seal_with_key`.
#[pyfunction]
#[pyo3(signature = (key, blob, context=None))]
fn open_with_key<'py>(
    py: Python<'py>,
    key: &[u8],
    blob: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = core::Key::from_bytes(fixed_size(key, "key")?);
    let plain =
        core::open_with_key(&key, blob, context.unwrap_or_default()).map_err(to_py_error)?;
    Ok(to_bytes(py, &plain))
}

/// Encrypt and authenticate `plaintext` with a key derived from `passphrase`.
#[pyfunction]
#[pyo3(signature = (passphrase, plaintext, context=None))]
fn seal_with_passphrase<'py>(
    py: Python<'py>,
    passphrase: &[u8],
    plaintext: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let blob = core::seal_with_passphrase(passphrase, plaintext, context.unwrap_or_default())
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &blob))
}

/// Check and decrypt a blob made by `seal_with_passphrase`.
#[pyfunction]
#[pyo3(signature = (passphrase, blob, context=None))]
fn open_with_passphrase<'py>(
    py: Python<'py>,
    passphrase: &[u8],
    blob: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let plain = core::open_with_passphrase(passphrase, blob, context.unwrap_or_default())
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &plain))
}

/// The SHA-256 hash of `data` (32 bytes).
#[pyfunction]
fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    to_bytes(py, &core::sha256(data))
}

/// Derive a new 32-byte key from `parent` and a `label` (1 to 255 bytes).
#[pyfunction]
fn derive_key<'py>(py: Python<'py>, parent: &[u8], label: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let parent = core::Key::from_bytes(fixed_size(parent, "parent key")?);
    let derived = core::derive_key(&parent, label).map_err(to_py_error)?;
    Ok(to_bytes(py, derived.as_bytes()))
}

/// Create a new signing key. Returns `(signing_key, verifying_key)`, 32 bytes each.
#[pyfunction]
fn generate_signing_key(py: Python<'_>) -> PyResult<(Bound<'_, PyBytes>, Bound<'_, PyBytes>)> {
    let key = core::SigningKey::generate().map_err(to_py_error)?;
    let public = key.verifying_key();
    Ok((
        to_bytes(py, key.as_bytes()),
        to_bytes(py, public.as_bytes()),
    ))
}

/// The 32-byte verifying key that matches a 32-byte signing key.
#[pyfunction]
fn verifying_key_from_signing_key<'py>(
    py: Python<'py>,
    signing_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = core::SigningKey::from_bytes(fixed_size(signing_key, "signing key")?);
    Ok(to_bytes(py, key.verifying_key().as_bytes()))
}

/// Sign `message` under `context`. Returns the 64-byte signature.
#[pyfunction]
#[pyo3(signature = (signing_key, message, context=None))]
fn sign<'py>(
    py: Python<'py>,
    signing_key: &[u8],
    message: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = core::SigningKey::from_bytes(fixed_size(signing_key, "signing key")?);
    let signature = core::sign(&key, context.unwrap_or_default(), message).map_err(to_py_error)?;
    Ok(to_bytes(py, signature.as_bytes()))
}

/// Check a signature. Returns `None` if valid; raises `KlyvrenError` otherwise.
#[pyfunction]
#[pyo3(signature = (verifying_key, message, signature, context=None))]
fn verify(
    verifying_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Option<&[u8]>,
) -> PyResult<()> {
    let key = core::VerifyingKey::from_bytes(fixed_size(verifying_key, "verifying key")?);
    let signature = core::Signature::from_bytes(fixed_size(signature, "signature")?);
    core::verify(&key, context.unwrap_or_default(), message, &signature).map_err(to_py_error)
}

/// Check this build against the published test vectors.
/// Returns `(checks_passed, vectors_sha256_hex)`; raises `KlyvrenError` on failure.
#[pyfunction]
fn self_test() -> PyResult<(usize, String)> {
    match core::run_self_test() {
        Ok(report) => {
            let hex = report
                .vectors_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Ok((report.checks_passed, hex))
        }
        Err(failure) => Err(KlyvrenError::new_err(failure.to_string())),
    }
}

/// The compiled part of the `klyvren` package.
#[pymodule]
fn _klyvren(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("KlyvrenError", module.py().get_type::<KlyvrenError>())?;
    module.add_function(wrap_pyfunction!(generate_key, module)?)?;
    module.add_function(wrap_pyfunction!(seal_with_key, module)?)?;
    module.add_function(wrap_pyfunction!(open_with_key, module)?)?;
    module.add_function(wrap_pyfunction!(seal_with_passphrase, module)?)?;
    module.add_function(wrap_pyfunction!(open_with_passphrase, module)?)?;
    module.add_function(wrap_pyfunction!(sha256, module)?)?;
    module.add_function(wrap_pyfunction!(derive_key, module)?)?;
    module.add_function(wrap_pyfunction!(generate_signing_key, module)?)?;
    module.add_function(wrap_pyfunction!(verifying_key_from_signing_key, module)?)?;
    module.add_function(wrap_pyfunction!(sign, module)?)?;
    module.add_function(wrap_pyfunction!(verify, module)?)?;
    module.add_function(wrap_pyfunction!(self_test, module)?)?;
    Ok(())
}
