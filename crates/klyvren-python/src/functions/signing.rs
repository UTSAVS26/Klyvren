// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Signing keys, signing and verifying.

use klyvren_core as core;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::PyBytes;

use crate::arguments::{
    fixed_size, signing_key_from_argument, to_bytes, verifying_key_from_argument,
};
use crate::errors::to_py_error;
use crate::key_class::{SigningKey, VerifyingKey};

/// Create a new signing key. Returns `(signing_key, verifying_key)`.
#[pyfunction]
pub(crate) fn generate_signing_key() -> PyResult<(SigningKey, VerifyingKey)> {
    let key = SigningKey::generate()?;
    let public = key.verifying_key();
    Ok((key, public))
}

/// The `VerifyingKey` that matches a `SigningKey` (or 32 raw signing key bytes).
#[pyfunction]
pub(crate) fn verifying_key_from_signing_key(
    signing_key: &Bound<'_, PyAny>,
) -> PyResult<VerifyingKey> {
    let key = signing_key_from_argument(signing_key)?;
    Ok(VerifyingKey {
        inner: key.verifying_key(),
    })
}

/// Sign `message` under `context`. Returns the 64-byte signature as `bytes`.
/// Other Python threads keep running while a large message is signed.
#[pyfunction]
#[pyo3(signature = (signing_key, message, context=None))]
pub(crate) fn sign<'py>(
    py: Python<'py>,
    signing_key: &Bound<'py, PyAny>,
    message: PyBackedBytes,
    context: Option<PyBackedBytes>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = signing_key_from_argument(signing_key)?;
    let context: &[u8] = context.as_deref().unwrap_or_default();
    let message: &[u8] = &message;
    let signature = py
        .detach(|| core::sign(&key, message, context))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, signature.as_bytes()))
}

/// Check a signature. Returns `None` if valid; raises `KlyvrenError` otherwise.
/// Other Python threads keep running while a large message is checked.
#[pyfunction]
#[pyo3(signature = (verifying_key, message, signature, context=None))]
pub(crate) fn verify(
    py: Python<'_>,
    verifying_key: &Bound<'_, PyAny>,
    message: PyBackedBytes,
    signature: PyBackedBytes,
    context: Option<PyBackedBytes>,
) -> PyResult<()> {
    let key = verifying_key_from_argument(verifying_key)?;
    let signature = core::Signature::from_bytes(fixed_size(&signature, "signature")?);
    let context: &[u8] = context.as_deref().unwrap_or_default();
    let message: &[u8] = &message;
    py.detach(|| core::verify(&key, message, &signature, context))
        .map_err(to_py_error)
}
