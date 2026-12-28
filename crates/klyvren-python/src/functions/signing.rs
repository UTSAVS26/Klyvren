// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Signing keys, signing and verifying.

use klyvren_core as core;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::arguments::{fixed_size, to_bytes};
use crate::errors::to_py_error;

/// Create a new signing key. Returns `(signing_key, verifying_key)`, 32 bytes each.
#[pyfunction]
pub(crate) fn generate_signing_key(
    py: Python<'_>,
) -> PyResult<(Bound<'_, PyBytes>, Bound<'_, PyBytes>)> {
    let key = core::SigningKey::generate().map_err(to_py_error)?;
    let public = key.verifying_key();
    Ok((
        to_bytes(py, key.as_bytes()),
        to_bytes(py, public.as_bytes()),
    ))
}

/// The 32-byte verifying key that matches a 32-byte signing key.
#[pyfunction]
pub(crate) fn verifying_key_from_signing_key<'py>(
    py: Python<'py>,
    signing_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = core::SigningKey::from_bytes(fixed_size(signing_key, "signing key")?);
    Ok(to_bytes(py, key.verifying_key().as_bytes()))
}

/// Sign `message` under `context`. Returns the 64-byte signature. Other
/// Python threads keep running while a large message is signed.
#[pyfunction]
#[pyo3(signature = (signing_key, message, context=None))]
pub(crate) fn sign<'py>(
    py: Python<'py>,
    signing_key: &[u8],
    message: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = core::SigningKey::from_bytes(fixed_size(signing_key, "signing key")?);
    let context = context.unwrap_or_default();
    let signature = py
        .detach(|| core::sign(&key, context, message))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, signature.as_bytes()))
}

/// Check a signature. Returns `None` if valid; raises `KlyvrenError` otherwise.
/// Other Python threads keep running while a large message is checked.
#[pyfunction]
#[pyo3(signature = (verifying_key, message, signature, context=None))]
pub(crate) fn verify(
    py: Python<'_>,
    verifying_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Option<&[u8]>,
) -> PyResult<()> {
    let key = core::VerifyingKey::from_bytes(fixed_size(verifying_key, "verifying key")?);
    let signature = core::Signature::from_bytes(fixed_size(signature, "signature")?);
    let context = context.unwrap_or_default();
    py.detach(|| core::verify(&key, context, message, &signature))
        .map_err(to_py_error)
}
