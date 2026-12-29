// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Turning Python arguments into Rust values, and Rust bytes back into Python `bytes`.

use klyvren_core as core;
use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyString};
use zeroize::Zeroizing;

use crate::key_class::{Key, SigningKey, VerifyingKey};

/// Convert a Python `bytes` value into a fixed-size array, or raise `ValueError`.
pub(crate) fn fixed_size<const N: usize>(bytes: &[u8], what: &str) -> PyResult<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{what} must be exactly {N} bytes")))
}

pub(crate) fn to_bytes<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, data)
}

/// Read a key argument that may be a `Key` or 32 raw bytes.
pub(crate) fn key_from_argument(argument: &Bound<'_, PyAny>) -> PyResult<core::Key> {
    if let Ok(handle) = argument.extract::<PyRef<'_, Key>>() {
        return Ok(core::Key::from_bytes(*handle.inner.as_bytes()));
    }
    if let Ok(raw) = argument.extract::<PyBackedBytes>() {
        return Ok(core::Key::from_bytes(fixed_size(&raw, "key")?));
    }
    Err(PyTypeError::new_err("key must be a Key or 32 bytes"))
}

/// Read a signing key argument that may be a `SigningKey` or 32 raw bytes.
pub(crate) fn signing_key_from_argument(argument: &Bound<'_, PyAny>) -> PyResult<core::SigningKey> {
    if let Ok(handle) = argument.extract::<PyRef<'_, SigningKey>>() {
        return Ok(core::SigningKey::from_bytes(*handle.inner.as_bytes()));
    }
    if let Ok(raw) = argument.extract::<PyBackedBytes>() {
        return Ok(core::SigningKey::from_bytes(fixed_size(
            &raw,
            "signing key",
        )?));
    }
    Err(PyTypeError::new_err(
        "signing key must be a SigningKey or 32 bytes",
    ))
}

/// Read a verifying key argument that may be a `VerifyingKey` or 32 raw bytes.
pub(crate) fn verifying_key_from_argument(
    argument: &Bound<'_, PyAny>,
) -> PyResult<core::VerifyingKey> {
    if let Ok(handle) = argument.extract::<PyRef<'_, VerifyingKey>>() {
        return Ok(core::VerifyingKey::from_bytes(*handle.inner.as_bytes()));
    }
    if let Ok(raw) = argument.extract::<PyBackedBytes>() {
        return Ok(core::VerifyingKey::from_bytes(fixed_size(
            &raw,
            "verifying key",
        )?));
    }
    Err(PyTypeError::new_err(
        "verifying key must be a VerifyingKey or 32 bytes",
    ))
}

/// Read a passphrase argument. Text (`str`) is normalised to Unicode NFKC so
/// the same visible passphrase gives the same bytes on every system; `bytes`
/// and `bytearray` are used exactly as given.
pub(crate) fn passphrase_from_argument(
    argument: &Bound<'_, PyAny>,
) -> PyResult<Zeroizing<Vec<u8>>> {
    if let Ok(text) = argument.cast::<PyString>() {
        let text = text.to_cow().map_err(|_| {
            PyValueError::new_err("passphrase text must be valid Unicode (no lone surrogates)")
        })?;
        return Ok(core::normalise_passphrase(&text));
    }
    if let Ok(raw) = argument.extract::<PyBackedBytes>() {
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    Err(PyTypeError::new_err("passphrase must be str or bytes"))
}

/// Read an optional whole-number setting (an Argon2 cost or limit).
///
/// A value that is not an integer is a `TypeError`; one that is negative or
/// larger than 4294967295 is a `ValueError`, never an `OverflowError`.
pub(crate) fn count_from_argument(
    argument: Option<&Bound<'_, PyAny>>,
    name: &str,
) -> PyResult<Option<u32>> {
    let Some(argument) = argument.filter(|value| !value.is_none()) else {
        return Ok(None);
    };
    match argument.extract::<i128>() {
        Ok(number) => u32::try_from(number).map(Some).map_err(|_| {
            PyValueError::new_err(format!("{name} must be between 0 and {}", u32::MAX))
        }),
        Err(error) if error.is_instance_of::<PyOverflowError>(argument.py()) => Err(
            PyValueError::new_err(format!("{name} must be between 0 and {}", u32::MAX)),
        ),
        Err(_) => Err(PyTypeError::new_err(format!("{name} must be an integer"))),
    }
}
