// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Turning Python arguments into Rust values, and Rust bytes back into Python `bytes`.

use klyvren_core as core;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::key_class::Key;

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
    if let Ok(raw) = argument.cast::<PyBytes>() {
        return Ok(core::Key::from_bytes(fixed_size(raw.as_bytes(), "key")?));
    }
    Err(PyTypeError::new_err("key must be a Key or 32 bytes"))
}

/// Read a passphrase argument. Text (`str`) is normalised to Unicode NFKC so
/// the same visible passphrase gives the same bytes on every system; `bytes`
/// are used exactly as given.
pub(crate) fn passphrase_from_argument(
    argument: &Bound<'_, PyAny>,
) -> PyResult<Zeroizing<Vec<u8>>> {
    if let Ok(text) = argument.cast::<PyString>() {
        let normalised = Zeroizing::new(text.to_cow()?.nfkc().collect::<String>());
        return Ok(Zeroizing::new(normalised.as_bytes().to_vec()));
    }
    if let Ok(raw) = argument.cast::<PyBytes>() {
        return Ok(Zeroizing::new(raw.as_bytes().to_vec()));
    }
    Err(PyTypeError::new_err("passphrase must be str or bytes"))
}
