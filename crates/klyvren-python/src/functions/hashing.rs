// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Hashing, key derivation and the built-in self-test.

use klyvren_core as core;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::arguments::{key_from_argument, to_bytes};
use crate::errors::{KlyvrenError, to_py_error};
use crate::key_class::Key;

/// The SHA-256 hash of `data` (32 bytes). Other Python threads keep running
/// while a large input is hashed.
#[pyfunction]
pub(crate) fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let digest = py.detach(|| core::sha256(data));
    to_bytes(py, &digest)
}

/// Derive a new 32-byte key from `parent` and a `label` (1 to 255 bytes).
/// Returns a `Key` if `parent` is a `Key`, otherwise 32 raw bytes.
#[pyfunction]
pub(crate) fn derive_key<'py>(
    py: Python<'py>,
    parent: &Bound<'py, PyAny>,
    label: &[u8],
) -> PyResult<Bound<'py, PyAny>> {
    let parent_key = key_from_argument(parent)?;
    let derived = py
        .detach(|| core::derive_key(&parent_key, label))
        .map_err(to_py_error)?;
    if parent.extract::<PyRef<'_, Key>>().is_ok() {
        Ok(Bound::new(py, Key { inner: derived })?.into_any())
    } else {
        Ok(to_bytes(py, derived.as_bytes()).into_any())
    }
}

/// Check this build against the published test vectors.
/// Returns `(checks_passed, vectors_sha256_hex)`; raises `KlyvrenError` on failure.
#[pyfunction]
pub(crate) fn self_test() -> PyResult<(usize, String)> {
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
