// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The opaque `Key` class.

use klyvren_core as core;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::arguments::{fixed_size, to_bytes};
use crate::errors::to_py_error;

/// A secret 32-byte key that Python code cannot print or accidentally log.
///
/// Its bytes live in Rust memory, are wiped when the object is freed, and are
/// only handed to Python if `export()` is called. Every function that takes a
/// key accepts either a `Key` or 32 raw bytes.
#[pyclass(module = "klyvren", frozen)]
pub(crate) struct Key {
    pub(crate) inner: core::Key,
}

#[pymethods]
impl Key {
    /// Create a new random key.
    #[staticmethod]
    fn generate() -> PyResult<Self> {
        Ok(Self {
            inner: core::Key::generate().map_err(to_py_error)?,
        })
    }

    /// Wrap 32 raw bytes as a `Key`.
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        Ok(Self {
            inner: core::Key::from_bytes(fixed_size(data, "key")?),
        })
    }

    /// The raw 32 key bytes. This copies the secret into Python memory, which
    /// cannot be wiped; use it only to store the key.
    fn export<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        to_bytes(py, self.inner.as_bytes())
    }

    fn __repr__(&self) -> &'static str {
        "Key(..)"
    }
}
