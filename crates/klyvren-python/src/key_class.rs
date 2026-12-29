// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The opaque `Key`, `SigningKey` and `VerifyingKey` classes.
//!
//! Each kind of key is its own type, so passing the wrong kind to a function
//! (for example a verifying key to `sign`) is a `TypeError`, not a silent
//! success.

use klyvren_core as core;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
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
    pub(crate) fn generate() -> PyResult<Self> {
        Ok(Self {
            inner: core::Key::generate().map_err(to_py_error)?,
        })
    }

    /// Wrap 32 raw bytes as a `Key`.
    #[staticmethod]
    fn from_bytes(data: PyBackedBytes) -> PyResult<Self> {
        Ok(Self {
            inner: core::Key::from_bytes(fixed_size(&data, "key")?),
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

/// A secret 32-byte signing key, held in Rust memory and wiped when freed.
///
/// Use `verifying_key()` to get the matching public key, and `sign()` to
/// make signatures. Every function that takes a signing key accepts either a
/// `SigningKey` or 32 raw bytes.
#[pyclass(module = "klyvren", frozen)]
pub(crate) struct SigningKey {
    pub(crate) inner: core::SigningKey,
}

#[pymethods]
impl SigningKey {
    /// Create a new random signing key.
    #[staticmethod]
    pub(crate) fn generate() -> PyResult<Self> {
        Ok(Self {
            inner: core::SigningKey::generate().map_err(to_py_error)?,
        })
    }

    /// Wrap 32 raw bytes as a `SigningKey`.
    #[staticmethod]
    fn from_bytes(data: PyBackedBytes) -> PyResult<Self> {
        Ok(Self {
            inner: core::SigningKey::from_bytes(fixed_size(&data, "signing key")?),
        })
    }

    /// The matching public key.
    pub(crate) fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// The raw 32 key bytes. This copies the secret into Python memory, which
    /// cannot be wiped; use it only to store the key.
    fn export<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        to_bytes(py, self.inner.as_bytes())
    }

    fn __repr__(&self) -> &'static str {
        "SigningKey(..)"
    }
}

/// A public 32-byte key that checks signatures. It is not secret.
///
/// Every function that takes a verifying key accepts either a `VerifyingKey`
/// or 32 raw bytes.
#[pyclass(module = "klyvren", frozen)]
pub(crate) struct VerifyingKey {
    pub(crate) inner: core::VerifyingKey,
}

#[pymethods]
impl VerifyingKey {
    /// Wrap 32 raw bytes as a `VerifyingKey`.
    #[staticmethod]
    fn from_bytes(data: PyBackedBytes) -> PyResult<Self> {
        Ok(Self {
            inner: core::VerifyingKey::from_bytes(fixed_size(&data, "verifying key")?),
        })
    }

    /// The raw 32 key bytes.
    fn export<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        to_bytes(py, self.inner.as_bytes())
    }

    fn __repr__(&self) -> String {
        format!("VerifyingKey({})", hex_of(self.inner.as_bytes()))
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner.as_bytes() == other.inner.as_bytes()
    }
}

/// Lower-case hexadecimal text of some bytes.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
