// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The Python exception type and the conversion from library errors.

use klyvren_core as core;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;

create_exception!(
    _klyvren,
    KlyvrenError,
    PyException,
    "Raised when an operation fails (wrong key, tampered data, bad signature). It never says why."
);

/// Convert a library error into the matching Python exception.
pub(crate) fn to_py_error(error: core::Error) -> PyErr {
    match error {
        core::Error::InvalidArgument => PyValueError::new_err(error.to_string()),
        // Any other kind, including one added later, is reported without a reason.
        _ => KlyvrenError::new_err(error.to_string()),
    }
}
