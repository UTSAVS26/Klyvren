// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Key generation, and sealing and opening with a key or a passphrase.

use klyvren_core as core;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::arguments::{
    count_from_argument, key_from_argument, passphrase_from_argument, to_bytes,
};
use crate::errors::to_py_error;
use crate::key_class::Key;

/// Number of KiB in one MiB, for the memory settings.
const KIB_PER_MIB: u32 = 1024;

/// Create a new random `Key`.
#[pyfunction]
pub(crate) fn generate_key() -> PyResult<Key> {
    Key::generate()
}

/// Encrypt and authenticate `plaintext` with a `key` (a `Key` or 32 bytes).
#[pyfunction]
#[pyo3(signature = (key, plaintext, context=None))]
pub(crate) fn seal_with_key<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    plaintext: PyBackedBytes,
    context: Option<PyBackedBytes>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key_from_argument(key)?;
    let context: &[u8] = context.as_deref().unwrap_or_default();
    let plaintext: &[u8] = &plaintext;
    let blob = py
        .detach(|| core::seal_with_key(&key, plaintext, context))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &blob))
}

/// Check and decrypt a blob made by `seal_with_key`.
///
/// The decrypted copy held in Rust is wiped as soon as it has been handed to
/// Python. The `bytes` object returned to Python cannot be wiped: Python
/// offers no way to overwrite one, so it stays in memory until the interpreter
/// frees it. Keep it for as short a time as possible.
#[pyfunction]
#[pyo3(signature = (key, blob, context=None))]
pub(crate) fn open_with_key<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    blob: PyBackedBytes,
    context: Option<PyBackedBytes>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key_from_argument(key)?;
    let context: &[u8] = context.as_deref().unwrap_or_default();
    let blob: &[u8] = &blob;
    let plain = Zeroizing::new(
        py.detach(|| core::open_with_key(&key, blob, context))
            .map_err(to_py_error)?,
    );
    Ok(to_bytes(py, &plain))
}

/// Encrypt and authenticate `plaintext` with a key derived from `passphrase`
/// (`str`, normalised to NFKC, or `bytes`, used exactly). An empty
/// passphrase is refused with `ValueError`.
///
/// `memory_mib`, `iterations` and `lanes` set the Argon2 cost; omit them for
/// the defaults (64 MiB, 3 iterations, 1 lane). The Python interpreter keeps
/// running other threads while this works.
#[pyfunction]
#[pyo3(signature = (passphrase, plaintext, context=None, memory_mib=None, iterations=None, lanes=None))]
pub(crate) fn seal_with_passphrase<'py>(
    py: Python<'py>,
    passphrase: &Bound<'py, PyAny>,
    plaintext: PyBackedBytes,
    context: Option<PyBackedBytes>,
    memory_mib: Option<&Bound<'py, PyAny>>,
    iterations: Option<&Bound<'py, PyAny>>,
    lanes: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let passphrase = passphrase_from_argument(passphrase)?;
    let memory_mib = count_from_argument(memory_mib, "memory_mib")?;
    let iterations = count_from_argument(iterations, "iterations")?;
    let lanes = count_from_argument(lanes, "lanes")?;
    let defaults = core::PassphraseCost::default();
    let cost = core::PassphraseCost::new()
        .with_memory_kib(memory_mib.map_or(defaults.memory_kib, |mebibytes| {
            mebibytes.saturating_mul(KIB_PER_MIB)
        }))
        .with_iterations(iterations.unwrap_or(defaults.iterations))
        .with_lanes(lanes.unwrap_or(defaults.lanes));
    let context: &[u8] = context.as_deref().unwrap_or_default();
    let plaintext: &[u8] = &plaintext;
    let blob = py
        .detach(|| core::seal_with_passphrase_and_cost(&passphrase, plaintext, context, cost))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &blob))
}

/// Check and decrypt a blob made by `seal_with_passphrase`.
///
/// A blob that asks for more than `max_memory_mib` MiB of Argon2 memory
/// (default 256), more than `max_iterations` passes (default 10) or more than
/// `max_lanes` lanes (default 4) is refused before any work is done, because
/// the blob is not trusted yet. Raise a limit only for blobs you sealed with
/// heavier settings.
///
/// The decrypted copy held in Rust is wiped as soon as it has been handed to
/// Python. The `bytes` object returned to Python cannot be wiped: Python
/// offers no way to overwrite one, so it stays in memory until the interpreter
/// frees it.
#[pyfunction]
#[pyo3(signature = (passphrase, blob, context=None, max_memory_mib=None, max_iterations=None, max_lanes=None))]
pub(crate) fn open_with_passphrase<'py>(
    py: Python<'py>,
    passphrase: &Bound<'py, PyAny>,
    blob: PyBackedBytes,
    context: Option<PyBackedBytes>,
    max_memory_mib: Option<&Bound<'py, PyAny>>,
    max_iterations: Option<&Bound<'py, PyAny>>,
    max_lanes: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let passphrase = passphrase_from_argument(passphrase)?;
    let max_memory_mib = count_from_argument(max_memory_mib, "max_memory_mib")?;
    let max_iterations = count_from_argument(max_iterations, "max_iterations")?;
    let max_lanes = count_from_argument(max_lanes, "max_lanes")?;
    let mut policy = core::OpenPolicy::default();
    if let Some(mebibytes) = max_memory_mib {
        policy.max_memory_kib = mebibytes.saturating_mul(KIB_PER_MIB);
    }
    if let Some(iterations) = max_iterations {
        policy.max_iterations = iterations;
    }
    if let Some(lanes) = max_lanes {
        policy.max_lanes = lanes;
    }
    let context: &[u8] = context.as_deref().unwrap_or_default();
    let blob: &[u8] = &blob;
    let plain = Zeroizing::new(
        py.detach(|| core::open_with_passphrase_and_policy(&passphrase, blob, context, policy))
            .map_err(to_py_error)?,
    );
    Ok(to_bytes(py, &plain))
}
