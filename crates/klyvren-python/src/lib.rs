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
use pyo3::exceptions::{PyException, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

create_exception!(
    _klyvren,
    KlyvrenError,
    PyException,
    "Raised when an operation fails (wrong key, tampered data, bad signature). It never says why."
);

/// Number of KiB in one MiB, for the memory settings.
const KIB_PER_MIB: u32 = 1024;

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

/// A secret 32-byte key that Python code cannot print or accidentally log.
///
/// Its bytes live in Rust memory, are wiped when the object is freed, and are
/// only handed to Python if `export()` is called. Every function that takes a
/// key accepts either a `Key` or 32 raw bytes.
#[pyclass(module = "klyvren", frozen)]
struct Key {
    inner: core::Key,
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

/// Read a key argument that may be a `Key` or 32 raw bytes.
fn key_from_argument(argument: &Bound<'_, PyAny>) -> PyResult<core::Key> {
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
fn passphrase_from_argument(argument: &Bound<'_, PyAny>) -> PyResult<Zeroizing<Vec<u8>>> {
    if let Ok(text) = argument.cast::<PyString>() {
        let normalised = Zeroizing::new(text.to_cow()?.nfkc().collect::<String>());
        return Ok(Zeroizing::new(normalised.as_bytes().to_vec()));
    }
    if let Ok(raw) = argument.cast::<PyBytes>() {
        return Ok(Zeroizing::new(raw.as_bytes().to_vec()));
    }
    Err(PyTypeError::new_err("passphrase must be str or bytes"))
}

/// Create a new random 32-byte key.
#[pyfunction]
fn generate_key(py: Python<'_>) -> PyResult<Bound<'_, PyBytes>> {
    let key = core::Key::generate().map_err(to_py_error)?;
    Ok(to_bytes(py, key.as_bytes()))
}

/// Encrypt and authenticate `plaintext` with a `key` (a `Key` or 32 bytes).
#[pyfunction]
#[pyo3(signature = (key, plaintext, context=None))]
fn seal_with_key<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    plaintext: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key_from_argument(key)?;
    let context = context.unwrap_or_default();
    let blob = py
        .detach(|| core::seal_with_key(&key, plaintext, context))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &blob))
}

/// Check and decrypt a blob made by `seal_with_key`.
#[pyfunction]
#[pyo3(signature = (key, blob, context=None))]
fn open_with_key<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    blob: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key_from_argument(key)?;
    let context = context.unwrap_or_default();
    let plain = py
        .detach(|| core::open_with_key(&key, blob, context))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &plain))
}

/// Encrypt and authenticate `plaintext` with a key derived from `passphrase`
/// (`str`, normalised to NFKC, or `bytes`, used exactly).
///
/// `memory_kib`, `iterations` and `lanes` set the Argon2 cost; omit them for
/// the defaults (64 MiB, 3 iterations, 1 lane). The Python interpreter keeps
/// running other threads while this works.
#[pyfunction]
#[pyo3(signature = (passphrase, plaintext, context=None, memory_kib=None, iterations=None, lanes=None))]
fn seal_with_passphrase<'py>(
    py: Python<'py>,
    passphrase: &Bound<'py, PyAny>,
    plaintext: &[u8],
    context: Option<&[u8]>,
    memory_kib: Option<u32>,
    iterations: Option<u32>,
    lanes: Option<u32>,
) -> PyResult<Bound<'py, PyBytes>> {
    let passphrase = passphrase_from_argument(passphrase)?;
    let defaults = core::PassphraseCost::default();
    let cost = core::PassphraseCost {
        memory_kib: memory_kib.unwrap_or(defaults.memory_kib),
        iterations: iterations.unwrap_or(defaults.iterations),
        lanes: lanes.unwrap_or(defaults.lanes),
    };
    let context = context.unwrap_or_default();
    let blob = py
        .detach(|| core::seal_with_passphrase_and_cost(&passphrase, plaintext, context, cost))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &blob))
}

/// Check and decrypt a blob made by `seal_with_passphrase`.
///
/// A blob that asks for more than `max_memory_mib` MiB of Argon2 memory
/// (default 256) is refused before any work is done, because the blob is not
/// trusted yet. Raise it only for blobs you sealed with heavier settings.
#[pyfunction]
#[pyo3(signature = (passphrase, blob, context=None, max_memory_mib=None))]
fn open_with_passphrase<'py>(
    py: Python<'py>,
    passphrase: &Bound<'py, PyAny>,
    blob: &[u8],
    context: Option<&[u8]>,
    max_memory_mib: Option<u32>,
) -> PyResult<Bound<'py, PyBytes>> {
    let passphrase = passphrase_from_argument(passphrase)?;
    let mut policy = core::OpenPolicy::default();
    if let Some(mebibytes) = max_memory_mib {
        policy.max_memory_kib = mebibytes.saturating_mul(KIB_PER_MIB);
    }
    let context = context.unwrap_or_default();
    let plain = py
        .detach(|| core::open_with_passphrase_and_policy(&passphrase, blob, context, policy))
        .map_err(to_py_error)?;
    Ok(to_bytes(py, &plain))
}

/// The SHA-256 hash of `data` (32 bytes).
#[pyfunction]
fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    to_bytes(py, &core::sha256(data))
}

/// Derive a new 32-byte key from `parent` and a `label` (1 to 255 bytes).
/// Returns a `Key` if `parent` is a `Key`, otherwise 32 raw bytes.
#[pyfunction]
fn derive_key<'py>(
    py: Python<'py>,
    parent: &Bound<'py, PyAny>,
    label: &[u8],
) -> PyResult<Bound<'py, PyAny>> {
    let derived = core::derive_key(&key_from_argument(parent)?, label).map_err(to_py_error)?;
    if parent.extract::<PyRef<'_, Key>>().is_ok() {
        Ok(Bound::new(py, Key { inner: derived })?.into_any())
    } else {
        Ok(to_bytes(py, derived.as_bytes()).into_any())
    }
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
    module.add_class::<Key>()?;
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
