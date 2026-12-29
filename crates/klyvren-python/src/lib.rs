// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Python bindings for Klyvren. This is a thin layer: every function converts
//! its arguments, calls `klyvren-core`, and converts the result. All the
//! cryptography is in the Rust crates.
//!
//! Python cannot wipe secrets from memory (its `bytes` objects are immutable),
//! so keys and passphrases handled in Python may linger until garbage
//! collection. See `docs/THREAT_MODEL.md`.

mod arguments;
mod errors;
mod functions;
mod key_class;

use pyo3::prelude::*;

use errors::KlyvrenError;
use functions::hashing::{derive_key, self_test, sha256};
use functions::sealing::{
    generate_key, open_with_key, open_with_passphrase, seal_with_key, seal_with_passphrase,
};
use functions::signing::{generate_signing_key, sign, verify, verifying_key_from_signing_key};
use key_class::{Key, SigningKey, VerifyingKey};

/// The compiled part of the `klyvren` package.
#[pymodule]
fn _klyvren(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("KlyvrenError", module.py().get_type::<KlyvrenError>())?;
    module.add_class::<Key>()?;
    module.add_class::<SigningKey>()?;
    module.add_class::<VerifyingKey>()?;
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
