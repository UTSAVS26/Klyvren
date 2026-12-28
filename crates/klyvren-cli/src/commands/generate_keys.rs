// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `generate-key` and `generate-signing-key`.

use klyvren_core::{Key, SigningKey};

use crate::cli_args::{GenerateKeyArgs, GenerateSigningKeyArgs};
use crate::cli_error::CliError;
use crate::files::{write_key, write_signing_key, write_verifying_key};

/// `generate-key`
pub fn generate_key(args: &GenerateKeyArgs) -> Result<(), CliError> {
    write_key(&args.output, &Key::generate()?)?;
    println!("wrote key file {}", args.output.display());
    Ok(())
}

/// `generate-signing-key`
pub fn generate_signing_key(args: &GenerateSigningKeyArgs) -> Result<(), CliError> {
    let key = SigningKey::generate()?;
    write_signing_key(&args.secret_output, &key)?;
    // All or nothing: if the public key cannot be written, do not leave a
    // lone secret key behind.
    if let Err(error) = write_verifying_key(&args.public_output, &key.verifying_key()) {
        let _ = std::fs::remove_file(&args.secret_output);
        return Err(error);
    }
    println!("wrote signing key {}", args.secret_output.display());
    println!("wrote public key {}", args.public_output.display());
    Ok(())
}
