// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `sign` and `verify`.

use klyvren_core::{sign, verify};

use crate::cli_args::{SignArgs, VerifyArgs};
use crate::cli_error::CliError;
use crate::files::{
    read_input, read_signature, read_signing_key, read_verifying_key, write_signature,
};

/// `sign`
pub fn sign_file(args: &SignArgs) -> Result<(), CliError> {
    let key = read_signing_key(&args.signing_key_file)?;
    let message = read_input(&args.input, args.input_limit.maximum_bytes())?;
    let signature = sign(&key, args.context.as_bytes(), &message)?;
    write_signature(&args.output, &signature)?;
    println!("wrote signature {}", args.output.display());
    Ok(())
}

/// `verify`
pub fn verify_file(args: &VerifyArgs) -> Result<(), CliError> {
    let key = read_verifying_key(&args.verifying_key_file)?;
    let signature = read_signature(&args.signature_file)?;
    let message = read_input(&args.input, args.input_limit.maximum_bytes())?;
    verify(&key, args.context.as_bytes(), &message, &signature)?;
    println!("signature ok");
    Ok(())
}
