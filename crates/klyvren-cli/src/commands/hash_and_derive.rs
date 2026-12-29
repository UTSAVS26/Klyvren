// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `hash` and `derive-key`.

use klyvren_core::{derive_key, sha256_reader};

use crate::cli_args::{DeriveKeyArgs, HashArgs};
use crate::cli_error::CliError;
use crate::files::{open_input, read_key, write_key};

/// `hash`
pub fn hash(args: &HashArgs) -> Result<(), CliError> {
    let digest = sha256_reader(open_input(&args.input)?)
        .map_err(|_| CliError::file("could not read the input"))?;
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    match &args.check {
        None => println!("{hex}"),
        Some(expected) if expected.trim().eq_ignore_ascii_case(&hex) => println!("hash matches"),
        Some(_) => return Err(CliError::OperationFailed),
    }
    Ok(())
}

/// `derive-key`
pub fn derive(args: &DeriveKeyArgs) -> Result<(), CliError> {
    let parent = read_key(&args.key_file)?;
    let derived = derive_key(&parent, args.label.as_bytes())?;
    write_key(&args.output, &derived)?;
    println!("wrote key file {}", args.output.display());
    Ok(())
}
