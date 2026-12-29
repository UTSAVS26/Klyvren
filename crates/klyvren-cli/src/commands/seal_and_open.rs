// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `seal` and `open`.

use std::io::IsTerminal;
use std::path::Path;

use klyvren_core::{
    Key, OpenPolicy, PassphraseCost, open_with_key, open_with_passphrase_and_policy, seal_with_key,
    seal_with_passphrase_and_cost,
};

use crate::cli_args::{OpenArgs, SealArgs, SecretSource};
use crate::cli_error::CliError;
use crate::constants::{KIB_PER_MIB, STDIO_PATH_MARKER};
use crate::files::{read_input, read_key, read_passphrase, write_output};

/// Which way of supplying the secret the user chose.
enum Secret {
    Key(Key),
    Passphrase(zeroize::Zeroizing<Vec<u8>>),
}

fn choose_secret(source: &SecretSource, confirm: bool) -> Result<Secret, CliError> {
    let wants_passphrase = source.passphrase || source.passphrase_file.is_some();
    match (&source.key_file, wants_passphrase) {
        (Some(path), false) => Ok(Secret::Key(read_key(path)?)),
        (None, true) => Ok(Secret::Passphrase(read_passphrase(
            source.passphrase_file.as_deref(),
            confirm,
        )?)),
        _ => Err(CliError::file(
            "give exactly one of --key-file, --passphrase or --passphrase-file",
        )),
    }
}

/// `seal`
pub fn seal(args: &SealArgs) -> Result<(), CliError> {
    let secret = choose_secret(&args.secret, true)?;
    let plaintext =
        zeroize::Zeroizing::new(read_input(&args.input, args.input_limit.maximum_bytes())?);
    let blob = match &secret {
        Secret::Key(key) => seal_with_key(key, &plaintext, args.context.as_bytes())?,
        Secret::Passphrase(pass) => {
            let defaults = PassphraseCost::default();
            let cost = PassphraseCost::new()
                .with_memory_kib(args.memory_mib.map_or(defaults.memory_kib, |mebibytes| {
                    mebibytes.saturating_mul(KIB_PER_MIB)
                }))
                .with_iterations(args.iterations.unwrap_or(defaults.iterations))
                .with_lanes(args.lanes.unwrap_or(defaults.lanes));
            seal_with_passphrase_and_cost(pass, &plaintext, args.context.as_bytes(), cost)?
        }
    };
    if args.output.as_deref().is_none_or(is_standard_output) && std::io::stdout().is_terminal() {
        return Err(CliError::file(
            "refusing to write binary data to the terminal; use --output FILE or redirect standard output",
        ));
    }
    write_output(args.output.as_deref(), &blob, false)
}

fn is_standard_output(path: &Path) -> bool {
    path.as_os_str() == STDIO_PATH_MARKER
}

/// `open`
pub fn open(args: &OpenArgs) -> Result<(), CliError> {
    let secret = choose_secret(&args.secret, false)?;
    let blob = read_input(&args.input, args.input_limit.maximum_bytes())?;
    let policy = OpenPolicy::new()
        .with_max_memory_kib(args.max_memory_mib.saturating_mul(KIB_PER_MIB))
        .with_max_iterations(args.max_iterations)
        .with_max_lanes(args.max_lanes);
    let plaintext = zeroize::Zeroizing::new(match &secret {
        Secret::Key(key) => open_with_key(key, &blob, args.context.as_bytes())?,
        Secret::Passphrase(pass) => {
            open_with_passphrase_and_policy(pass, &blob, args.context.as_bytes(), policy)?
        }
    });
    // Decrypted data is private: a new file is readable by its owner only.
    write_output(args.output.as_deref(), &plaintext, true)
}
