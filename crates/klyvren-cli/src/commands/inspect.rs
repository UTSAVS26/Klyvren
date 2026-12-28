// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `inspect`.

use klyvren_format::{Header, parse_blob};

use crate::cli_args::InspectArgs;
use crate::cli_error::CliError;
use crate::files::read_input;

/// `inspect`
pub fn inspect(args: &InspectArgs) -> Result<(), CliError> {
    let blob = read_input(&args.input)?;
    let parsed = parse_blob(&blob).map_err(|_| CliError::OperationFailed)?;
    println!("Klyvren sealed blob, format version 1, classical suite");
    match &parsed.header {
        Header::Key => println!("mode: key"),
        Header::Passphrase(p) => {
            println!("mode: passphrase (Argon2id)");
            println!(
                "  memory: {} KiB, iterations: {}, lanes: {}",
                p.memory_kib, p.iterations, p.lanes
            );
        }
    }
    println!("total size: {} bytes", blob.len());
    println!("(this shows only the unencrypted header; it checks nothing about the contents)");
    Ok(())
}
