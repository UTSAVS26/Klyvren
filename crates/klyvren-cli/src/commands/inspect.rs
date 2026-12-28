// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `inspect`.

use klyvren_format::{Header, parse_header};

use crate::cli_args::InspectArgs;
use crate::cli_error::CliError;
use crate::constants::INSPECT_READ_BYTES;
use crate::files::read_front;

/// `inspect`
///
/// Reads only the first bytes of the file, so a very large sealed file is
/// inspected as quickly as a small one.
pub fn inspect(args: &InspectArgs) -> Result<(), CliError> {
    let front = read_front(&args.input, INSPECT_READ_BYTES)?;
    let parsed = parse_header(&front.bytes).map_err(|_| CliError::OperationFailed)?;
    println!("Klyvren sealed blob, format version 1, classical suite");
    match &parsed.header {
        Header::Key => println!("mode: key"),
        Header::Passphrase(password_parameters) => {
            println!("mode: passphrase (Argon2id)");
            println!(
                "  memory: {} KiB, iterations: {}, lanes: {}",
                password_parameters.memory_kib(),
                password_parameters.iterations(),
                password_parameters.lanes()
            );
        }
    }
    match front.total_size_bytes {
        Some(total_size_bytes) => println!("total size: {total_size_bytes} bytes"),
        None => println!("total size: not known (read from standard input)"),
    }
    println!("(this shows only the unencrypted header; it checks nothing about the contents)");
    Ok(())
}
