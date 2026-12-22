// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `klyvren` command-line tool (experimental, not audited).
#![forbid(unsafe_code)]

mod cli_args;
mod cli_error;
mod commands;
mod constants;
mod file_io;
mod key_files;
mod passphrase_input;

use std::process::ExitCode;

use clap::Parser;

use cli_args::{Cli, Command};
use cli_error::CliError;

fn run(command: &Command) -> Result<(), CliError> {
    match command {
        Command::GenerateKey(args) => commands::generate_key(args),
        Command::GenerateSigningKey(args) => commands::generate_signing_key(args),
        Command::Seal(args) => commands::seal(args),
        Command::Open(args) => commands::open(args),
        Command::Hash(args) => commands::hash(args),
        Command::DeriveKey(args) => commands::derive(args),
        Command::Sign(args) => commands::sign_file(args),
        Command::Verify(args) => commands::verify_file(args),
        Command::Inspect(args) => commands::inspect(args),
        Command::SelfTest => commands::self_test(),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(error.exit_code())
        }
    }
}
