// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Everything that touches files, standard input and the terminal: reading
//! inputs with size limits, writing outputs all-or-nothing, key files and
//! passphrase prompts.

mod file_io;
mod key_files;
mod passphrase_input;

pub use file_io::{open_input, read_front, read_input, write_output};
pub use key_files::{
    read_key, read_signature, read_signing_key, read_verifying_key, write_key, write_signature,
    write_signing_key, write_verifying_key,
};
pub use passphrase_input::read_passphrase;
