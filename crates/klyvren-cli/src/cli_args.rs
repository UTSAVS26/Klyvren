// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The command-line interface: every command and option, defined once.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Klyvren: seal, open, hash, derive, sign and verify.
///
/// EXPERIMENTAL and NOT independently audited. Do not use it to protect real
/// secrets. Files are never overwritten. Use `-` for standard input or output.
#[derive(Debug, Parser)]
#[command(name = "klyvren", bin_name = "klyvren", version, about, long_about = None)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Every command of the tool.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a new random symmetric key file.
    GenerateKey(GenerateKeyArgs),
    /// Create a new signing key file and its matching public key file.
    GenerateSigningKey(GenerateSigningKeyArgs),
    /// Encrypt and authenticate a file with a key file or a passphrase.
    Seal(SealArgs),
    /// Check and decrypt a sealed file.
    Open(OpenArgs),
    /// Print the SHA-256 hash of a file.
    Hash(HashArgs),
    /// Derive a new key file from a key file and a label.
    DeriveKey(DeriveKeyArgs),
    /// Sign a file; writes a signature file.
    Sign(SignArgs),
    /// Check a file's signature.
    Verify(VerifyArgs),
    /// Show the public header of a sealed file (needs no key).
    Inspect(InspectArgs),
    /// Check this build against the published test vectors.
    SelfTest,
}

/// Options of `generate-key`.
#[derive(Debug, Args)]
pub struct GenerateKeyArgs {
    /// Where to write the new key file (must not exist).
    #[arg(long)]
    pub output: PathBuf,
}

/// Options of `generate-signing-key`.
#[derive(Debug, Args)]
pub struct GenerateSigningKeyArgs {
    /// Where to write the secret signing key file (must not exist).
    #[arg(long)]
    pub secret_output: PathBuf,
    /// Where to write the public verifying key file (must not exist).
    #[arg(long)]
    pub public_output: PathBuf,
}

/// The largest input a command will read, shared by the commands that read a
/// whole file into memory.
#[derive(Debug, Args)]
pub struct InputLimit {
    /// Most input (MiB) to read into memory. A larger input is refused before
    /// anything is written.
    #[arg(long, default_value_t = crate::constants::DEFAULT_MAX_INPUT_MIB)]
    pub max_input_mib: u64,
}

impl InputLimit {
    /// The limit in bytes.
    #[must_use]
    pub fn maximum_bytes(&self) -> u64 {
        self.max_input_mib
            .saturating_mul(crate::constants::BYTES_PER_MIB)
    }
}

/// How a blob's key is supplied: a key file or a passphrase.
#[derive(Debug, Args)]
pub struct SecretSource {
    /// Use this key file.
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub key_file: Option<PathBuf>,
    /// Use a passphrase, asked at the terminal (hidden).
    #[arg(long)]
    pub passphrase: bool,
    /// Use a passphrase read from this file instead of asking at the terminal
    /// (implies --passphrase; for scripts and scheduled jobs).
    #[arg(long)]
    pub passphrase_file: Option<PathBuf>,
}

/// Options of `seal`.
#[derive(Debug, Args)]
pub struct SealArgs {
    /// File to encrypt (`-` for standard input).
    #[arg(long, default_value = "-")]
    pub input: PathBuf,
    /// Where to write the sealed file (default: standard output).
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Text that binds the file to its purpose; give the same text to `open`.
    #[arg(long, default_value = "")]
    pub context: String,
    /// With --passphrase: Argon2 memory in MiB (default 64, at least 19).
    /// Higher is slower and harder to guess.
    #[arg(long, conflicts_with = "key_file")]
    pub memory_mib: Option<u32>,
    /// With --passphrase: Argon2 passes over the memory (default 3).
    #[arg(long, conflicts_with = "key_file")]
    pub iterations: Option<u32>,
    /// With --passphrase: Argon2 parallel lanes (default 1).
    #[arg(long, conflicts_with = "key_file")]
    pub lanes: Option<u32>,
    #[command(flatten)]
    pub input_limit: InputLimit,
    /// Key file or passphrase.
    #[command(flatten)]
    pub secret: SecretSource,
}

/// Options of `open`.
#[derive(Debug, Args)]
pub struct OpenArgs {
    /// Sealed file to open (`-` for standard input).
    #[arg(long, default_value = "-")]
    pub input: PathBuf,
    /// Where to write the plaintext (default: standard output).
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// The context text that was used when sealing.
    #[arg(long, default_value = "")]
    pub context: String,
    /// Most Argon2 memory (MiB) a passphrase blob may ask for. Raise it only
    /// for blobs you sealed yourself with heavier settings.
    #[arg(long, default_value_t = crate::constants::DEFAULT_OPEN_MAX_MEMORY_MIB)]
    pub max_memory_mib: u32,
    /// Most Argon2 iterations a passphrase blob may ask for.
    #[arg(long, default_value_t = crate::constants::DEFAULT_OPEN_MAX_ITERATIONS)]
    pub max_iterations: u32,
    /// Most Argon2 lanes a passphrase blob may ask for.
    #[arg(long, default_value_t = crate::constants::DEFAULT_OPEN_MAX_LANES)]
    pub max_lanes: u32,
    #[command(flatten)]
    pub input_limit: InputLimit,
    /// Key file or passphrase.
    #[command(flatten)]
    pub secret: SecretSource,
}

/// Options of `hash`.
#[derive(Debug, Args)]
pub struct HashArgs {
    /// File to hash (`-` for standard input).
    #[arg(long, default_value = "-")]
    pub input: PathBuf,
    /// Compare the hash with this value (64 hexadecimal digits) instead of
    /// printing it. Prints `hash matches` and exits with 0 if equal;
    /// otherwise fails with the usual operation-failed message.
    #[arg(long)]
    pub check: Option<String>,
}

/// Options of `derive-key`.
#[derive(Debug, Args)]
pub struct DeriveKeyArgs {
    /// The parent key file.
    #[arg(long)]
    pub key_file: PathBuf,
    /// Text naming the purpose of the new key (1 to 255 bytes).
    #[arg(long)]
    pub label: String,
    /// Where to write the derived key file (must not exist).
    #[arg(long)]
    pub output: PathBuf,
}

/// Options of `sign`.
#[derive(Debug, Args)]
pub struct SignArgs {
    /// File to sign (`-` for standard input).
    #[arg(long, default_value = "-")]
    pub input: PathBuf,
    /// The signing key file.
    #[arg(long)]
    pub signing_key_file: PathBuf,
    /// Text that binds the signature to its purpose; give the same to `verify`.
    #[arg(long, default_value = "")]
    pub context: String,
    /// Where to write the signature file (must not exist).
    #[arg(long)]
    pub output: PathBuf,
    #[command(flatten)]
    pub input_limit: InputLimit,
}

/// Options of `verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// File that was signed (`-` for standard input).
    #[arg(long, default_value = "-")]
    pub input: PathBuf,
    /// The public verifying key file.
    #[arg(long)]
    pub verifying_key_file: PathBuf,
    /// The signature file.
    #[arg(long)]
    pub signature_file: PathBuf,
    /// The context text that was used when signing.
    #[arg(long, default_value = "")]
    pub context: String,
    #[command(flatten)]
    pub input_limit: InputLimit,
}

/// Options of `inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Sealed file to inspect (`-` for standard input).
    #[arg(long, default_value = "-")]
    pub input: PathBuf,
}
