// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Fixed text and numbers used by the command-line tool.

/// First word of a symmetric key file: `KLYVREN-KEY-V1 <base64url>`.
pub const KEY_FILE_PREFIX: &str = "KLYVREN-KEY-V1";
/// First word of a signing (secret) key file.
pub const SIGNING_KEY_FILE_PREFIX: &str = "KLYVREN-SIGNING-KEY-V1";
/// First word of a verifying (public) key file.
pub const VERIFYING_KEY_FILE_PREFIX: &str = "KLYVREN-VERIFYING-KEY-V1";
/// First word of a signature file.
pub const SIGNATURE_FILE_PREFIX: &str = "KLYVREN-SIGNATURE-V1";

/// How many bytes from the front of a sealed file `inspect` reads. The header
/// is at most 37 bytes and the nonce is 24, so 64 always covers both.
pub const INSPECT_READ_BYTES: u64 = 64;
/// Bytes in one mebibyte, for converting the `--max-input-mib` option.
pub const BYTES_PER_MIB: u64 = 1_048_576;
/// Default for `--max-input-mib`: the most the tool reads for sealing, opening
/// or signing, in mebibytes. A sealed file holds at most 2^32 - 1 bytes of
/// data, so this is 4 GiB; the library refuses anything larger anyway.
pub const DEFAULT_MAX_INPUT_MIB: u64 = 4096;
/// Largest key, signature or passphrase file the tool will read, in bytes.
pub const MAX_SMALL_FILE_SIZE_BYTES: u64 = 4096;

/// KiB in one MiB, for converting the `--max-memory-mib` and `--memory-mib` options.
pub const KIB_PER_MIB: u32 = 1024;
/// Default for `--max-memory-mib` when opening (matches the library default).
pub const DEFAULT_OPEN_MAX_MEMORY_MIB: u32 = 256;
/// Default for `--max-iterations` when opening (matches the library default).
pub const DEFAULT_OPEN_MAX_ITERATIONS: u32 = 10;
/// Default for `--max-lanes` when opening (matches the library default).
pub const DEFAULT_OPEN_MAX_LANES: u32 = 4;

/// Path value that means "standard input" or "standard output".
pub const STDIO_PATH_MARKER: &str = "-";

/// Exit code when the cryptographic operation failed (wrong key, tampered
/// data, bad signature). It is the same for every such failure.
pub const EXIT_CODE_OPERATION_FAILED: u8 = 1;
/// Exit code when an argument is invalid: a usage mistake caught by the
/// argument parser, or a value the library refuses before touching any secret
/// (an empty passphrase, a label of the wrong length, Argon2 settings outside
/// the allowed limits, an input over the size limit).
pub const EXIT_CODE_USAGE: u8 = 2;

/// Exit code when a file could not be read, written or understood.
pub const EXIT_CODE_FILE_ERROR: u8 = 3;

/// Prompt shown when asking for a passphrase.
pub const PASSPHRASE_PROMPT: &str = "Passphrase: ";
/// Prompt shown when asking to repeat a new passphrase.
pub const PASSPHRASE_CONFIRM_PROMPT: &str = "Repeat passphrase: ";
