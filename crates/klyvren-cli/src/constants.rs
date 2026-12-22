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

/// Path value that means "standard input" or "standard output".
pub const STDIO_PATH_MARKER: &str = "-";

/// Exit code when the cryptographic operation failed (wrong key, tampered
/// data, bad signature). It is the same for every such failure.
pub const EXIT_CODE_OPERATION_FAILED: u8 = 1;
// Exit code 2 (a command-line usage mistake) is produced by the argument
// parser itself, so it has no constant here.

/// Exit code when a file could not be read, written or understood.
pub const EXIT_CODE_FILE_ERROR: u8 = 3;

/// Prompt shown when asking for a passphrase.
pub const PASSPHRASE_PROMPT: &str = "Passphrase: ";
/// Prompt shown when asking to repeat a new passphrase.
pub const PASSPHRASE_CONFIRM_PROMPT: &str = "Repeat passphrase: ";
