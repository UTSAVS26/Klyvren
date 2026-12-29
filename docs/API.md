# The same functions in Rust, Python and the command line

Klyvren offers one set of operations in three places. This page shows each operation under its name in each place, the defaults they share, what the command line returns on exit, and what it prints.

## 1. Operations

| Operation | Rust (`klyvren`) | Python (`klyvren`) | Command line (`klyvren`) |
|---|---|---|---|
| Make a key | `Key::generate()` | `generate_key()` | `generate-key --output FILE` |
| Seal with a key | `seal_with_key(&key, plaintext, context)` | `seal_with_key(key, plaintext, context=None)` | `seal --key-file FILE` |
| Open with a key | `open_with_key(&key, blob, context)` | `open_with_key(key, blob, context=None)` | `open --key-file FILE` |
| Seal with a passphrase | `seal_with_passphrase(...)`, or `seal_with_passphrase_and_cost(..., cost)` | `seal_with_passphrase(passphrase, plaintext, context=None, memory_mib=None, iterations=None, lanes=None)` | `seal --passphrase [--passphrase-file FILE] [--memory-mib N] [--iterations N] [--lanes N]` |
| Open with a passphrase | `open_with_passphrase(...)`, or `open_with_passphrase_and_policy(..., policy)` | `open_with_passphrase(passphrase, blob, context=None, max_memory_mib=None, max_iterations=None, max_lanes=None)` | `open --passphrase [--passphrase-file FILE] [--max-memory-mib N] [--max-iterations N] [--max-lanes N]` |
| Hash | `sha256(data)`, `sha256_reader(reader)` | `sha256(data)` | `hash` |
| Derive a key | `derive_key(&parent, label)` | `derive_key(key, label)` | `derive-key --key-file FILE --label TEXT --output FILE` |
| Make a signing key | `SigningKey::generate()` | `generate_signing_key()` | `generate-signing-key --secret-output FILE --public-output FILE` |
| Get the public key | `signing_key.verifying_key()` | `verifying_key_from_signing_key(signing_key)` | written by `generate-signing-key` |
| Sign | `sign(&signing_key, context, message)` | `sign(signing_key, message, context=None)` | `sign --signing-key-file FILE --output FILE` |
| Verify | `verify(&verifying_key, context, message, &signature)` | `verify(verifying_key, message, signature, context=None)` | `verify --verifying-key-file FILE --signature-file FILE` |
| Read a blob header | `klyvren_format::parse_header(bytes)` | not offered | `inspect` |
| Check the build against the test vectors | `run_self_test()` | `self_test()` | `self-test` |

Notes on the table:

- Functions that are free functions in Rust have the same name in Python. Rust makes keys with methods (`Key::generate()`), Python with functions (`generate_key()`). Where Rust has two functions (a short one and one that takes settings), Python has one function with optional arguments, and the command line has options.
- The order of arguments differs by language. Rust puts `context` before the data, as in `sign(key, context, message)`; Python puts `context` last and optional. This follows each language's habit and is fixed from 1.0.
- The command line reads the data from `--input` (standard input when it is missing or `-`) and writes to `--output` (standard output when it is missing or `-`).
- Python `memory_mib` and `max_memory_mib` count mebibytes, like the command line. Rust counts kibibytes (`PassphraseCost::memory_kib`, `OpenPolicy::max_memory_kib`), because that is the unit stored in the blob.

`--passphrase-file FILE` reads the passphrase from a file instead of asking on the terminal, for use where there is no terminal (a script, a scheduled job). The file is limited to 4096 bytes, and one trailing line break is removed, and the text is normalised like a typed passphrase (Unicode NFKC). Keep such a file readable only by its owner.

In Python every failure is an exception: `klyvren.KlyvrenError` for a failed operation (wrong key or passphrase, wrong context, changed data, bad signature) and `ValueError` or `TypeError` for a misused argument. [ERRORS.md](ERRORS.md) says what to do with each.

## 2. Defaults

| Setting | Default | Rust | Python | Command line |
|---|---|---|---|---|
| Context | empty | pass `b""` | omit it | omit `--context` |
| Argon2 memory when sealing | 64 MiB | `PassphraseCost::new()` | omit `memory_mib` | omit `--memory-mib` |
| Argon2 passes when sealing | 3 | `PassphraseCost::new()` | omit `iterations` | omit `--iterations` |
| Argon2 lanes when sealing | 1 | `PassphraseCost::new()` | omit `lanes` | omit `--lanes` |
| Most memory accepted when opening | 256 MiB | `OpenPolicy::new()` | omit `max_memory_mib` | omit `--max-memory-mib` |
| Most passes accepted when opening | 10 | `OpenPolicy::new()` | omit `max_iterations` | omit `--max-iterations` |
| Most lanes accepted when opening | 4 | `OpenPolicy::new()` | omit `max_lanes` | omit `--max-lanes` |
| Most input read into memory | 4 GiB minus one byte (the format limit) | none beyond the format limit | none beyond the format limit | 4096 MiB (`--max-input-mib`) |

[LIMITS.md](LIMITS.md) lists every limit with the least and most the format allows.

## 3. Building settings in Rust

`PassphraseCost`, `OpenPolicy` and `Error` are marked `#[non_exhaustive]`, so a later version can add a setting or an error kind without breaking programs that already use them.

- Build settings by starting from the defaults and changing what is needed:

  ```rust
  use klyvren::{OpenPolicy, PassphraseCost};
  let cost = PassphraseCost::new().with_memory_kib(128 * 1024).with_iterations(4);
  let policy = OpenPolicy::new().with_max_memory_kib(128 * 1024);
  ```

- Reading a field (`cost.lanes`) always works. Writing a struct literal (`PassphraseCost { .. }`) works only inside the library.
- A `match` on `Error` needs a catch-all arm. Treat any arm you do not know as a failed operation that gives no reason.

## 4. Command-line exit codes

| Code | Meaning | Examples |
|---|---|---|
| 0 | Success | |
| 1 | The cryptographic operation failed | wrong key or passphrase, wrong context, changed blob, blob refused by the open policy, bad signature |
| 2 | The command was used wrongly | an unknown option, a missing required option, `--key-file` together with `--passphrase` |
| 3 | A file or the terminal could not be used | a missing or unreadable file, an output that already exists, an input over `--max-input-mib`, a malformed key file, two passphrases that differ, a failed `self-test` |

Every failure of the cryptographic operation gives exit code 1 and the one message `klyvren: operation failed`, so the output does not tell a wrong key from a changed blob.

## 5. What the command line prints on failure

- It prints one line to standard error that starts with `klyvren:`. Nothing is written to standard output when a command fails, and no partial output file is left behind.
- The line never contains a key, a passphrase, plaintext or any part of a key file. A message about a file names the path you gave and the kind of operating-system error (for example `not found`); it does not name the contents. Tests check that a wrong passphrase, a bad key file and a refused open print nothing from the secret.
- Help text and usage mistakes (exit code 2) are printed by the argument parser and contain only the option names.
