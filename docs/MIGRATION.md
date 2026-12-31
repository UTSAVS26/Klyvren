# Migrating between pre-releases

This page lists what to change in your code, scripts and files when you move from one pre-release to the next. It covers alpha.1 to alpha.2, alpha.2 to alpha.3, alpha.3 to beta.1 and beta.1 to 0.1.0-rc.1. Read the changelog of the version you move to as well. The interface and the file format are frozen from 0.1.0-rc.1, so later moves up to 1.0.0 must keep existing code and files working. From 1.0.0 on, the promises in [STABILITY.md](STABILITY.md) apply and this kind of change needs a major version.

**Your sealed files do not need converting.** The file format has not changed since alpha.1, so a file sealed by any of these versions opens with a later one, with the single exception of one passphrase case in section 1. Check with `klyvren inspect --input FILE` if you are unsure what a file is.

alpha.1 is withdrawn (yanked) from crates.io and PyPI because of security defects fixed in alpha.2. Do not stay on it.

## 1. From alpha.1 to alpha.2

### Your files

- **Passphrases with accents or other special characters.** The command line and Python now convert a typed (text) passphrase to Unicode normal form NFKC before use. A file sealed by alpha.1 with a passphrase such as `café` that was typed in the other Unicode form no longer opens with the command line or a Python `str`. Letters a–z, digits and ordinary punctuation are not affected.
  - To open such a file, pass the passphrase as bytes in Python (`passphrase.encode("utf-8")`, used exactly) or use the Rust library, which also uses the bytes exactly as given, then seal the data again.
  - If the passphrase is plain ASCII, do nothing.
- **Files sealed with very heavy passphrase settings.** Opening now refuses a file that asks for more than 256 MiB of memory, 10 passes or 4 lanes. If you sealed with more, raise the limit when opening: `--max-memory-mib`, `--max-iterations`, `--max-lanes` on the command line; `max_memory_mib`, `max_iterations`, `max_lanes` in Python (the last two arrived in alpha.3); `open_with_passphrase_and_policy` with an `OpenPolicy` in Rust.

### Rust code

| Before (alpha.1) | After (alpha.2) |
|---|---|
| `open_with_passphrase` accepted any settings in a file | It applies the default limits above. Use `open_with_passphrase_and_policy` to accept more. |
| `use klyvren::*` brought in everything from `klyvren-core` | `klyvren` exports a named list of items. For an item that is not exported, depend on `klyvren-core` and import it from there. |

### Python code

- New: the `Key` class. Functions that take a key accept a `Key` or 32 raw bytes; both keep working.
- New: optional settings when sealing with a passphrase. In alpha.2 they were called `memory_kib`, `iterations`, `lanes`; see section 2 for the rename.
- Long operations no longer block other Python threads.

### Command line

- New: `klyvren hash` streams the file and no longer loads it into memory.
- Changed: files are written all or nothing, a symbolic link at the output path is never followed, inputs above about 4 GiB are refused, and `open` writes decrypted files readable only by their owner (Unix).

## 2. From alpha.2 to alpha.3

### Your files

Nothing to do. The format is unchanged and every file from alpha.1 and alpha.2 opens (with the passphrase note in section 1).

### Rust code

| Before (alpha.2) | After (alpha.3) |
|---|---|
| `PassphraseCost { memory_kib: 131072, iterations: 4, lanes: 1 }` | `PassphraseCost::new().with_memory_kib(131072).with_iterations(4)` |
| `OpenPolicy { max_memory_kib: 1024, ..OpenPolicy::default() }` | `OpenPolicy::new().with_max_memory_kib(1024)` |
| `match error { Error::OperationFailed => …, Error::InvalidArgument => … }` | Add a catch-all arm: `_ => …`. `Error` can get new kinds. |
| `klyvren_core::key::Key` and other module paths | `klyvren_core::Key`. The names exported from the crate root are unchanged; the paths inside are private. |

`PassphraseCost`, `OpenPolicy` and `Error` are `#[non_exhaustive]`: you can still read their fields (`cost.lanes`), but a struct literal only compiles inside the crate. This lets a later version add a setting without breaking your code.

If you use `klyvren-format` directly:

| Before (alpha.2) | After (alpha.3) |
|---|---|
| `PasswordParams { memory_kib, iterations, lanes, salt }` and reading its fields | `PasswordParams::new(…)?`, which checks the limits and returns a `Result`; read with `memory_kib()`, `iterations()`, `lanes()` and `salt()` |
| `build_blob(…)` returned the blob | It returns a `Result` and refuses a ciphertext shorter than the tag. Handle the `Err`. |
| `check_limits(…)` | Removed. `PasswordParams::new` does the check. |
| (new) | `parse_header(bytes)` reads and checks only the header and nonce. |

### Python code

| Before (alpha.2) | After (alpha.3) |
|---|---|
| `seal_with_passphrase(p, data, ctx, memory_kib=65536)` | `seal_with_passphrase(p, data, ctx, memory_mib=64)`. The value is in mebibytes, like `max_memory_mib` and the command line; divide the old number by 1024. |
| `open_with_passphrase(p, blob, ctx, max_memory_mib=…)` | The same, and it now also takes `max_iterations` and `max_lanes`. |

### Command line

| Before (alpha.2) | After (alpha.3) |
|---|---|
| `seal --passphrase` always used 64 MiB, 3 passes, 1 lane | Add `--memory-mib`, `--iterations`, `--lanes` to change them (with `--passphrase` only). |
| `open --passphrase` took `--max-memory-mib` only | Also `--max-iterations` and `--max-lanes`. |
| (none) | `--max-input-mib` on `seal`, `open`, `sign` and `verify` (default 4096) sets the most that is read into memory. |
| `inspect` read the whole file | It reads only the first 64 bytes, so it is instant on a large file. |

Scripts that use only the options of alpha.2 keep working.

## 3. From alpha.3 to beta.1

### Your files

Nothing to do. The format is unchanged and every file from the earlier versions opens. An old file sealed with an empty passphrase still opens, but sealing a new one with an empty passphrase is refused.

### Your code

| Before (alpha.3) | After (beta.1) |
|---|---|
| Rust `sign(&key, context, message)` and `verify(&key, context, message, &signature)` | The data comes first and the context last: `sign(&key, message, context)` and `verify(&key, message, &signature, context)`. |
| Python `generate_key()` and `derive_key(...)` returned bytes | They return a `Key` object. Raw 32 bytes are still accepted as input. |
| Python `generate_signing_key()` returned a pair of bytes | It returns a `SigningKey` and a `VerifyingKey`. Passing the wrong kind of key is a `TypeError`. |
| Python raised `OverflowError` or `UnicodeEncodeError` for a bad number or text | It raises `ValueError`. |
| Rust code that used the `klyvren-core` modules or `klyvren::constants` | These are private now. Use the exported functions, and the `klyvren` crate's own items. |
| Rust code that matched `SelfTestReport` or `SelfTestFailure` completely | Both are `#[non_exhaustive]`, so add a wildcard. |

### Your scripts

- A value the library refuses now prints `klyvren: invalid argument (...)` with exit code 2, instead of `operation failed`. Scripts that test for exit code 1 on bad input should accept 2 as well.
- `seal` refuses to write binary data to a terminal; send it to a file or a pipe.
- A passphrase prompt with no terminal fails at once. Use `--passphrase-file`, which no longer needs `--passphrase`.
- New: `hash --check`.

## 4. From beta.1 to 0.1.0-rc.1

Nothing to do. There are no code changes between these two versions, and the interface and the file format are frozen from rc.1. Changes before 1.0.0 must keep existing code and existing sealed files working.

## 5. Check after you migrate

1. Run the self-test of every form you use: `klyvren self-test`, and `python -c "import klyvren; print(klyvren.self_test())"`. Both print the same vectors hash.
2. Open one file you sealed before the move, in each form you use. If it opens, the others will too.
3. Rebuild your Rust code with warnings on. A `#[non_exhaustive]` or removed-item error names the line to change.
4. Keep the old program until every file you care about has been opened once with the new one.

## 6. Going back

Files sealed by a newer pre-release open with an older one as long as they use features the older one knows. Every version so far uses the same format, so a file sealed with alpha.3, beta.1 or rc.1 opens with alpha.2, except that alpha.2 refuses passphrase settings above 256 MiB, 10 passes or 4 lanes unless the limit is raised, as in section 1.
