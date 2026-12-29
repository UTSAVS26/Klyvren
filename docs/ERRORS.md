# Errors: what each one means and what to do

Klyvren reports a failure in one of two ways, and the difference matters.

- **The operation failed.** Something depends on a secret or on data that someone else controls: a wrong key, a wrong passphrase, a wrong context, a changed file, a bad signature. The error never says which. It is the same value and the same message every time, so an attacker who can see the error learns nothing from it.
- **An argument was invalid.** Your program passed something that is wrong whatever the secrets are: an empty label, settings outside the allowed range, data that is too large. This is a mistake in the calling code, not an attack, so the error can be specific.

The same two ideas appear in Rust, Python and the command line.

## 1. Rust

The error type is `klyvren::Error`. It has two kinds and may get more later, so a `match` needs a catch-all arm.

| Error | Message | Meaning |
|---|---|---|
| `Error::OperationFailed` | `klyvren: operation failed` | A cryptographic check failed, or the random generator failed. |
| `Error::InvalidArgument` | `klyvren: invalid argument` | An argument is wrong whatever the secrets are. |

`Error::OperationFailed` is returned for all of these:

- a wrong key or a wrong passphrase;
- a wrong context;
- a blob that was changed, cut short or is not a Klyvren blob;
- a blob locked in the other mode (a key blob opened with a passphrase, or the reverse);
- a blob of an unknown version or suite;
- a blob that asks for more Argon2 work than the open policy allows;
- a blob whose data is larger than 2^32 − 1 bytes;
- a signature that does not check;
- the operating system's random generator failing.

`Error::InvalidArgument` is returned for these:

| Situation | Function | What to change |
|---|---|---|
| The label is empty or longer than 255 bytes | `derive_key` | Use a label of 1 to 255 bytes. |
| The data to lock is larger than 2^32 − 1 bytes (4 GiB minus one) | the `seal_` functions | Split the data. |
| The passphrase is empty | `seal_with_passphrase`, `seal_with_passphrase_and_cost` | Use a passphrase of at least one byte. Opening an old blob sealed with an empty passphrase still works. |
| Passphrase settings outside the limits (memory below 19 MiB or above 1 GiB, passes outside 2 to 100, lanes outside 1 to 16) | `seal_with_passphrase_and_cost` | Use settings inside the range. [LIMITS.md](LIMITS.md) lists them. |

### What your program should do

```rust
match open_with_key(&key, &blob, b"notes") {
    Ok(data) => use_it(data),
    Err(klyvren::Error::InvalidArgument) => bug_in_this_program(),
    Err(_) => cannot_open_it(),
}
```

- **Treat `OperationFailed` as "this cannot be opened"**, and stop. Do not try other keys in a loop without a limit, do not retry the same call, and do not guess a reason.
- **Do not show the cause.** Say "could not open this file" and nothing more. Showing "wrong password" or "file damaged" would be a guess, and a different message for a wrong password than for a damaged file tells an attacker which one they hit.
- **Log that it happened, not why.** Never log the key, the passphrase, the context's secret parts or the data. A failed open can be a normal event (the user typed the passphrase wrongly) or a sign of tampering; the error does not say which, so count failures by file and by time instead of by reason.
- **Treat `InvalidArgument` as a bug in your program**, fix the call, and do not show it to a user as a message about their data.
- **Do not use the error to branch on secrets.** If you must tell a user "try again", give the same answer for every failure.

## 2. Python

| Exception | Message | Meaning |
|---|---|---|
| `klyvren.KlyvrenError` | `klyvren: operation failed` | The same as `Error::OperationFailed`. It also covers the self-test failing. |
| `ValueError` | `klyvren: invalid argument`, `<name> must be exactly 32 bytes`, or `<name> must be between 0 and 4294967295` | The same as `Error::InvalidArgument`, a key, signing key, verifying key or signature of the wrong length, or a number out of range. |
| `TypeError` | `key must be a Key or 32 bytes`, `signing key must be a SigningKey or 32 bytes`, or `passphrase must be str or bytes` | An argument of the wrong type, including the wrong kind of key. Python raises these before any cryptography runs. |

```python
try:
    data = klyvren.open_with_key(key, blob, b"notes")
except klyvren.KlyvrenError:
    cannot_open_it()          # the same for a wrong key, context or damaged file
# ValueError and TypeError are mistakes in your own call: let them stop the program.
```

`KlyvrenError` is a subclass of `Exception`. `verify` returns `None` for a valid signature and raises `KlyvrenError` for any other.

## 3. Command line

Exit codes (see also [API.md](API.md)):

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The operation failed. The only message is `klyvren: operation failed`. |
| 2 | An argument was invalid. The argument parser prints which option; for a value the library refuses (an empty passphrase, a label that is not 1 to 255 bytes, Argon2 settings outside the limits) the message is `klyvren: invalid argument (…)` and lists the possible causes. |
| 3 | A file or the terminal could not be used. The message names the path and the kind of problem. |

Messages with exit code 3 (the path is the one you gave; no message ever contains a key, a passphrase or data):

| Message | Cause and fix |
|---|---|
| `could not read PATH: entity not found` (or `permission denied`) | The input file is missing or unreadable. Check the path and permissions. |
| `could not read the input` | Reading standard input or the file stopped part-way. Try again. |
| `input is larger than the N-byte limit` | The input is over `--max-input-mib` (default 4096 MiB), or a key, signature or passphrase file is over 4096 bytes. Raise the option, or check that the file is the right one. |
| `PATH already exists; refusing to overwrite it` | The output file exists. Choose a new name or move the old file. Klyvren never overwrites. |
| `could not create PATH: …` / `could not write PATH: …` | The output folder is missing, read-only or full. Nothing is left behind. |
| `could not write standard output` | The reader of the pipe closed early. |
| `the output path has no file name` | `--output` points at a folder. Give a file name. |
| `not a valid Klyvren key or signature file` | The file is not a Klyvren key, signing key, verifying key or signature file, or it was edited. Use the file the program wrote. |
| `give exactly one of --key-file, --passphrase or --passphrase-file` | `seal` and `open` need one secret source. |
| `refusing to write binary data to the terminal` | `seal` was run with no `--output` on a terminal. Give `--output FILE` or redirect standard output. |
| `the two passphrases do not match` | The passphrase typed twice when sealing differed. Try again. |
| `could not read a passphrase from the terminal` | There is no terminal. Use `--passphrase-file`. The command fails at once instead of waiting. |
| `klyvren self-test failed: …` | This build does not match the published test vectors. Do not use it. |

What a script should do:

```
klyvren open --key-file my.key --input notes.sealed --output notes.restored --context notes
status=$?
case $status in
  0) ;;
  1) echo "could not open it" ;;                  # no reason is available, by design
  2) echo "this script calls klyvren wrongly" ;;  # fix the script
  3) echo "file problem: see the message above" ;;
esac
```

Exit code 1 is the same for every failed check, so do not parse the message to learn more. For a failed `inspect`, a file that is not a Klyvren blob also gives exit code 1.

## 4. If you see an error you cannot explain

- Check the **context**. It must be identical, byte for byte, on both sides. A missing `--context` means an empty context.
- Check the **mode**. A file locked with a passphrase cannot be opened with a key, and the other way round. `klyvren inspect` shows which one it is.
- Check the **limits**. A passphrase file locked with settings above 256 MiB, 10 passes or 4 lanes is refused unless you raise `--max-memory-mib`, `--max-iterations` or `--max-lanes` (Python `max_memory_mib`, `max_iterations`, `max_lanes`; Rust `OpenPolicy`).
- Check the **passphrase text**. The command line and Python normalise typed text; the Rust library uses the bytes it is given. A passphrase with accents can differ between tools. [COMPATIBILITY.md](COMPATIBILITY.md) explains.
- Check that the file is **whole**. A file cut short by an interrupted download or copy cannot be opened.

If none of this explains it, the file may have been changed, and the error is doing its job.
