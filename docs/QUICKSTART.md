# Quick start

This page takes about ten minutes. You will lock a file, open it again, use a passphrase instead of a key file, and sign and check a file. Every step has the same result in the command line, Python and Rust, and every step here runs as an example in [examples/](../examples/) and [crates/klyvren/examples/](../crates/klyvren/examples/), checked by continuous integration. Each example makes a new file with random contents and a random length every time it runs, so it tests a different file each time. Give it your own file to test that instead: `bash examples/command_line/encrypt_a_file.sh my-file.pdf` or `python examples/python/encrypt_a_file.py my-file.pdf`. Your file is copied and never changed.

Klyvren has had no independent security review. Do not use it to protect real secrets yet.

Install first: see [INSTALL.md](INSTALL.md). Then run `klyvren self-test`.

## 1. Lock a file with a key

A key is 32 random bytes, stored in a small text file (`KLYVREN-KEY-V1` followed by the key in base64). Anyone who has the key can open the files it locks, so keep it somewhere safe and keep a backup. Nothing can recover a lost key.

```
klyvren generate-key --output my.key
klyvren seal --key-file my.key --input notes.txt --output notes.sealed --context notes
klyvren open --key-file my.key --input notes.sealed --output notes.restored --context notes
```

- `notes.sealed` is the locked file. It is a little longer than `notes.txt` (49 bytes longer).
- `--context` is a note you choose that says what the file is for. It is not stored in the file, so you must give the same text to open it. Use it to tie a file to its purpose, for example `invoice-2026` or `user-42/profile`. Leaving it out means an empty context on both sides.
- The program never overwrites an existing file. If `notes.sealed` already exists, it stops with an error and changes nothing.

**Python**

```python
import klyvren

key = klyvren.generate_key()
sealed = klyvren.seal_with_key(key, b"meeting at nine", b"notes")
assert klyvren.open_with_key(key, sealed, b"notes") == b"meeting at nine"
```

**Rust**

```rust
use klyvren::{Key, open_with_key, seal_with_key};

let key = Key::generate()?;
let sealed = seal_with_key(&key, b"meeting at nine", b"notes")?;
assert_eq!(open_with_key(&key, &sealed, b"notes")?, b"meeting at nine");
```

## 2. See what a wrong attempt looks like

```
klyvren open --key-file my.key --input notes.sealed --context other
```

It prints `klyvren: operation failed` and exits with code 1. A wrong key, a wrong context and a file that was changed all give exactly this, so the message cannot be used to guess which one it was. See [ERRORS.md](ERRORS.md) for what to do in your program.

## 3. Use a passphrase instead of a key file

```
klyvren seal --passphrase --input notes.txt --output notes.sealed2
klyvren open --passphrase --input notes.sealed2
```

The program asks for the passphrase (twice when locking). Klyvren turns it into a key with Argon2id, which is deliberately slow and memory-hungry (64 MiB, and about a quarter of a second to a second or more depending on the computer), so guessing is expensive. A long passphrase of several words is far stronger than a short one with symbols.

**Python:** `klyvren.seal_with_passphrase("a long passphrase", data, b"notes")` and `klyvren.open_with_passphrase("a long passphrase", sealed, b"notes")`.

**Rust:** `seal_with_passphrase(b"a long passphrase", data, b"notes")?` and `open_with_passphrase(b"a long passphrase", &sealed, b"notes")?`.

To change how hard the work is, see [API.md](API.md) and [PERFORMANCE.md](PERFORMANCE.md). If you raise the cost, raise the limit used when opening too, or opening refuses the file.

## 4. Look at a locked file's label

```
klyvren inspect --input notes.sealed2
```

It shows the header: the format version and the mode, and for a passphrase the memory, passes and lanes. This is public information that anyone can read. It checks nothing about the contents.

## 5. Sign a file and check the signature

A signature proves that a file came from the holder of a secret key and has not changed. The secret key signs; the public key, which you can give to anyone, checks.

```
klyvren generate-signing-key --secret-output secret.key --public-output public.key
klyvren sign --signing-key-file secret.key --input release.tar.gz --output release.sig --context release
klyvren verify --verifying-key-file public.key --signature-file release.sig --input release.tar.gz --context release
```

`verify` prints `signature ok` and exits with 0, or prints `klyvren: operation failed` and exits with 1 when the file, the signature or the context is different.

**Python**

```python
signing_key, public_key = klyvren.generate_signing_key()
signature = klyvren.sign(signing_key, b"the file", b"release")
klyvren.verify(public_key, b"the file", signature, b"release")  # raises KlyvrenError if invalid
```

**Rust**

```rust
use klyvren::{SigningKey, sign, verify};

let signing_key = SigningKey::generate()?;
let public_key = signing_key.verifying_key();
let signature = sign(&signing_key, b"the file", b"release")?;
verify(&public_key, b"the file", &signature, b"release")?;
```

The data comes first and the context last, in Rust, Python and on the command line.

## 6. Hash a file and derive keys

```
klyvren hash --input notes.txt
klyvren derive-key --key-file my.key --label database --output database.key
```

`hash` prints the SHA-256 of the file. `derive-key` makes a separate key from your key and a label, so one key file can give a different key to each purpose without ever reusing one.

## 7. Next

- Run the complete, checked programs: `bash examples/command_line/encrypt_a_file.sh`, `python examples/python/encrypt_a_file.py` and `cargo run -p klyvren --example encrypt_a_file`.
- What each error means and what your program should do: [ERRORS.md](ERRORS.md).
- Every operation in all three forms, with defaults and exit codes: [API.md](API.md).
- What is protected and what is not: [THREAT_MODEL.md](THREAT_MODEL.md), and [KEY_LIFECYCLE.md](KEY_LIFECYCLE.md) for keeping keys safe.
