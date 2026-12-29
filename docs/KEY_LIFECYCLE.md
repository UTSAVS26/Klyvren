# Key lifecycle

Status: 0.1, experimental, not audited. This document follows every secret that Klyvren handles from creation to destruction, and says where each step is done in the code and what it does not cover. The claims it supports are in [THREAT_MODEL.md](THREAT_MODEL.md). The exact bytes are in [FORMAT.md](FORMAT.md). Every limit is in [LIMITS.md](LIMITS.md).

There are four kinds of secret or key material:

| Kind | Size | What it is |
|---|---|---|
| Symmetric key (`Key`) | 32 bytes | Seals and opens blobs in key mode; the parent of derived keys |
| Signing key (`SigningKey`) | 32 bytes | The Ed25519 seed that makes signatures |
| Passphrase | any length | Turned into a 32-byte key with Argon2id each time a passphrase blob is sealed or opened |
| Derived key | 32 bytes | A `Key` made from a parent `Key` and a label |

Verifying keys and signatures are public. They need no protection, only integrity.

The life of a key, in one picture. The numbers are the sections below.

```mermaid
flowchart LR
    generate["1. Generation<br/>operating system random bytes,<br/>or a person's passphrase"]
    derive["2. Derivation<br/>a new key from a parent key<br/>and a label"]
    store["3. Storage<br/>in memory: wiped when dropped<br/>in a file: owner-only, never overwritten"]
    use["Use<br/>seal, open, sign, verify"]
    export["4. Export and sharing<br/>only through the application"]
    rotate["5. Rotation<br/>open with the old key,<br/>seal again with a new key"]
    destroy["6. Destruction<br/>wipe memory, delete files<br/>and every backup"]

    generate --> store
    generate --> derive
    derive --> store
    store --> use
    store --> export
    use --> rotate
    rotate --> generate
    use --> destroy
    rotate --> destroy
```

## 1. Generation

- A symmetric key comes from `Key::generate()`, and a signing key from the signing-key generator in `klyvren-core/src/signing.rs`. Both fill their bytes from the operating system random generator (see section 7). Nothing else is mixed in, and there is no fallback source.
- The command line creates keys with `generate-key` and `generate-signing-key`. A key file is created new and is never overwritten.
- A key that a person chooses (a word, a date) is not a supported input. Passphrases exist for that, and they go through Argon2id first.
- A passphrase is chosen by the user. Klyvren does not check its strength. A short or common passphrase can be guessed offline from a captured blob, and Argon2id only makes each guess slower.

## 2. Derivation

`derive_key(parent, label)` in `klyvren-core/src/keys/key_derivation.rs` makes a new key for one purpose from a parent key.

- It uses HKDF-SHA-256 with no salt. The input key material is the 32 parent bytes. The info string is `"klyvren v1 derive"`, then one zero byte, then the label.
- The label is 1 to 255 bytes. An empty or longer label is refused with the invalid-argument error before the parent is touched.
- The same parent and label always give the same key. A different label gives an unrelated key. The derived key is a `Key`; the raw bytes are never returned separately.
- A derived key does not reveal its parent. A parent can be used to derive many keys, so the parent is the more valuable secret and deserves the strongest storage.
- Passphrase blobs do not use `derive_key`. They use Argon2id (see FORMAT.md section 3.1) with a fresh 16-byte random salt stored in the blob.

## 3. Storage

### In memory
- A `Key` and a `SigningKey` hold their bytes in a plain array and are wiped on drop (section 6). Their `Debug` output shows only the type name, so a key does not appear in logs or error text.
- Passphrases in the command line are held in zeroising buffers and wiped after use.
- **Passphrases.** Sealing refuses an empty passphrase (`InvalidArgument`). Opening still accepts a blob that an older version sealed with an empty passphrase. The library uses passphrase bytes exactly as given; `normalise_passphrase` converts typed text to Unicode NFKC, and the Python package and the command line call it for text.

### In files (command line only)
A key file is one text line: a fixed word, a space, then the bytes in unpadded URL-safe base64. The words are `KLYVREN-KEY-V1`, `KLYVREN-SIGNING-KEY-V1`, `KLYVREN-VERIFYING-KEY-V1` and `KLYVREN-SIGNATURE-V1` (constants in `klyvren-cli/src/constants.rs`).

- Symmetric key files and signing key files are secret. They are created with owner-only permissions (mode 0600) on Unix. On Windows the folder's permissions apply, because no owner-only rule is set; a secret key file should be placed in a folder that only its owner can read.
- Verifying key files and signature files are public and are created with normal permissions.
- A file is written to a temporary name beside the target and then linked into place, so the target never exists half-written. An existing file is never overwritten, and a symbolic link at the target is never followed. Tests: `a_new_file_is_written_whole_and_leaves_no_temporary_file`, `an_existing_file_is_never_overwritten_and_nothing_is_left_behind`, `a_symbolic_link_at_the_output_path_is_never_followed` and the owner-only permission test in `klyvren-cli/src/files/file_io.rs`.
- Key, signature and passphrase files may not be larger than 4096 bytes. An unreadable or malformed file is reported without echoing its contents (`a_bad_key_file_is_reported_without_echoing_its_contents`).
- A passphrase read from a file loses one trailing newline (and a carriage return before it). Text passphrases are converted to Unicode NFKC form first, so the same visible text gives the same bytes on every system. Bytes that are not valid UTF-8 are used exactly.

### Elsewhere
Where a key is kept between runs (a file, a secret store, hardware) is the application's decision. Klyvren provides no key store, no locking of memory pages and no protection against another process on the same machine reading a file the user can read.

## 4. Export and sharing

- A key file can be copied. Anyone who has it can open every blob sealed with that key and, for a signing key, sign as its owner.
- The verifying key is the only part of a signing pair meant to be shared. The command-line tool writes it to its own file for that reason.
- Klyvren provides no way to send a key. A key sent over an insecure channel is exposed.
- The Python package keeps a `Key` object's bytes inside Rust memory and hands them to Python only when `export()` is called. Keys passed to or returned from functions as raw `bytes` live in Python memory. Anything copied into a Python `bytes` object stays outside Klyvren's control (section 6).

## 5. Rotation

Version 0.1 has no rotation feature. A blob is sealed under one key, and nothing in it names the key, so replacing a key means sealing the data again.

1. Open the old blob with the old key and the same context.
2. Generate a new key.
3. Seal the plaintext with the new key and the same context (or a new one).
4. Check that the new blob opens, then delete the old blob and destroy the old key (section 6).

With the command line this is `klyvren open` followed by `klyvren seal`. The plaintext appears in between, so the intermediate file is written with owner-only permissions on Unix and should be removed immediately. For many blobs, a program that uses the library avoids writing the plaintext to disk.

Rotating a key does not protect old copies of a blob. Anyone who kept a copy of a blob and has the old key can still open that copy.

## 6. Destruction

- **Rust.** `Key` and `SigningKey` implement `Drop` and overwrite their bytes with the `zeroize` crate. The cipher and Argon2 crates also run with their `zeroize` feature, and the cipher is built straight from a slice, so it does not keep a stray copy of the key. Command-line buffers that hold plaintext, keys and passphrases use the same wiping type.
- **Places that are not wiped.** The HKDF object that `derive_key` uses holds a copy of the parent key and the library it comes from (`hkdf`) does not wipe it. The functions `Key::from_bytes` and `SigningKey::from_bytes` take the 32 bytes by value, so the caller's own copy stays where the caller put it. Opened plaintext is returned as an ordinary `Vec<u8>`; the caller decides when to wipe it. The Argon2 output, the cipher key and the signing key inside the signature library are wiped.
- **This is best effort.** The compiler may copy a value before it is dropped. Swap files, hibernation images, core dumps and a debugger can hold copies. Memory locking is not part of 0.1. The threat model lists these limits.
- **Python.** Python `bytes` and `str` objects cannot be wiped, and they stay in memory until Python's garbage collector frees them. The `open_with_key` and `open_with_passphrase` functions wipe the Rust copy of the decrypted data after copying it to a Python `bytes` object, but the Python copy remains. A passphrase passed as a Python `str` or `bytes` also stays in memory. For stronger hygiene, use the Rust library or the command-line tool.
- **Files.** Deleting a key file does not erase its contents from the disk. Secure erasure depends on the storage device and file system.
- **A lost key cannot be recovered.** There is no recovery key and no backup copy. Data sealed with a lost key or passphrase is lost.

## 7. Randomness and nonces

### The random source
- `klyvren-core/src/random.rs` is the only place that asks for random bytes. Every key, every salt and every nonce comes from it. It calls `getrandom`, which uses the operating system random generator.
- There is no fallback. If the system generator fails, `fill_with_random_bytes` returns the operation-failed error, and every caller passes that error on with `?`:
  - `Key::generate` (`klyvren-core/src/keys/key.rs`)
  - the signing-key generator (`klyvren-core/src/signing.rs`)
  - `seal_with_key` and `seal_with_passphrase_and_cost` for the nonce and the salt (`klyvren-core/src/sealing/key_sealing.rs` and `passphrase_sealing.rs`)
- No operation continues with a weaker source, and no partial result is returned. A test that makes the random source fail is added in `klyvren-core`: the fail-closed randomness test.

### Nonces
- Every seal draws a new 24-byte nonce from the random source. Twenty-four random bytes are large enough that a repeat is not expected in any realistic number of seals under one key.
- No exported function accepts a nonce. The functions that take a nonce as an argument are crate-private: `seal_with_key_and_nonce` and `seal_with_params_and_nonce` (re-exported with `pub(crate)` from `klyvren-core/src/sealing/mod.rs`), `seal_into_blob` in `blob_sealing.rs` and `encrypt_with_xchacha20poly1305` in `cipher.rs`. They exist so tests and the published vectors can seal with a fixed nonce. The `klyvren-core` crate root exports only `seal_with_key`, `seal_with_passphrase` and `seal_with_passphrase_and_cost` for sealing, and none of these takes a nonce. The `klyvren` crate exports a named list that is a subset of that.
- Checks: the nonce test in `klyvren-core` seals the same data many times and requires every nonce to be different, and a documentation test on the `klyvren` crate shows that the nonce-taking functions cannot be called from outside. Both are added with this document. The existing test `two_seals_of_the_same_data_differ` checks that two seals of the same data give different blobs.
- A fresh salt is drawn for every passphrase seal, so two seals with the same passphrase use different Argon2 keys.

### What randomness does not give
A nonce is not secret, and a repeated nonce under one key would be a serious failure. Klyvren avoids it by never taking the nonce from the caller. It cannot protect against a system random generator that is broken or that returns the same bytes after a virtual machine is cloned. The threat model lists the operating system random generator as an assumption.
