<p align="center">
  <img src="assets/klyvren.png" alt="Klyvren: encrypt, secure, stay private. A small cryptography toolkit that is hard to misuse, for Rust, Python and the command line." width="460">
</p>

<p align="center">
  <a href="https://github.com/UTSAVS26/Klyvren/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/UTSAVS26/Klyvren/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://crates.io/crates/klyvren"><img alt="crates.io" src="https://img.shields.io/crates/v/klyvren?include_prereleases&label=crates.io"></a>
  <a href="https://pypi.org/project/klyvren/"><img alt="PyPI" src="https://img.shields.io/pypi/v/klyvren?include_prereleases&label=PyPI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/UTSAVS26/Klyvren"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/UTSAVS26/Klyvren/badge"></a>
  <img alt="Licence: MIT or Apache-2.0" src="https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue">
  <img alt="Rust 1.98 or newer" src="https://img.shields.io/badge/rust-1.98%2B-orange">
  <img alt="Python 3.9 or newer" src="https://img.shields.io/badge/python-3.9%2B-3776ab">
</p>

> [!WARNING]
> **Klyvren is a release candidate (0.1.0-rc.1). It has had no independent security review and must not be used to protect real secrets.** The interface and the file format are frozen: changes before 1.0.0 must keep existing code and existing sealed files working (see [stability](docs/STABILITY.md)).

Seal data with a key or a passphrase, hash, derive keys, sign and verify, with **one obvious way to do each**. Klyvren invents no cryptography: it combines widely reviewed algorithms behind a small API, and puts its own effort into the parts where real systems fail (nonces, keys, errors, file format).

<p align="center">
  <a href="https://utsavs26.github.io/Klyvren/">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="#use-it">Use it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#why-it-is-hard-to-misuse">Why it is hard to misuse</a> ·
  <a href="#check-it-yourself">Check it yourself</a> ·
  <a href="#documentation">Documentation</a>
</p>

## Install

| For | Command |
|---|---|
| **Command line** | `cargo install klyvren-cli --version 0.1.0-rc.1` (installs the `klyvren` program) |
| **Python** (3.9 or newer) | `pip install klyvren` |
| **Rust** | `cargo add klyvren@0.1.0-rc.1` |

The version is named for the command line and Rust because only pre-releases exist so far. Prebuilt programs for Linux, macOS and Windows, with `SHA256SUMS` and build attestations, are on the [releases page](https://github.com/UTSAVS26/Klyvren/releases). Then run `klyvren self-test`. [docs/INSTALL.md](docs/INSTALL.md) has the details, checks and fixes for common problems.

## See it work

<p align="center">
  <a href="assets/klyvren-demo.mp4"><img src="assets/klyvren-demo.gif" alt="A real session on a .env file: seal it with one command, see that the sealed bytes are unreadable, open it and get the same bytes back, then see that one changed byte is refused with one short error." width="100%"></a>
</p>

<p align="center">A real session: every command runs the real program, and the picture shows what it printed. <a href="assets/klyvren-demo.mp4">Watch it as a video.</a></p>

## Use it

Four jobs cover most uses. [docs/QUICKSTART.md](docs/QUICKSTART.md) walks through all of them in ten minutes, and complete programs that run on every change are in [examples/](examples/) and [crates/klyvren/examples/](crates/klyvren/examples/).

| Job | Command line | Python | Rust |
|---|---|---|---|
| **Encrypt a file** | `seal`, `open` | `seal_with_key`, `open_with_key` | `seal_with_key`, `open_with_key` |
| **Use a passphrase** | `seal --passphrase` | `seal_with_passphrase` | `seal_with_passphrase` |
| **Sign a file** | `generate-signing-key`, `sign` | `generate_signing_key`, `sign` | `SigningKey::generate`, `sign` |
| **Verify a signature** | `verify` | `verify` | `verify` |

The `context` is text you choose that ties a sealed file (or a signature) to its purpose. It is checked but not stored, so a file sealed for one purpose does not open under another. Existing files are never overwritten.

<details open>
<summary><b>Command line</b></summary>

```
klyvren generate-key --output my.key
klyvren seal --key-file my.key --input notes.txt --output notes.sealed --context notes
klyvren open --key-file my.key --input notes.sealed --output notes.restored --context notes

klyvren seal --passphrase --input notes.txt --output notes.sealed     # asks for a passphrase twice
klyvren open --passphrase --input notes.sealed

klyvren generate-signing-key --secret-output secret.key --public-output public.key
klyvren sign --signing-key-file secret.key --input release.tar.gz --output release.sig --context release
klyvren verify --verifying-key-file public.key --signature-file release.sig --input release.tar.gz --context release
```

Also: `klyvren hash` (SHA-256), `klyvren derive-key` (separate keys from one key), `klyvren inspect` (show a sealed file's public header) and `klyvren self-test`.

</details>

<details>
<summary><b>Python</b></summary>

```python
import klyvren

key = klyvren.generate_key()   # keep it safe; anyone with it can open the file
sealed = klyvren.seal_with_key(key, b"attack at dawn", b"orders/1")
assert klyvren.open_with_key(key, sealed, b"orders/1") == b"attack at dawn"

sealed = klyvren.seal_with_passphrase("a long passphrase", b"data", b"notes")
data = klyvren.open_with_passphrase("a long passphrase", sealed, b"notes")

signing_key, public_key = klyvren.generate_signing_key()
signature = klyvren.sign(signing_key, b"the file", b"release")
klyvren.verify(public_key, b"the file", signature, b"release")   # raises KlyvrenError if invalid
```

</details>

<details>
<summary><b>Rust</b></summary>

```rust
use klyvren::{Key, SigningKey, open_with_key, seal_with_key, sign, verify};

let key = Key::generate()?;
let sealed = seal_with_key(&key, b"attack at dawn", b"orders/1")?;
assert_eq!(open_with_key(&key, &sealed, b"orders/1")?, b"attack at dawn");

let sealed = klyvren::seal_with_passphrase(b"a long passphrase", b"data", b"notes")?;
let data = klyvren::open_with_passphrase(b"a long passphrase", &sealed, b"notes")?;

let signing_key = SigningKey::generate()?;
let signature = sign(&signing_key, b"the file", b"release")?;
verify(&signing_key.verifying_key(), b"the file", &signature, b"release")?;
```

</details>

When something fails, [docs/ERRORS.md](docs/ERRORS.md) says what each error means and what to do. [docs/API.md](docs/API.md) lists every operation in all three forms with its defaults.

## How it works

```mermaid
flowchart LR
    A["Your data"] --> S["Seal<br/>XChaCha20-Poly1305<br/>a new random nonce every time"]
    K["Key file<br/>or passphrase (through Argon2id)"] --> S
    C["Context<br/>a label you choose"] --> S
    S --> B["Sealed blob<br/>header, nonce, ciphertext, tag"]
    B --> O["Open"]
    K2["The same key or passphrase"] --> O
    C2["The same context"] --> O
    O -->|"everything matches"| R["Your data, exactly as before"]
    O -->|"anything is wrong"| E["One error that says nothing more"]
```

A sealed file is its header, a random nonce, your data encrypted, and a tag that proves nothing was changed. The header is authenticated too:

<p align="center">
  <img src="assets/blob-layout.svg" alt="The bytes of a sealed file in key mode (49 bytes of overhead) and in passphrase mode (77 bytes of overhead): start marker, version, suite, mode, the Argon2id settings and salt in passphrase mode, a reserved field, the nonce, the encrypted data and the tag." width="100%">
</p>

[docs/FORMAT.md](docs/FORMAT.md) gives every byte. Every algorithm is an existing, widely reviewed one, used as published. There is one choice per job, and nothing is negotiated.

| Job | Algorithm | Notes |
|---|---|---|
| Encrypt and authenticate | XChaCha20-Poly1305 | 256-bit key, random 192-bit nonce |
| Passphrase to key | Argon2id | 64 MiB, 3 passes by default; weaker settings in a file are refused |
| Derive keys | HKDF-SHA-256 | labelled sub-keys from one parent key |
| Hash | SHA-256 | |
| Signatures | Ed25519 | strict verification, bound to a context |
| Randomness | the operating system | fails closed |

A quantum computer running Grover's algorithm roughly halves the strength of a symmetric key, so a 256-bit key keeps about 128 bits of security; the hashing and key derivation keep a similar margin. **Ed25519 signatures are not quantum-resistant** (Shor's algorithm breaks them). A hybrid suite that also uses post-quantum algorithms is planned; the file format already reserves room for it.

### What it is for, and what it is not for

| Suits | Does not suit |
|---|---|
| Encrypting a file, a backup or a configuration secret at rest, with a key file or a passphrase | Data larger than 4 GiB, or data that does not fit in memory |
| Protecting a value an application stores (a token, a database field, a queued message), with the `context` naming its purpose | Sending data between two parties who share no secret (there is no key exchange) |
| Deriving several separate keys from one key | Changing a file in place |
| Hashing data, and signing and verifying a file or message, such as a release | A machine an attacker controls, or keys that must live in a hardware token or a key management service |

The limits are in [docs/LIMITS.md](docs/LIMITS.md), and [docs/ROADMAP.md](docs/ROADMAP.md) lists what 1.0.0 will and will not contain.

> [!IMPORTANT]
> **If a key or passphrase is lost, nothing can recover it.** A sealed blob opens only with the exact key or passphrase and context it was sealed with. Klyvren keeps no copy, has no reset and no back door, and the author cannot help. Keep a backup of every key file in a place separate from the data it protects, and write the context down if it is not obvious.

## Why it is hard to misuse

<p align="center">
  <img src="assets/features.svg" alt="Six cards: no nonce to get wrong, one error always, three ways with one format, check it yourself, files are written safely, no panics and no unsafe." width="100%">
</p>

The details:

| | |
|---|---|
| **No nonce argument** | Every seal draws a fresh random nonce. You cannot pass one in. |
| **Authenticated header** | A blob cannot be downgraded to another mode or algorithm set. |
| **One error** | A wrong key, a wrong context and tampered data all give the same message and exit code, so failures reveal nothing. |
| **Weak or absurd settings are refused** | A tampered passphrase header cannot lower the password-hashing cost, and a blob cannot make you spend more than 256 MiB of memory, 10 iterations or 4 lanes unless you raise the limit yourself. |
| **Typed passphrases match everywhere** | The command line and Python normalise text passphrases to Unicode NFKC, so the same passphrase typed on another system still opens the file. |
| **Files are written safely** | The command line never overwrites a file, writes each file completely or not at all, and makes decrypted output readable only by its owner. |
| **Keys stay quiet** | Keys are wiped when dropped and never printed or logged. Rust's `Debug` shows `Key(..)`. |
| **No panics on bad input** | Library code may not use `unwrap`, `expect`, `panic`, unchecked indexing or unchecked arithmetic. The compiler and CI enforce it. |
| **No `unsafe`** | None in the Rust libraries. The Python binding crate allows only what PyO3's macros generate. |

Python cannot wipe secrets from memory; the [threat model](docs/THREAT_MODEL.md) says this and the other limits.

## Check it yourself

You do not have to trust the authors.

- `klyvren self-test` (or `klyvren.self_test()` in Python) checks your build against published test vectors, and prints the vector file's SHA-256.
- `python tools/verify_vectors.py` re-checks the same vectors with different software (libsodium and Python's standard library), sharing no code with Klyvren.
- Every release file has a build attestation and is listed in `SHA256SUMS`. `scripts/verify_release.sh VERSION` installs a release from crates.io and PyPI and checks all of it.
- CI runs on Linux, macOS and Windows, with CodeQL, dependency review, fuzzing, mutation testing and an [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/UTSAVS26/Klyvren).

## Documentation

The same pages are on the [website](https://utsavs26.github.io/Klyvren/), with search and a sealing demo.

| Use it | Understand it | Trust it | Work on it |
|---|---|---|---|
| [Install](docs/INSTALL.md) | [Architecture](docs/ARCHITECTURE.md) (diagrams) | [Threat model](docs/THREAT_MODEL.md) | [CONTRIBUTING](CONTRIBUTING.md) |
| [Quick start](docs/QUICKSTART.md) | [File format](docs/FORMAT.md) (the exact bytes) | [Verify it yourself](docs/VERIFY.md) | [Development](docs/DEVELOPMENT.md) (build, test, layout) |
| [API](docs/API.md) | [Limits and defaults](docs/LIMITS.md) | [Reviewer's guide](docs/REVIEW_GUIDE.md) | [Releases](https://github.com/UTSAVS26/Klyvren/releases) |
| [Errors](docs/ERRORS.md) | [Key lifecycle](docs/KEY_LIFECYCLE.md) | [Security policy](SECURITY.md) | [Performance](docs/PERFORMANCE.md) |
| [Migrating between versions](docs/MIGRATION.md) | [Compatibility](docs/COMPATIBILITY.md) and [stability](docs/STABILITY.md) | [Roadmap to 1.0.0](docs/ROADMAP.md) | [Changelog](CHANGELOG.md) |

Not sure Klyvren is the right tool? [Klyvren compared with other tools](docs/COMPARISON.md) says where age, GnuPG and libsodium are the better choice.

### Which versions are supported

Until 1.0.0, two things get fixes: the newest published pre-release and the `main` branch. A fix lands on `main` first and is released as a new pre-release. A yanked version or an older pre-release gets no fixes; move to the newest pre-release.

## Contributing, security and licence

- **Contributing:** read [CONTRIBUTING.md](CONTRIBUTING.md). In short: no new cryptographic primitives, one change per pull request with tests, library code may not panic, and everything must pass `scripts/check.sh` ([how to run it](docs/DEVELOPMENT.md)). Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Questions and ideas:** use [Discussions](https://github.com/UTSAVS26/Klyvren/discussions). Issues are for bugs and planned work.
- **Security:** do not report vulnerabilities in public issues or discussions. Use the private channel in [SECURITY.md](SECURITY.md), which also lists response-time targets and scope.
- **Licence:** free and open source. Use it under the **MIT** licence ([LICENSE-MIT](LICENSE-MIT)) or the **Apache-2.0** licence ([LICENSE-APACHE](LICENSE-APACHE)), whichever suits you. Contributions are accepted under the same terms.

Copyright (c) 2026 The Klyvren contributors.
