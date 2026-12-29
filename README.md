# Klyvren

**A small cryptography toolkit that is hard to misuse. For Rust, Python and the command line.**

Seal data with a key or a passphrase, hash, derive keys, sign and verify, with one obvious way to do each. Klyvren invents no cryptography: it combines widely reviewed algorithms behind a small API, and puts its own effort into the parts where real systems fail (nonces, keys, errors, file format).

> **Klyvren has had no independent security review and must not be used to protect real secrets.** APIs and file formats may change without notice.

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/UTSAVS26/Klyvren/badge)](https://scorecard.dev/viewer/?uri=github.com/UTSAVS26/Klyvren)

## Contents

- [Install](#install)
- [What you can do](#what-you-can-do)
- [What it is for](#what-it-is-for)
- [If a key or passphrase is lost](#if-a-key-or-passphrase-is-lost)
- [Which versions are supported](#which-versions-are-supported)
- [What it uses](#what-it-uses)
- [Check it yourself](#check-it-yourself)
- [Why it is hard to misuse](#why-it-is-hard-to-misuse)
- [Build and test locally](#build-and-test-locally)
- [Repository layout](#repository-layout)
- [Contributing](#contributing)
- [Security](#security)
- [Licence](#licence)

## Install

| For | Command |
|---|---|
| Command line | `cargo install klyvren-cli --version 0.1.0-alpha.2` (installs the `klyvren` program; the version is needed while only pre-releases exist). Prebuilt programs for Linux, macOS and Windows are on the [releases page](https://github.com/UTSAVS26/Klyvren/releases). |
| Python (3.9+) | `pip install klyvren` |
| Rust | `cargo add klyvren` |

Then run `klyvren self-test`. [docs/INSTALL.md](docs/INSTALL.md) has the details, checks and fixes for common problems.

## What you can do

Four jobs cover most uses. Each is shown on the command line, in Python and in Rust, and [docs/QUICKSTART.md](docs/QUICKSTART.md) walks through all of them in ten minutes. Complete programs that run on every change are in [examples/](examples/) and [crates/klyvren/examples/](crates/klyvren/examples/).

The `context` is text you choose that ties a locked file (or a signature) to its purpose. It is checked but not stored, so a file locked for one purpose does not open under another. Existing files are never overwritten.

### Encrypt a file

```
klyvren generate-key --output my.key
klyvren seal --key-file my.key --input notes.txt --output notes.sealed --context notes
klyvren open --key-file my.key --input notes.sealed --output notes.restored --context notes
```

```python
import klyvren

key = klyvren.generate_key()   # keep it safe; anyone with it can open the file
sealed = klyvren.seal_with_key(key, b"attack at dawn", b"orders/1")
assert klyvren.open_with_key(key, sealed, b"orders/1") == b"attack at dawn"
```

```rust
use klyvren::{Key, open_with_key, seal_with_key};

let key = Key::generate()?;
let sealed = seal_with_key(&key, b"attack at dawn", b"orders/1")?;
assert_eq!(open_with_key(&key, &sealed, b"orders/1")?, b"attack at dawn");
```

### Use a passphrase instead of a key file

```
klyvren seal --passphrase --input notes.txt --output notes.sealed   # asks for a passphrase twice
klyvren open --passphrase --input notes.sealed
```

```python
sealed = klyvren.seal_with_passphrase("a long passphrase", b"data", b"notes")
data = klyvren.open_with_passphrase("a long passphrase", sealed, b"notes")
```

```rust
let sealed = klyvren::seal_with_passphrase(b"a long passphrase", b"data", b"notes")?;
let data = klyvren::open_with_passphrase(b"a long passphrase", &sealed, b"notes")?;
```

### Sign a file

```
klyvren generate-signing-key --secret-output secret.key --public-output public.key
klyvren sign --signing-key-file secret.key --input release.tar.gz --output release.sig --context release
```

```python
signing_key, public_key = klyvren.generate_signing_key()
signature = klyvren.sign(signing_key, b"the file", b"release")
```

```rust
let signing_key = klyvren::SigningKey::generate()?;
let signature = klyvren::sign(&signing_key, b"release", b"the file")?;
```

### Verify a signature

```
klyvren verify --verifying-key-file public.key --signature-file release.sig --input release.tar.gz --context release
```

```python
klyvren.verify(public_key, b"the file", signature, b"release")   # raises KlyvrenError if invalid
```

```rust
klyvren::verify(&signing_key.verifying_key(), b"release", b"the file", &signature)?;
```

Also: `klyvren hash` (SHA-256), `klyvren derive-key` (separate keys from one key), `klyvren inspect` (show a locked file's public header) and `klyvren self-test`. When something fails, [docs/ERRORS.md](docs/ERRORS.md) says what each error means and what to do. [docs/API.md](docs/API.md) lists every operation in all three forms with its defaults.

## What it is for

Klyvren suits these jobs, within the limits in [docs/LIMITS.md](docs/LIMITS.md):

- Encrypting a file, a backup or a configuration secret at rest, with a key file or a passphrase.
- Protecting a value an application stores (a token, a database field, a message queued for later), with the `context` naming its purpose.
- Deriving several separate keys from one key.
- Hashing data, and signing and verifying a file or message, such as a release.

It is not made for these jobs: encrypting data larger than 4 GiB or data that does not fit in memory, sending data between two parties who share no secret (there is no key exchange), changing a file in place, protecting a machine that an attacker controls, or anything that needs a key kept in a hardware token or a key management service. [docs/ROADMAP.md](docs/ROADMAP.md) lists what 1.0.0 will and will not contain.

## If a key or passphrase is lost

Nothing can recover it. A sealed blob opens only with the exact key or passphrase and context it was sealed with. Klyvren keeps no copy, has no reset and no back door, and the author cannot help. Keep a backup of every key file in a place separate from the data it protects, and write the context down if it is not obvious. Passphrases are never stored anywhere.

## Which versions are supported

Until 1.0.0, two things get fixes: the newest published pre-release and the `main` branch. A fix lands on `main` first and is released as a new pre-release. A yanked version or an older pre-release gets no fixes; move to the newest pre-release. Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.

## What it uses

Every algorithm is an existing, widely reviewed one, used as published. There is one choice per job, and nothing is negotiated.

| Job | Algorithm | Notes |
|---|---|---|
| Encrypt and authenticate | XChaCha20-Poly1305 | 256-bit key, random 192-bit nonce |
| Passphrase to key | Argon2id | 64 MiB, 3 passes by default; weaker settings in a file are refused |
| Derive keys | HKDF-SHA-256 | labelled sub-keys from one parent key |
| Hash | SHA-256 | |
| Signatures | Ed25519 | strict verification, bound to a context |
| Randomness | the operating system | fails closed |

A quantum computer running Grover's algorithm roughly halves the strength of a symmetric key, so a 256-bit key keeps about 128 bits of security; the hashing and key derivation keep a similar margin. **Ed25519 signatures are not quantum-resistant** (Shor's algorithm breaks them). A hybrid suite that also uses post-quantum algorithms is planned; the file format already reserves room for it.

## Check it yourself

You do not have to trust the authors.

- `klyvren self-test` (or `klyvren.self_test()` in Python) checks your build against published test vectors, and prints the vector file's SHA-256.
- `python tools/verify_vectors.py` re-checks the same vectors with different software (libsodium and Python's standard library), sharing no code with Klyvren.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) shows the parts and the data flow as diagrams. [docs/FORMAT.md](docs/FORMAT.md) gives the exact bytes and algorithms. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) says what is claimed and what is not. [docs/VERIFY.md](docs/VERIFY.md) walks through all of it. [docs/LIMITS.md](docs/LIMITS.md) lists every limit and default, [docs/KEY_LIFECYCLE.md](docs/KEY_LIFECYCLE.md) follows keys from creation to destruction, and [docs/REVIEW_GUIDE.md](docs/REVIEW_GUIDE.md) is the starting point for a reviewer. [docs/API.md](docs/API.md) shows the same operations in Rust, Python and the command line, with the defaults and exit codes. [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md), [docs/STABILITY.md](docs/STABILITY.md) and [docs/MIGRATION.md](docs/MIGRATION.md) say what keeps working across versions and what to change between pre-releases, and [docs/ROADMAP.md](docs/ROADMAP.md) says what 1.0.0 will contain.

## Why it is hard to misuse

- **No nonce argument.** Every seal draws a fresh random nonce. You cannot pass one in.
- **The header is authenticated.** A blob cannot be downgraded to another mode or algorithm set.
- **One error.** A wrong key, a wrong context and tampered data all give the same message and exit code, so failures reveal nothing.
- **Weak or absurd settings are refused.** A tampered passphrase header cannot lower the password-hashing cost, and a blob cannot make you spend more than 256 MiB of memory, 10 iterations or 4 lanes unless you raise the limit yourself (`--max-memory-mib`, `--max-iterations` and `--max-lanes` on the command line, `max_memory_mib`, `max_iterations` and `max_lanes` in Python, `OpenPolicy` in Rust). When sealing with a passphrase, `--memory-mib`, `--iterations` and `--lanes` (Python: `memory_mib`, `iterations`, `lanes`) set the cost.
- **Typed passphrases match everywhere.** The command-line tool and the Python package normalise text passphrases to Unicode NFKC, so the same passphrase typed on another system still opens the file. The Rust library uses the bytes exactly as given.
- **Files are written safely.** The command-line tool never overwrites a file, writes each file completely or not at all, and makes decrypted output readable only by its owner.
- **Keys stay quiet.** Keys are wiped when dropped and never printed or logged. Rust's `Debug` shows `Key(..)`.
- **No panics on bad input.** Library code may not use `unwrap`, `expect`, `panic`, unchecked indexing or unchecked arithmetic. The compiler and CI enforce it.
- **No `unsafe`** in the Rust libraries. The Python binding crate allows only what PyO3's macros generate.

Python cannot wipe secrets from memory; see the threat model for this and other limits.

## Build and test locally

You need **Rust** (installed through <https://rustup.rs>; the exact toolchain is pinned in [rust-toolchain.toml](rust-toolchain.toml), minimum supported version 1.98).

```
git clone https://github.com/UTSAVS26/Klyvren.git
cd Klyvren
cargo build --workspace
cargo test --workspace
```

On Windows, use PowerShell or Git Bash. Rust needs the Microsoft C++ build tools to link programs; `rustup-init` offers to install them.

One command runs the CI checks on your machine (the Rust ones always, the Python ones when Python is installed):

```
scripts/check.sh
```

| Check | What it verifies |
|---|---|
| fmt | formatting |
| clippy | lints; no `unwrap`, `expect`, `panic`, indexing or unchecked arithmetic in library code |
| test | unit tests, doc examples and command-line tests |
| docs | documentation builds without warnings |
| msrv | builds on the minimum Rust version |
| deny | licences, banned crates, sources |
| audit | known vulnerabilities in dependencies |
| package | the crates can be published |
| vectors | the test vectors match the independent Python reference |
| python | the Python package builds and its tests pass |
| interoperability | the command line and Python read each other's files |
| examples | every example in `examples/` and `crates/klyvren/examples/` runs and passes its own checks |

The script skips `msrv`, `deny`, `audit`, `vectors` or `python` and prints the install command if the tool is missing. CI also runs the Python tests on Python 3.9 to 3.13. For the Python checks, install `pynacl`, `maturin` and `pytest` with pip. For the Rust ones:

```
rustup toolchain install 1.98 --profile minimal
cargo install cargo-deny cargo-audit --locked
```

Tests that take long (sealing and opening a 100 MiB file) are skipped by `cargo test` and run in CI as the `slow tests` job. To run them yourself, build in release mode so they finish in seconds:

```
cargo test --workspace --release -- --ignored
```

After a release is published, `scripts/verify_release.sh VERSION` installs it from crates.io and PyPI in clean temporary folders, runs `self-test`, checks that every release program has a valid build attestation and that the published vectors match. [docs/PERFORMANCE.md](docs/PERFORMANCE.md) records speed and memory use.

Python package (from `crates/klyvren-python`):

```
pip install maturin pytest
maturin develop --release
pytest tests
```

## Repository layout

```
crates/
  klyvren-format/   byte format: limits, errors (no crypto)
    src/header/       the header and the Argon2 parameters in it
    src/blob/         splitting and building blobs, authenticated data
  klyvren-core/     hashing, signing, randomness, self-test, vectors
    src/keys/         the key type and key derivation
    src/sealing/      the cipher and sealing with a key or a passphrase
  klyvren/          the crate to depend on (re-exports klyvren-core)
  klyvren-cli/      the `klyvren` command-line program
    src/commands/     one file per command
    src/files/        reading and writing files, key files, passphrase input
  klyvren-python/   Python package (PyO3 + maturin)
    src/functions/    the Python functions: sealing, signing, hashing
docs/               INSTALL.md, QUICKSTART.md, ERRORS.md, MIGRATION.md, ARCHITECTURE.md, API.md, FORMAT.md, THREAT_MODEL.md, LIMITS.md, KEY_LIFECYCLE.md, COMPATIBILITY.md, STABILITY.md, ROADMAP.md, PERFORMANCE.md, REVIEW_GUIDE.md, VERIFY.md, PUBLISHING.md
examples/           runnable Python and command-line examples (Rust ones are in crates/klyvren/examples)
tools/              independent reference implementation and vector scripts
scripts/check.sh    run every CI check locally
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). In short: no new cryptographic primitives, one change per pull request with tests, library code may not panic, and everything must pass `scripts/check.sh`. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Do not report vulnerabilities in public issues. Use the private channel described in [SECURITY.md](SECURITY.md), which also lists response-time targets and scope.

## Licence

Klyvren is free and open source. You may use it under the **MIT** licence ([LICENSE-MIT](LICENSE-MIT)) or the **Apache-2.0** licence ([LICENSE-APACHE](LICENSE-APACHE)), whichever suits you. Contributions are accepted under the same terms.

Copyright (c) 2026 The Klyvren contributors.
