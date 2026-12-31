# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). From 0.1.0-rc.1 the public interface and the file format are frozen (see [the stability promise](docs/STABILITY.md)); the versions before it changed both.

## [Unreleased]

### Changed

- **The release job that publishes to crates.io no longer compiles anything.** A new job, `package-crates`, runs `cargo package` (which compiles the build scripts and macros of every dependency) with no environment, no write permission and no sign-in token. The `publish-crates` job, the only one that can ask for the token, runs `cargo publish --no-verify` and builds nothing.
- **`scripts/verify_release.sh` counts a failing self-test as a failure.** A pipeline hid the exit status of the self-test before, so a failing one was recorded as a pass; an empty hash no longer counts as a match either. The script also runs no downloaded code until every check that needs none has passed: it first compares the published crate, the attestations, `SHA256SUMS` and the PyPI file list, and only then installs the attested wheel (pip accepts only that exact hash and never builds a source archive), runs `cargo install` and runs the release program.
- **`scripts/verify_release.sh` passes on Windows.** It removes the carriage return that Windows programs add to their output, and it waits (up to ten minutes) for PyPI to serve the new release instead of failing while the index catches up. It passes all ten checks for 0.1.0-rc.1.

### Project

- `docs/PUBLISHING.md` is removed. The steps of a release are at the top of `.github/workflows/release.yml`, and the one-time setup of the trusted publishers and environments is written next to the jobs that use them.
- **A "Real uses" guide** (`docs/guides/real-uses.md`, also on the website) shows six jobs with commands: sealing a `.env` file, a passphrase backup, a value stored by an application, signing a release, one key for each purpose, and checking a download.
- **A comparison page** (`docs/COMPARISON.md`, also on the website) says when to use Klyvren and when age, GnuPG, libsodium or a TLS library is the better choice. Wide tables on the website now fit without scrolling sideways.
- **A website**, built from `site/` and the Markdown files in `docs/` by `tools/build_site.py` (Python standard library only) and published to GitHub Pages by `.github/workflows/site.yml`. It has a landing page with a small sealing illustration and the demo video, and documentation pages for Install, Seal and open a file, and Use a passphrase, with code in the command line, Python and Rust, one search box and a dark and a light theme. A pull request that changes the site builds it and checks every link.
- A short reply is posted when someone outside the project opens an issue or a pull request (`.github/workflows/welcome.yml` and the two `welcome-pull-request-*.yml` files; pull requests use two steps because GitHub blocks `pull_request_target` on public repositories). Bots such as Dependabot, and the owner, members and collaborators, get none.

## [0.1.0-rc.1] - 2026-12-30

The public interface and the file format are frozen from this version: changes before 1.0.0 must keep existing code and existing sealed files working (see `docs/STABILITY.md`, section 5). There are no code changes since 0.1.0-beta.1.

### Changed

- **The semantic-version check is a blocking check.** `cargo-semver-checks` compares every pull request with the newest published version and fails on a breaking change.
- **The Python package is classified as Beta** (`Development Status :: 4 - Beta`), no longer Alpha.

### Testing

- **Fuzzing runs on GitHub on its own.** Pull requests that change the parsers fuzz for 5 minutes, `main` for 20 minutes, release branches (`release/**`) for 15 minutes, and the 1st and 15th of each month for 50 minutes, with a table in the run summary and an issue if a target crashes. What the fuzzer learned is kept between runs.
- A 50-minute run of all four fuzz targets (about 2.2 billion inputs in total) found no crash.

### Project

- The README shows the new Klyvren logo (`assets/klyvren.png`), which replaces the old banner, and a 19-second demo of the real program (`assets/klyvren-demo.gif` and `assets/klyvren-demo.mp4`). `tools/demo_video/` makes it again from the program itself.
- GitHub Discussions is on for questions and ideas. The issue chooser, the README and `SECURITY.md` point to it, and say that security problems never go in a public issue or discussion.

## [0.1.0-beta.1] - 2026-12-29

The public interface is settled before the 1.0 freeze: argument order, typed Python keys, command-line errors and the exported surface were corrected after an outside-style review of the cryptography, the interfaces and the release process. The file format is unchanged; the test vectors gain more cases (207 checks).

### Changed (breaking, before the 1.0 freeze)

- Rust `sign` and `verify` now take the data first and the context last, like every other function and like Python and the command line: `sign(&key, message, context)` and `verify(&key, message, &signature, context)`.
- Python keys are objects: `generate_key()` returns a `Key`, `generate_signing_key()` returns a `SigningKey` and a `VerifyingKey`, and `derive_key` always returns a `Key`. Raw 32 bytes are still accepted as input. Passing the wrong kind of key is a `TypeError`.
- Python accepts `bytearray` wherever it accepts `bytes`; a number out of range or text with a lone surrogate is a `ValueError` (never `OverflowError` or `UnicodeEncodeError`); `KlyvrenError` reports the module `klyvren`.
- Sealing with an empty passphrase is refused (`InvalidArgument`, `ValueError`, exit code 2). Opening an old blob sealed that way still works.
- The command line prints `klyvren: invalid argument (...)` with exit code 2 for a value the library refuses, instead of `operation failed`; `--passphrase-file` no longer needs `--passphrase`; `seal` refuses to write binary data to a terminal; a passphrase prompt with no terminal fails at once; `hash` has `--check`.
- The modules inside `klyvren-core` are private, `klyvren::constants` is no longer exported, and `SelfTestReport` and `SelfTestFailure` are `#[non_exhaustive]`.

### Added

- `normalise_passphrase` (Unicode NFKC for typed passphrases), and `parse_header`, `Header` and `PasswordParams` from the `klyvren` crate.
- Python classes `SigningKey` and `VerifyingKey`.

### Fixed

- Sealing checks the plaintext size and the passphrase before running Argon2.
- `derive_key` wipes its temporary copy of the derived key.
- Release: the crates.io token is no longer present while dependencies build, maturin, the build image and `cargo-cyclonedx` are pinned, `verify_release.sh` checks the signer workflow, the tag, the `SHA256SUMS` list and the PyPI files, a published release is never rewritten, and a missing changelog section stops the release.

### Release and documentation

- **Releases carry one provenance file**, `klyvren-VERSION.intoto.jsonl`, with the signed build attestation of every file of the release. `gh attestation verify FILE --bundle klyvren-VERSION.intoto.jsonl --repo UTSAVS26/Klyvren` checks a file against it without asking GitHub for the attestation, and `scripts/verify_release.sh` does this for every file. It is first made with 0.1.0-beta.1; 0.1.0-alpha.3 has none.
- `docs/API.md` now documents `--passphrase-file` (for `seal` and `open`) and Python's `KlyvrenError`; a check of every command and option against the documents found nothing else missing.
- New: `docs/DEVELOPMENT.md` (build, test and repository layout, moved out of the README).

## [0.1.0-alpha.3] - 2026-12-29

Security and correctness fixes, cryptographic assurance (adversarial tests, fuzzing, written reviews), a settled API and command line, production-grade tests, documentation with runnable examples, and a safer release process. The issues are in the 0.1.0-alpha.3 milestone on GitHub. The file format is unchanged.

### Security
- **Python returns plaintext more carefully.** `open_with_key` and `open_with_passphrase` wipe the Rust copy of the decrypted data once it has been copied into the Python `bytes` object. Python `bytes` themselves cannot be wiped; the documentation says so.
- **Large inputs no longer block other Python threads.** `sha256`, `derive_key`, `sign` and `verify` release the interpreter lock, as sealing and opening already did.
- **The command-line tool reads only what it needs.** `inspect` reads the first 64 bytes of a file instead of the whole file, so inspecting a very large sealed file is instant. `--max-input-mib` sets the most that `seal`, `open`, `sign` and `verify` will read into memory (default 4096).

### Changed (may affect code that uses the Rust crates)
- **`klyvren-format` can no longer build an invalid header or blob.** `PasswordParams::new` checks the Argon2 limits and the fields are private (use `memory_kib()`, `iterations()`, `lanes()` and `salt()`). `build_blob` returns a `Result` and refuses a ciphertext shorter than the tag. The public `check_limits` function is removed.
- The modules inside each crate are grouped into folders by job. The names exported from the crate roots, and `klyvren_core::constants` and `klyvren_format::constants`, are unchanged; paths such as `klyvren_core::key::Key` are no longer public, so use `klyvren_core::Key`.

### Added
- **Every Argon2 setting can be chosen and limited.** The command-line `seal` takes `--memory-mib`, `--iterations` and `--lanes`; `open` takes `--max-iterations` and `--max-lanes` next to `--max-memory-mib`. Python `open_with_passphrase` takes `max_iterations` and `max_lanes`.
- `klyvren_format::parse_header` reads and checks only the header and nonce at the front of a blob.
- An interoperability check (`tools/check_interoperability.py`, run on Linux, macOS and Windows in continuous integration) that seals with the command line and opens with Python, and the reverse.
- Tests for failure cases: truncated, damaged and wrong-key input, a missing or read-only output folder and an oversized input leave no output behind.
- A manual fuzz run can choose how many seconds to fuzz each target.

### Fixed
- The weekly fuzz workflow failed to build because the fuzz tool defaulted to a target where the address sanitizer does not work. It now builds for the standard Linux target.
- Dependabot now also watches the fuzz project's dependencies, and the release version check fails if `fuzz/Cargo.lock` names a different Klyvren version.

### Cryptographic assurance (issue #9)
- The format specification now matches the code on every point checked: algorithms, layout, sealing and opening steps, limits, key derivation and signature input, errors and key files. It also describes `parse_header`, says that the Argon2 limits apply when sealing, and that every open failure, including a refusal under the open policy, gives the same single error.
- New adversarial tests: a blob cut short at every length, unknown version, suite and mode, a wrong start marker, a non-zero reserved field, Argon2 settings at and just outside each limit, the other mode, and an over-limit blob failing like a wrong passphrase.
- New tests for randomness: 10,000 seals never repeat a nonce, and sealing fails if the random source fails. Documentation tests show that no exported function accepts a nonce.
- A fourth fuzz target (`parse_header`), and `fuzz/regressions/`: hostile inputs that are replayed through the parsers and both open functions on every test run.
- New documents: `docs/ARCHITECTURE.md` (diagrams), `docs/KEY_LIFECYCLE.md`, `docs/LIMITS.md` (every limit and default in one table) and `docs/REVIEW_GUIDE.md` (for outside reviewers).
- The threat model now lists two things it does not claim: key commitment, and the timing of refusals. Each claim's "Checked by" entry names real tests.
- `SECURITY.md` states which versions are supported and a disclosure timeline of at most 90 days.

### API, command line and compatibility promises (issue #10)
- **Settings can be extended without breaking code.** `Error`, `PassphraseCost` and `OpenPolicy` are `#[non_exhaustive]`. Build settings with `PassphraseCost::new()` and `OpenPolicy::new()` plus the `with_` methods (`with_memory_kib`, `with_iterations`, `with_lanes`, `with_max_memory_kib`, `with_max_iterations`, `with_max_lanes`); a struct literal no longer compiles outside the crate, and a `match` on `Error` needs a catch-all arm. The fields can still be read.
- **Python `seal_with_passphrase` takes `memory_mib` instead of `memory_kib`**, in mebibytes like the command-line `--memory-mib` and Python's own `max_memory_mib`. Code that passed `memory_kib` must pass `memory_mib` (a value in kibibytes divided by 1024).
- A test shows that a failed `open` prints neither the passphrase nor the data.
- New documents: `docs/API.md` (the same operations in Rust, Python and the command line, defaults, exit codes, what is printed on failure), `docs/COMPATIBILITY.md`, `docs/STABILITY.md` (what is promised from 1.0.0 and how something is retired) and `docs/ROADMAP.md` (what 1.0.0 contains and does not, with the release gates).
- The README says what Klyvren is for and what it is not for, and what happens when a key or passphrase is lost; the threat model lists a lost key as a non-goal.

### Production-grade testing (issue #11)
- **Real-world files.** New command-line tests seal and open an empty file, a one-byte file, a file with every byte value, and files whose names have spaces, accents, Japanese, Cyrillic or emoji; a context in Cyrillic must match exactly. A 100 MiB round trip runs as a slow test (`cargo test --workspace --release -- --ignored`) in its own `slow tests` job in continuous integration.
- **Concurrency.** Eight threads seal and open with one shared key and with passphrases, and no nonce repeats. Eight programs sealing to one output path at the same moment leave exactly one whole file, and the others are refused with exit code 3 and leave nothing behind.
- **Speed and memory** are recorded in `docs/PERFORMANCE.md`, with `tools/measure_performance.py` to repeat the measurement.
- **The source package is installed and tested.** The `sdist` job now also installs the source package into a clean virtual environment and runs the Python tests from outside the source tree.
- **`scripts/verify_release.sh VERSION`** installs a published release from crates.io and PyPI in clean temporary folders, runs `self-test`, compares the vectors hash with the published file, checks the build attestation of every release program and that the software bills of materials are valid, and runs the program for the current system. It was run against 0.1.0-alpha.2 and passes.

### Documentation, quick start and examples (issue #12)
- New documents: `docs/INSTALL.md` (all three forms, checks and fixes), `docs/QUICKSTART.md` (ten minutes), `docs/ERRORS.md` (what each error and exit code means and what a program should do) and `docs/MIGRATION.md` (alpha.1 to alpha.2 to alpha.3).
- **Runnable examples**, each run in continuous integration (and by `scripts/check.sh`) with `scripts/run_examples.sh`: Rust (`crates/klyvren/examples/`), Python (`examples/python/`) and the command line (`examples/command_line/`). Every example makes a new file with random contents and a random length each time it runs, and tests that; give it a file name to test your own file instead.
- Every public Rust item is documented (`missing_docs` is denied in all library crates), and a Python test now fails if any public name has no documentation.

### Supply chain, release automation and scans (issue #13)
- **A release is harder to get wrong.** The release workflow stops at the start if the release's GitHub milestone still has open issues. The PyPI upload waits for the crates.io upload, so a release cannot end up on PyPI alone, and it can be run again safely. The workflow ends by making a draft GitHub release with the programs, wheels, source archive, software bills of materials, a `SHA256SUMS` file and notes that list the issues closed in the milestone; a maintainer reads it and publishes it.
- **Software bills of materials and `SHA256SUMS` now have build attestations**, and `scripts/verify_release.sh` checks them and the sums.
- **Automatic scans:** CodeQL (Rust, Python and GitHub Actions), dependency review on pull requests, OpenSSF Scorecard, `actionlint` and `zizmor` on the workflow files, `cargo-semver-checks` (informational until the API freeze), a coverage report and weekly mutation testing of the format and core crates. None is a required check yet.
- Three small findings in the existing workflows were fixed (values from earlier steps are now passed through environment variables instead of being written into shell commands).

## [0.1.0-alpha.2] - 2026-12-23

A security-hardening release that follows an outside review of alpha.1. alpha.1 is yanked with this release, so new installs get the fixes. The file format is unchanged: blobs sealed by alpha.1 still open (see the passphrase note below).

### Security
- **Opening passphrase blobs is bounded.** The Argon2 settings in a blob run before the blob can be checked, so a hostile blob could demand up to 1 GiB of memory and 100 passes. Opening now refuses anything above an `OpenPolicy` (default 256 MiB, 10 passes, 4 lanes) before any work is done. `open_with_passphrase_and_policy`, `--max-memory-mib` and `max_memory_mib` choose another limit.
- **Opening refuses ciphertext longer than 2^32 - 1 bytes**, the same limit sealing already had.
- **`klyvren open` writes decrypted files readable by their owner only** (Unix) and wipes the plaintext buffer afterwards.
- **Key material is wiped more thoroughly:** the `zeroize` feature is on for the cipher and Argon2 crates, and the cipher no longer makes a stray copy of the key.
- **Release process:** the release workflow now checks that the tag is signed, on `main`, has passing CI and matches the package versions, tests every wheel and program before publishing, and waits for admin approval before uploading to PyPI and crates.io.

### Changed (may affect existing data)
- **The command-line tool and the Python package normalise text passphrases to Unicode NFKC.** A blob sealed with alpha.1 using a passphrase with non-ASCII characters that are not already in NFKC form will no longer open with the command-line tool or a Python `str`. Open it from Python by passing the passphrase as `bytes` (used exactly), or with the Rust library, then seal it again. ASCII passphrases are not affected. The Rust library and the file format are unchanged.
- `open_with_passphrase` now applies the default open policy. Blobs sealed with settings above 256 MiB, 10 passes or 4 lanes need `open_with_passphrase_and_policy`.
- The `klyvren` crate exports a named list of items instead of everything from `klyvren-core`.

### Added
- Python: a `Key` class whose bytes stay in Rust memory; optional `memory_kib`, `iterations` and `lanes` when sealing with a passphrase; the interpreter lock is released during long operations.
- Streaming SHA-256 (`sha256_reader`); `klyvren hash` no longer loads the whole file.
- The command-line tool writes files all or nothing, never follows a symbolic link at the output path, and refuses inputs above about 4 GiB.
- Property tests, fuzz targets (run weekly in CI), benchmarks (`cargo bench -p klyvren-core`), and Python tests on versions 3.9 to 3.13.
- A software bill of materials is produced for each release.

## [0.1.0-alpha.1] - 2026-12-22

First pre-release. Experimental and not independently audited. Published to crates.io (`klyvren`, `klyvren-core`, `klyvren-format`, `klyvren-cli`) and PyPI (`klyvren`).

### Added
- Sealing with a 32-byte key and with a passphrase (XChaCha20-Poly1305, Argon2id), with an authenticated header and caller-supplied context.
- SHA-256, labelled key derivation (HKDF-SHA-256) and Ed25519 signatures bound to a context.
- Rust crates `klyvren`, `klyvren-core`, `klyvren-format` and `klyvren-cli` (the `klyvren` program), and the Python package `klyvren`.
- Published test vectors, a built-in self-test, and an independent Python checker (`tools/verify_vectors.py`).
- Format specification, threat model and verification guide in `docs/`.

### Known limitations
- No independent security review yet. Do not use it to protect real secrets.
- Ed25519 signatures are not resistant to quantum computers. A hybrid suite is planned; the file format reserves room for it.
- Python cannot wipe keys from memory.
- No forward secrecy, no rollback protection, and no independent constant-time claim (see `docs/THREAT_MODEL.md`).
