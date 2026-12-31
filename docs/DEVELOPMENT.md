# Development

How to build Klyvren, run every check on your machine, and find your way around the repository. To contribute, read [CONTRIBUTING.md](../CONTRIBUTING.md) first.

## Build and test locally

You need **Rust** (installed through <https://rustup.rs>; the exact toolchain is pinned in [rust-toolchain.toml](../rust-toolchain.toml), minimum supported version 1.98).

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

The script skips `msrv`, `deny`, `audit`, `vectors` or `python` and prints the install command if the tool is missing. CI also runs the Python tests on Python 3.9 to 3.13. For the Python checks, install `pynacl==1.6.2` and the pinned test tools (`pip install --require-hashes -r tools/requirements-ci.txt`). For the Rust ones:

```
rustup toolchain install 1.98 --profile minimal
cargo install cargo-deny cargo-audit --locked
```

Tests that take long (sealing and opening a 100 MiB file) are skipped by `cargo test` and run in CI as the `slow tests` job. To run them yourself, build in release mode so they finish in seconds:

```
cargo test --workspace --release -- --ignored
```

Python package (from `crates/klyvren-python`):

```
pip install --require-hashes -r ../../tools/requirements-ci.txt
maturin develop --release
pytest tests
```

After a release is published, `scripts/verify_release.sh VERSION` installs it from crates.io and PyPI in clean temporary folders, runs `self-test`, checks that every release file has a valid build attestation and that the published vectors match. [PERFORMANCE.md](PERFORMANCE.md) records speed and memory use. The steps of a release are written at the top of `.github/workflows/release.yml`.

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
docs/               the guides, the specification and the threat model (see the README)
assets/             the pictures used in the README (SVG files, drawn by hand)
examples/           runnable Python and command-line examples (Rust ones are in crates/klyvren/examples)
fuzz/               fuzz targets and the hostile inputs replayed on every test run
tools/              independent reference implementation, vector scripts, pinned Python tools
scripts/            check.sh (every CI check), run_examples.sh, verify_release.sh and release helpers
.github/workflows/  CI, release, security scans and fuzzing
```

## The website

The website is built from `site/` (styles, script, pictures) and from the Markdown files in `docs/`. The build uses only the Python standard library. `site/content.json` lists the pages with their section, label and order, the words on the landing page, and the documents kept off the site (`not_on_site`). A new document in `docs/` appears on its own, in a section called More, with its first heading as the title; add it to `content.json` to choose its section and place.

```
python tools/build_site.py --check    # builds in a temporary folder and checks every link
python tools/build_site.py            # writes site-build/ (ignored by git)
cd site-build && python -m http.server 8000
```

Then open <http://127.0.0.1:8000/>. In a guide, three fenced blocks in a row tagged `cli`, `python` and `rust` become one block with tabs. `site.yml` builds every pull request that touches the site, and publishes to GitHub Pages from `main`; the repository setting Pages > Source must be "GitHub Actions".
