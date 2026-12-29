# Install

Klyvren comes in three forms: a Rust library, a Python package and a command-line program. They read and write the same files, so you can seal with one and open with another. Install the one you need, then run the self-test to check it.

## 1. What you need

| For | You need |
|---|---|
| Rust library | Rust 1.98 or newer (install it from <https://rustup.rs>) |
| Python package | Python 3.9 or newer, and `pip`. Wheels are published for Linux, macOS and Windows, so no Rust is needed. |
| Command-line program, from crates.io | Rust 1.98 or newer |
| Command-line program, prebuilt | Nothing. Download it from the GitHub release page. |

On Windows, building Rust programs needs the Microsoft C++ build tools; `rustup-init` offers to install them.

While only pre-releases exist (`0.1.0-alpha.N`), some tools skip pre-releases unless you ask for one. The commands below say so where it matters. Once a stable version exists, plain commands pick it.

## 2. Rust library

```
cargo add klyvren
```

If your cargo does not pick a pre-release, name the version:

```
cargo add klyvren@0.1.0-alpha.3
```

Then, in your code:

```rust
use klyvren::{Key, open_with_key, seal_with_key};
```

The `klyvren` crate is the one to depend on. `klyvren-core` holds the cryptography and `klyvren-format` only reads and writes bytes; use them directly only if you need the byte-level format.

## 3. Python package

```
pip install klyvren
```

While only pre-releases exist, plain `pip install klyvren` installs the pre-release. Once a stable version exists, ask for a pre-release with `pip install --pre klyvren`. Use a virtual environment if you do not want it in your system Python:

```
python -m venv .venv
source .venv/bin/activate        # on Windows: .venv\Scripts\activate
pip install klyvren
```

Then, in your code:

```python
import klyvren
```

## 4. Command-line program

**From crates.io** (needs Rust):

```
cargo install klyvren-cli --version 0.1.0-alpha.3
```

The version is needed while only pre-releases exist. This installs a program called `klyvren` into `~/.cargo/bin` (on Windows, `%USERPROFILE%\.cargo\bin`), which is on your path if you installed Rust with `rustup`.

**Prebuilt** (no Rust needed): download the file for your system from the [releases page](https://github.com/UTSAVS26/Klyvren/releases): `klyvren-linux-x86_64`, `klyvren-macos-arm64` or `klyvren-windows-x86_64.exe`. Check that GitHub built it from this repository's source, then make it runnable:

```
gh attestation verify klyvren-linux-x86_64 --repo UTSAVS26/Klyvren
chmod +x klyvren-linux-x86_64
mv klyvren-linux-x86_64 ~/.local/bin/klyvren
```

**From source:**

```
git clone https://github.com/UTSAVS26/Klyvren.git
cd Klyvren
cargo install --path crates/klyvren-cli --locked
```

## 5. Check the install

Each form can test itself against the published test vectors. A pass means this build computes exactly what the specification says.

| Form | Command | Expected |
|---|---|---|
| Command line | `klyvren self-test` | `self-test passed: 207 checks` and a `vectors sha256:` line |
| Python | `python -c "import klyvren; print(klyvren.self_test())"` | `(207, '<the same hash>')` |
| Rust | `cargo run -p klyvren --example seal_and_open` from a clone | `sealed with a key: N bytes`, `opened: identical`, then the same two lines for a passphrase |

The vectors hash is the same in every form and every version that shares the same vector file. `scripts/verify_release.sh VERSION` in the repository checks a published release in all forms at once, including the build attestations.

## 6. Update and remove

| Form | Update | Remove |
|---|---|---|
| Rust | change the version in `Cargo.toml`, then `cargo update -p klyvren` | `cargo remove klyvren` |
| Python | `pip install --upgrade klyvren` | `pip uninstall klyvren` |
| Command line | run `cargo install` again with the new version, or download the new file | `cargo uninstall klyvren-cli`, or delete the file |

Sealed files made by an older version open with a newer one, within the promises in [COMPATIBILITY.md](COMPATIBILITY.md). Moving between pre-releases may need changes to your code: see [MIGRATION.md](MIGRATION.md).

## 7. If an install fails

| Problem | Likely cause and fix |
|---|---|
| `cargo install` says no matching version | Add `--version 0.1.0-alpha.3` (a pre-release must be named). |
| `pip install klyvren` finds no version | Your Python is older than 3.9, or your platform has no wheel. Use Python 3.9 or newer, or install the command-line program instead. |
| `error: linker 'link.exe' not found` on Windows | Install the Microsoft C++ build tools. |
| `klyvren: command not found` | The folder the program was installed in is not on your path. Add `~/.cargo/bin` to `PATH`. |
| `self-test` fails | Do not use that build. Install again from a source you trust, and report it as described in [SECURITY.md](../SECURITY.md). |
