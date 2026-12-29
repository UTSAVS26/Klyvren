#!/usr/bin/env bash
# Run the checks that CI runs, locally. Usage: scripts/check.sh
# The Rust checks always run. "vectors" needs Python with PyNaCl, and "python"
# needs Python with maturin and pytest; each is skipped, with a message, if its
# tools are missing. CI additionally tests several Python versions.
# Works on Linux, macOS, and Windows (Git Bash).
set -u
cd "$(dirname "$0")/.."

# Use project-local tools if they were installed with --root .tools
export PATH="$PWD/.tools/bin:$HOME/.cargo/bin:$PATH"

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not found. Install Rust from https://rustup.rs and open a new terminal." >&2
  exit 2
fi

failed=()
skipped=()

run() {
  local name="$1"; shift
  echo
  echo "=== $name ==="
  if "$@"; then echo "PASS  $name"; else echo "FAIL  $name"; failed+=("$name"); fi
}

run "fmt"    cargo fmt --all --check
run "clippy" cargo clippy --workspace --all-targets --locked -- -D warnings
run "test"   cargo test --workspace --all-targets --locked
run "docs"   env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"
if rustup toolchain list 2>/dev/null | grep -q "^${msrv}"; then
  run "msrv ($msrv)" cargo "+${msrv}" check --workspace --all-targets --locked
else
  echo; echo "=== msrv ($msrv) ==="
  echo "SKIP  install with: rustup toolchain install ${msrv} --profile minimal"
  skipped+=("msrv")
fi

if command -v cargo-deny >/dev/null 2>&1; then
  run "deny" cargo deny check
else
  echo; echo "=== deny ==="
  echo "SKIP  install with: cargo install cargo-deny --locked --root .tools"
  skipped+=("deny")
fi

if command -v cargo-audit >/dev/null 2>&1; then
  run "audit" cargo audit --deny warnings
else
  echo; echo "=== audit ==="
  echo "SKIP  install with: cargo install cargo-audit --locked --root .tools"
  skipped+=("audit")
fi

run "package" cargo publish --workspace --dry-run --locked --allow-dirty

if command -v python >/dev/null 2>&1 && python -c "import nacl" >/dev/null 2>&1; then
  run "vectors" bash -c 'python tools/generate_vectors.py && git diff --exit-code -- crates/klyvren-core/vectors/vectors.json && python tools/verify_vectors.py'
else
  echo; echo "=== vectors ==="
  echo "SKIP  install with: pip install pynacl==1.6.2"
  skipped+=("vectors")
fi

python_tests() {
  local venv=".venv-check"
  python -m venv "$venv" || return 1
  if [ -d "$venv/Scripts" ]; then source "$venv/Scripts/activate"; else source "$venv/bin/activate"; fi
  pip install --quiet --require-hashes -r tools/requirements-ci.txt || return 1
  (cd crates/klyvren-python && maturin develop --release && pytest tests)
}
if command -v python >/dev/null 2>&1; then
  run "python" python_tests
else
  echo; echo "=== python ==="
  echo "SKIP  install Python 3.9 or newer"
  skipped+=("python")
fi

interoperability_check() {
  local virtual_environment=".venv-check"
  if [ -d "$virtual_environment/Scripts" ]; then source "$virtual_environment/Scripts/activate"; else source "$virtual_environment/bin/activate"; fi
  cargo build --release -p klyvren-cli --locked || return 1
  local command_line_tool="target/release/klyvren"
  [ -f "$command_line_tool.exe" ] && command_line_tool="$command_line_tool.exe"
  python -I tools/check_interoperability.py "$command_line_tool"
}
if [ -d ".venv-check" ] && [[ " ${failed[*]-} " != *" python "* ]]; then
  run "interoperability" interoperability_check
else
  echo; echo "=== interoperability ==="
  echo "SKIP  needs the python step (it installs the package)"
  skipped+=("interoperability")
fi

examples_check() {
  local virtual_environment=".venv-check"
  if [ -d "$virtual_environment/Scripts" ]; then source "$virtual_environment/Scripts/activate"; else source "$virtual_environment/bin/activate"; fi
  local command_line_tool="target/release/klyvren"
  [ -f "$command_line_tool.exe" ] && command_line_tool="$command_line_tool.exe"
  bash scripts/run_examples.sh "$command_line_tool"
}
if [ -d ".venv-check" ] && [[ " ${failed[*]-} " != *" python "* ]] && [[ " ${failed[*]-} " != *" interoperability "* ]]; then
  run "examples" examples_check
else
  echo; echo "=== examples ==="
  echo "SKIP  needs the python and interoperability steps (they install the package and build the program)"
  skipped+=("examples")
fi

echo
echo "================ summary ================"
[ ${#skipped[@]} -gt 0 ] && echo "skipped: ${skipped[*]}"
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "All run checks passed."
