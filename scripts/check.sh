#!/usr/bin/env bash
# Run every check that CI runs, locally. Usage: scripts/check.sh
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

echo
echo "================ summary ================"
[ ${#skipped[@]} -gt 0 ] && echo "skipped: ${skipped[*]}"
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "All run checks passed."
