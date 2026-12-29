#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Run every example: the Rust ones, the command-line ones and the Python ones.
# Each example checks its own result and stops with an error if it is wrong.
#
# Usage: scripts/run_examples.sh PATH_TO_KLYVREN_PROGRAM
#   The Python examples use the `klyvren` package that `python` can import, so
#   install it first (for example `maturin develop` inside a virtual
#   environment that is active).

set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "usage: scripts/run_examples.sh PATH_TO_KLYVREN_PROGRAM" >&2
  exit 2
fi

# The examples call the program as `klyvren`, so make that name resolve to the
# program that was given, whatever the file is called.
tool_folder="$(mktemp -d)"
trap 'rm -rf "$tool_folder"' EXIT
case "$1" in
  *.exe) tool_name="klyvren.exe" ;;
  *) tool_name="klyvren" ;;
esac
cp "$1" "$tool_folder/$tool_name"
chmod +x "$tool_folder/$tool_name"
export PATH="$tool_folder:$PATH"

failed=0
run_example() {
  echo
  echo "=== $1 ==="
  if "${@:2}"; then
    echo "PASS  $1"
  else
    echo "FAIL  $1"
    failed=1
  fi
}

for source_file in crates/klyvren/examples/*.rs; do
  name="$(basename "$source_file" .rs)"
  run_example "rust: $name" cargo run --quiet --locked -p klyvren --example "$name"
done
for script in examples/command_line/*.sh; do
  run_example "command line: $(basename "$script")" bash "$script"
done
for script in examples/python/*.py; do
  run_example "python: $(basename "$script")" python "$script"
done

echo
if [ "$failed" -ne 0 ]; then
  echo "an example failed"
  exit 1
fi
echo "All examples passed."
