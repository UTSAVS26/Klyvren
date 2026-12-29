#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Encrypt a file with a key, then decrypt it again.
#
# Run with: bash examples/command_line/encrypt_a_file.sh [FILE]
#   Without FILE, the example makes a new file with random contents and a
#   random length every time it runs, and tests that. With FILE, it tests a
#   copy of your file (your file is never changed).
# Needs the `klyvren` program on the PATH (cargo install klyvren-cli).

set -eu

# A file given on the command line is found before the example moves to its own folder.
given_file=""
if [ "$#" -ge 1 ]; then
  given_file="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
fi

folder="$(mktemp -d)"
trap 'rm -rf "$folder"' EXIT
cd "$folder"

if [ -n "$given_file" ]; then
  cp "$given_file" notes.txt
else
  head -c "$(( (RANDOM % 5000) + 1 ))" /dev/urandom > notes.txt
fi
echo "testing a file of $(wc -c < notes.txt | tr -d ' ') bytes"

# Make a key once and keep it safe. Anyone with this key can open the file.
klyvren generate-key --output my.key

# The context says what the data is for. It is not stored in the file, so the
# same text must be given again to open it. Existing files are never overwritten.
klyvren seal --key-file my.key --input notes.txt --output notes.sealed --context notes

klyvren open --key-file my.key --input notes.sealed --output notes.restored --context notes
cmp notes.txt notes.restored
echo "the restored file is identical"

# A wrong context fails with exit code 1 and the single message "operation failed".
if klyvren open --key-file my.key --input notes.sealed --context other 2> failure.txt; then
  echo "a wrong context must not open the file" >&2
  exit 1
fi
echo "wrong context refused: $(cat failure.txt)"
