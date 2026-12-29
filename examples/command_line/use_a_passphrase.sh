#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Encrypt with a passphrase instead of a key file.
#
# Run with: bash examples/command_line/use_a_passphrase.sh [FILE]
#   Without FILE, the example makes a new file with random contents and a
#   random length every time it runs, and tests that. With FILE, it tests a
#   copy of your file (your file is never changed).
# Needs the `klyvren` program on the PATH (cargo install klyvren-cli).
#
# Without --passphrase-file the program asks for the passphrase on the
# terminal and, when sealing, asks for it twice. This example makes a new
# random passphrase and reads it from a file so that it can run without a
# person at the keyboard.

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
  cp "$given_file" secret.txt
else
  head -c "$(( (RANDOM % 5000) + 1 ))" /dev/urandom > secret.txt
fi
echo "testing a file of $(wc -c < secret.txt | tr -d ' ') bytes"
# A new passphrase each run: 24 random letters and digits.
head -c 2000 /dev/urandom | LC_ALL=C tr -dc 'a-zA-Z0-9' | head -c 24 > passphrase.txt
printf '\n' >> passphrase.txt

# The defaults (64 MiB of memory, 3 passes, 1 lane) suit most programs.
klyvren seal --passphrase --passphrase-file passphrase.txt \
  --input secret.txt --output secret.sealed --context vault
klyvren open --passphrase --passphrase-file passphrase.txt \
  --input secret.sealed --output secret.restored --context vault
cmp secret.txt secret.restored
echo "opened with the same passphrase"

# Raise the settings when sealing; raise the most accepted when opening to match.
klyvren seal --passphrase --passphrase-file passphrase.txt \
  --memory-mib 128 --iterations 4 \
  --input secret.txt --output heavier.sealed --context vault
klyvren open --passphrase --passphrase-file passphrase.txt --max-memory-mib 128 \
  --input heavier.sealed --output heavier.restored --context vault
cmp secret.txt heavier.restored

# A different passphrase is refused.
printf 'not the passphrase\n' > wrong.txt
if klyvren open --passphrase --passphrase-file wrong.txt \
     --input secret.sealed --context vault 2> failure.txt; then
  echo "a wrong passphrase must not open the file" >&2
  exit 1
fi
echo "wrong passphrase refused: $(cat failure.txt)"

# The header is public: see how a file was locked without any secret.
klyvren inspect --input heavier.sealed
