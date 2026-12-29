#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Sign a file and check the signature.
#
# Run with: bash examples/command_line/sign_and_verify.sh [FILE]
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
  cp "$given_file" release.tar.gz
else
  head -c "$(( (RANDOM % 5000) + 1 ))" /dev/urandom > release.tar.gz
fi
echo "testing a file of $(wc -c < release.tar.gz | tr -d ' ') bytes"

# The secret key stays private. The public key can be given to anyone.
klyvren generate-signing-key --secret-output secret.key --public-output public.key

klyvren sign --signing-key-file secret.key --input release.tar.gz \
  --output release.sig --context release
klyvren verify --verifying-key-file public.key --signature-file release.sig \
  --input release.tar.gz --context release
echo "signature is valid"

# The same file with one extra byte is refused with exit code 1.
cp release.tar.gz changed.tar.gz
printf 'x' >> changed.tar.gz
if klyvren verify --verifying-key-file public.key --signature-file release.sig \
     --input changed.tar.gz --context release 2> failure.txt; then
  echo "a changed file must not verify" >&2
  exit 1
fi
echo "changed file refused: $(cat failure.txt)"
