#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Check a published Klyvren release the way a new user would get it.
#
# Usage: scripts/verify_release.sh VERSION
#   VERSION is the Rust form, for example 0.1.0-alpha.3 or 1.0.0.
#
# It works in new temporary folders and removes them at the end. It runs in two
# parts, and the second part runs only if every check of the first part passed:
#
#   Part 1, nothing downloaded is run:
#     1. The vectors: the SHA-256 of the file inside the published klyvren-core
#        crate.
#     2. GitHub: every file of the release (programs, wheels, source archive,
#        software bills of materials and SHA256SUMS) has a valid build
#        attestation from this repository, SHA256SUMS lists and matches the
#        files, and every software bill of materials is a CycloneDX file.
#     3. PyPI: the files PyPI serves are exactly the attested wheels and source
#        archive (same names, same SHA-256).
#
#   Part 2, code is installed and run:
#     4. PyPI: the attested wheel is installed into a clean virtual environment
#        (pip is told to accept only that exact file) and klyvren.self_test()
#        runs.
#     5. crates.io: klyvren-cli is installed and `klyvren self-test` runs. This
#        compiles the crate and every dependency, so it runs code from the
#        registry; that is why it comes after the checks above.
#     6. The release program for this system runs `self-test`, and every program
#        prints the same vectors hash as the published file.
#
# Needs: bash, curl, tar, python (python3 or python), cargo, gh (signed in with `gh auth login`)
# and sha256sum (or shasum on macOS). Exit code 0 means every check passed.

set -u
# A pipeline fails if any command in it fails, not only the last one.
set -o pipefail

REPOSITORY="UTSAVS26/Klyvren"
CRATE_DOWNLOAD_ADDRESS="https://static.crates.io/crates"
# Only files built by this workflow, from the tag of the version, are accepted.
SIGNER_WORKFLOW="$REPOSITORY/.github/workflows/release.yml"

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/verify_release.sh VERSION   (for example 0.1.0-alpha.3)" >&2
  exit 2
fi
version="$1"
if ! echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$'; then
  echo "VERSION must look like 1.0.0 or 0.1.0-alpha.3, not '$version'" >&2
  exit 2
fi

# The Python form of the version: 0.1.0-alpha.3 becomes 0.1.0a3.
python_version="$(echo "$version" | sed -E 's/-alpha\./a/; s/-beta\./b/; s/-rc\./rc/')"

# Windows has `python` and no working `python3` (only a Store shortcut that
# prints an error), so use the first one that really runs.
if python3 -c 'pass' >/dev/null 2>&1; then
  python_command="python3"
else
  python_command="python"
fi

for needed_program in curl tar "$python_command" cargo gh; do
  if ! command -v "$needed_program" >/dev/null 2>&1; then
    echo "missing program: $needed_program" >&2
    exit 2
  fi
done

if command -v sha256sum >/dev/null 2>&1; then
  hash_file() { sha256sum "$1" | cut -d' ' -f1; }
  sha256_check_command() { sha256sum --check --quiet "$1"; }
else
  hash_file() { shasum -a 256 "$1" | cut -d' ' -f1; }
  sha256_check_command() { shasum -a 256 --check --quiet "$1"; }
fi

temporary_folder="$(mktemp -d)"
trap 'rm -rf "$temporary_folder"' EXIT

failed=()
passed=()
skipped=()

record() {
  # record NAME STATUS: STATUS is 0 for a pass.
  if [ "$2" -eq 0 ]; then
    passed+=("$1")
    echo "PASS  $1"
  else
    failed+=("$1")
    echo "FAIL  $1"
  fi
}

skip() {
  # skip NAME: a check that was not run, listed in the summary.
  skipped+=("$1")
  echo "SKIP  $1"
}

# Programs on Windows end their lines with a carriage return as well as a newline,
# and the shell keeps it. Every text read from such a program goes through this.
without_carriage_returns() {
  tr -d '\r'
}

# How long to wait for the PyPI index, which can show a new release a few minutes
# after the upload: this many tries, this many seconds apart.
PYPI_RETRY_COUNT=30
PYPI_RETRY_SECONDS=20

# The vectors hash printed by a self-test, from its output.
vectors_hash_from() {
  grep -Eo '[0-9a-f]{64}' | head -n 1
}

# Run a self-test command and keep its own exit status: the output is in
# `self_test_output` (without carriage returns) and the function succeeds only
# if the command succeeded.
self_test_output=""
run_self_test() {
  local raw status
  raw="$("$@" 2>&1)"
  status=$?
  self_test_output="$(printf '%s\n' "$raw" | without_carriage_returns)"
  return "$status"
}

echo "Verifying Klyvren $version (Python $python_version) in $temporary_folder"

# Part 1 ---------------------------------------------------------------------------
# Nothing that is downloaded here is run.

# 1. The vectors ---------------------------------------------------------------
echo
echo "=== vectors: the file inside the published crate ==="
crate_file="$temporary_folder/klyvren-core.crate"
expected_hash=""
if curl --fail --silent --show-error --location -o "$crate_file" \
     "$CRATE_DOWNLOAD_ADDRESS/klyvren-core/klyvren-core-$version.crate" \
   && tar -xzf "$crate_file" -C "$temporary_folder" "klyvren-core-$version/vectors/vectors.json"; then
  expected_hash="$(hash_file "$temporary_folder/klyvren-core-$version/vectors/vectors.json" | without_carriage_returns)"
fi
if echo "$expected_hash" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "published vectors.json: $expected_hash"
  record "published crate and vectors file" 0
else
  echo "could not read the vectors file of the published klyvren-core $version"
  expected_hash=""
  record "published crate and vectors file" 1
fi

# 2. GitHub release and attestations ---------------------------------------------
echo
echo "=== GitHub: attestations, checksums and software bills of materials ==="
release_folder="$temporary_folder/release"
mkdir -p "$release_folder"
release_downloaded=1
if gh release download "v$version" --repo "$REPOSITORY" --dir "$release_folder" >/dev/null 2>&1 \
   && [ -n "$(ls -A "$release_folder")" ]; then
  release_downloaded=0
fi
record "release files downloaded" "$release_downloaded"

attested_python_files=""
if [ "$release_downloaded" -eq 0 ]; then
  attestations_ok=0
  sbom_ok=0
  for release_file in "$release_folder"/*; do
    case "$release_file" in
      *.intoto.jsonl)
        # The provenance file holds the attestations; it is checked below.
        continue
        ;;
      *.cdx.json)
        if "$python_command" -c 'import json, sys; assert json.load(open(sys.argv[1]))["bomFormat"] == "CycloneDX"' "$release_file" 2>/dev/null; then
          echo "software bill of materials: $(basename "$release_file")"
        else
          echo "NOT a CycloneDX file: $(basename "$release_file")"
          sbom_ok=1
        fi
        ;;
    esac
    if gh attestation verify "$release_file" --repo "$REPOSITORY" \
         --signer-workflow "$SIGNER_WORKFLOW" --source-ref "refs/tags/v$version" >"$temporary_folder/attestation.log" 2>&1; then
      echo "attested: $(basename "$release_file")"
    else
      echo "NOT attested: $(basename "$release_file")"
      tail -n 5 "$temporary_folder/attestation.log"
      attestations_ok=1
    fi
  done
  record "release files have valid attestations" "$attestations_ok"
  record "software bills of materials are valid" "$sbom_ok"

  # Releases from 0.1.0-beta.1 on carry one provenance file with the attestation
  # of every file. Check every file against it without asking GitHub for the
  # attestation. Earlier releases have none.
  provenance_file="$release_folder/klyvren-$version.intoto.jsonl"
  if [ -f "$provenance_file" ]; then
    provenance_ok=0
    for release_file in "$release_folder"/*; do
      case "$release_file" in *.intoto.jsonl) continue ;; esac
      if ! gh attestation verify "$release_file" --bundle "$provenance_file" --repo "$REPOSITORY" \
           --signer-workflow "$SIGNER_WORKFLOW" --source-ref "refs/tags/v$version" >"$temporary_folder/provenance.log" 2>&1; then
        echo "NOT in the provenance file: $(basename "$release_file")"
        tail -n 5 "$temporary_folder/provenance.log"
        provenance_ok=1
      fi
    done
    record "provenance file verifies every release file" "$provenance_ok"
  else
    echo "this release has no provenance file (releases before 0.1.0-beta.1 have none)"
  fi

  # SHA256SUMS lists exactly the other files of the release (not itself, and not
  # the provenance file, which is made after it) and every hash matches.
  if [ -f "$release_folder/SHA256SUMS" ]; then
    listed_files="$(sed -E 's/^[0-9a-f]{64} [ *]//' "$release_folder/SHA256SUMS" | LC_ALL=C sort)"
    present_files="$(cd "$release_folder" && for present_file in *; do
        case "$present_file" in SHA256SUMS | *.intoto.jsonl) continue ;; esac
        echo "$present_file"
      done | LC_ALL=C sort)"
    if [ "$listed_files" != "$present_files" ]; then
      echo "SHA256SUMS does not list exactly the other release files"
      diff <(echo "$listed_files") <(echo "$present_files") || true
      record "SHA256SUMS lists exactly the release files" 1
    else
      record "SHA256SUMS lists exactly the release files" 0
    fi
    if (cd "$release_folder" && sha256_check_command SHA256SUMS); then
      record "SHA256SUMS matches the release files" 0
    else
      record "SHA256SUMS matches the release files" 1
    fi
  else
    echo "the release has no SHA256SUMS file"
    record "SHA256SUMS matches the release files" 1
  fi

  # 3. PyPI ----------------------------------------------------------------------
  # The crates.io upload has no attestation. The PyPI files are compared with the
  # attested files of the release instead: same names, same SHA-256.
  echo
  echo "=== PyPI: the files served are the attested files ==="
  pypi_compare_ok=0
  attested_python_files="$(cd "$release_folder" && for python_file in *.whl *.tar.gz; do
      [ -f "$python_file" ] && echo "$(hash_file "$python_file")  $python_file"
    done | without_carriage_returns | LC_ALL=C sort)"
  pypi_files=""
  pypi_listed=1
  for _try in $(seq 1 "$PYPI_RETRY_COUNT"); do
    if curl --fail --silent --show-error --location -o "$temporary_folder/pypi.json" \
         "https://pypi.org/pypi/klyvren/$python_version/json"; then
      pypi_listed=0
      pypi_files="$("$python_command" -c 'import json, sys; [print(item["digests"]["sha256"] + "  " + item["filename"]) for item in json.load(open(sys.argv[1]))["urls"]]' "$temporary_folder/pypi.json" | without_carriage_returns | LC_ALL=C sort)"
      # The index may list the files one after another: wait until all are there.
      [ -n "$pypi_files" ] && [ "$pypi_files" = "$attested_python_files" ] && break
    fi
    echo "PyPI does not list every file of klyvren $python_version yet (try $_try of $PYPI_RETRY_COUNT), waiting"
    sleep "$PYPI_RETRY_SECONDS"
  done
  if [ "$pypi_listed" -ne 0 ]; then
    echo "could not read the file list of klyvren $python_version from PyPI"
    pypi_compare_ok=1
  elif [ -n "$attested_python_files" ] && [ "$pypi_files" = "$attested_python_files" ]; then
    echo "PyPI files are the attested files:"
    echo "$pypi_files"
  else
    echo "PyPI files differ from the attested release files, or the release has none"
    diff <(echo "$pypi_files") <(echo "$attested_python_files") || true
    pypi_compare_ok=1
  fi
  record "PyPI files are the attested release files" "$pypi_compare_ok"
fi

# Part 2 ---------------------------------------------------------------------------
# Code is installed and run only if everything above passed.
echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "A check of part 1 failed, so nothing from PyPI, crates.io or the release is installed or run."
  skip "PyPI install and self-test"
  skip "crates.io install and self-test"
  skip "release program runs and matches the vectors"
  skip "vectors hash"
else
  # 4. PyPI ----------------------------------------------------------------------
  echo "=== PyPI: install the attested wheel into a clean environment and run self_test ==="
  pypi_hash=""
  "$python_command" -m venv "$temporary_folder/environment"
  if [ -d "$temporary_folder/environment/Scripts" ]; then
    environment_python="$temporary_folder/environment/Scripts/python"
  else
    environment_python="$temporary_folder/environment/bin/python"
  fi
  # pip may install only a wheel (never build a source archive) and only a file
  # whose SHA-256 is one of the attested wheels.
  requirements_file="$temporary_folder/requirements.txt"
  {
    printf 'klyvren==%s' "$python_version"
    echo "$attested_python_files" | while read -r wheel_hash wheel_name; do
      case "$wheel_name" in *.whl) printf ' \\\n  --hash=sha256:%s' "$wheel_hash" ;; esac
    done
    echo
  } >"$requirements_file"
  if "$environment_python" -m pip install --quiet --no-cache-dir --no-deps --only-binary :all: --require-hashes \
       -r "$requirements_file" >"$temporary_folder/pip.log" 2>&1 \
     && run_self_test "$environment_python" -c 'import klyvren; checks, digest = klyvren.self_test(); print(f"self-test passed: {checks} checks"); print(f"vectors sha256: {digest}")'; then
    echo "$self_test_output"
    pypi_hash="$(echo "$self_test_output" | vectors_hash_from)"
    record "PyPI install and self-test" 0
  else
    tail -n 15 "$temporary_folder/pip.log"
    echo "$self_test_output"
    record "PyPI install and self-test" 1
  fi

  # 5. crates.io -----------------------------------------------------------------
  echo
  echo "=== crates.io: install klyvren-cli (compiles registry code) and run self-test ==="
  cratesio_hash=""
  if cargo install klyvren-cli --version "$version" --locked --root "$temporary_folder/cargo" >"$temporary_folder/cargo.log" 2>&1 \
     && run_self_test "$temporary_folder/cargo/bin/klyvren" self-test; then
    echo "$self_test_output"
    cratesio_hash="$(echo "$self_test_output" | vectors_hash_from)"
    record "crates.io install and self-test" 0
  else
    tail -n 15 "$temporary_folder/cargo.log"
    echo "$self_test_output"
    record "crates.io install and self-test" 1
  fi

  # 6. The release program for this system ---------------------------------------
  echo
  echo "=== release program for this system ==="
  release_hash=""
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) program_name="klyvren-linux-x86_64" ;;
    Darwin-arm64) program_name="klyvren-macos-arm64" ;;
    MINGW*|MSYS*|CYGWIN*) program_name="klyvren-windows-x86_64.exe" ;;
    *) program_name="" ;;
  esac
  if [ -n "$program_name" ] && [ -f "$release_folder/$program_name" ]; then
    chmod +x "$release_folder/$program_name"
    if run_self_test "$release_folder/$program_name" self-test; then
      echo "$self_test_output"
      release_hash="$(echo "$self_test_output" | vectors_hash_from)"
      record "release program runs" 0
    else
      echo "$self_test_output"
      record "release program runs" 1
    fi
  else
    skip "release program for this system ($(uname -s) $(uname -m)): none is built for it"
  fi

  # The published file and every self-test that ran print the same, non-empty hash.
  echo
  echo "=== vectors: the published file matches what every self-test prints ==="
  echo "published vectors.json: ${expected_hash:-missing}"
  echo "PyPI self-test:         ${pypi_hash:-missing}"
  echo "crates.io self-test:    ${cratesio_hash:-missing}"
  echo "release program:        ${release_hash:-not run}"
  vectors_ok=1
  if [ -n "$expected_hash" ] && [ "$expected_hash" = "$pypi_hash" ] && [ "$expected_hash" = "$cratesio_hash" ] \
     && { [ -z "$program_name" ] || [ ! -f "$release_folder/$program_name" ] || [ "$expected_hash" = "$release_hash" ]; }; then
    vectors_ok=0
  fi
  record "vectors hash" "$vectors_ok"
fi

# Summary ------------------------------------------------------------------------
echo
echo "================ summary ================"
echo "passed: ${#passed[@]}"
if [ "${#skipped[@]}" -gt 0 ]; then
  echo "not run:"
  printf '  %s\n' "${skipped[@]}"
fi
if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "Release $version verified."
