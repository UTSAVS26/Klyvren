#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Check a published Klyvren release the way a new user would get it.
#
# Usage: scripts/verify_release.sh VERSION
#   VERSION is the Rust form, for example 0.1.0-alpha.3 or 1.0.0.
#
# It works in new temporary folders and removes them at the end. It checks:
#   1. crates.io: installs klyvren-cli and runs `klyvren self-test`.
#   2. PyPI: installs klyvren into a clean virtual environment and runs
#      klyvren.self_test().
#   3. The vectors: the file inside the published klyvren-core crate has the
#      same SHA-256 as both self-tests print.
#   4. GitHub: every file of the release (programs, wheels, source archive,
#      software bills of materials and SHA256SUMS) has a valid build attestation
#      from this repository, SHA256SUMS matches the files, every software bill of
#      materials is a CycloneDX file, and the program for this system runs and
#      prints the same vectors hash.
#
# Needs: bash, curl, tar, python (python3 or python), cargo, gh (signed in with `gh auth login`)
# and sha256sum (or shasum on macOS). Exit code 0 means every check passed.

set -u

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

echo "Verifying Klyvren $version (Python $python_version) in $temporary_folder"

# 1. crates.io ---------------------------------------------------------------
echo
echo "=== crates.io: install klyvren-cli and run self-test ==="
cratesio_hash=""
if cargo install klyvren-cli --version "$version" --locked --root "$temporary_folder/cargo" >"$temporary_folder/cargo.log" 2>&1 \
   && output="$("$temporary_folder/cargo/bin/klyvren" self-test 2>&1 | without_carriage_returns)"; then
  echo "$output"
  cratesio_hash="$(echo "$output" | vectors_hash_from)"
  record "crates.io install and self-test" 0
else
  tail -n 15 "$temporary_folder/cargo.log"
  record "crates.io install and self-test" 1
fi

# 2. PyPI ----------------------------------------------------------------------
echo
echo "=== PyPI: install klyvren into a clean environment and run self_test ==="
pypi_hash=""
"$python_command" -m venv "$temporary_folder/environment"
if [ -d "$temporary_folder/environment/Scripts" ]; then
  environment_python="$temporary_folder/environment/Scripts/python"
else
  environment_python="$temporary_folder/environment/bin/python"
fi
pip_installed=1
for _try in $(seq 1 "$PYPI_RETRY_COUNT"); do
  if "$environment_python" -m pip install --quiet --no-cache-dir "klyvren==$python_version" >"$temporary_folder/pip.log" 2>&1; then
    pip_installed=0
    break
  fi
  echo "PyPI does not serve klyvren $python_version yet (try $_try of $PYPI_RETRY_COUNT), waiting"
  sleep "$PYPI_RETRY_SECONDS"
done
if [ "$pip_installed" -eq 0 ] \
   && output="$("$environment_python" -c 'import klyvren; checks, digest = klyvren.self_test(); print(f"self-test passed: {checks} checks"); print(f"vectors sha256: {digest}")' 2>&1 | without_carriage_returns)"; then
  echo "$output"
  pypi_hash="$(echo "$output" | vectors_hash_from)"
  record "PyPI install and self-test" 0
else
  tail -n 15 "$temporary_folder/pip.log"
  record "PyPI install and self-test" 1
fi

# 3. The vectors ---------------------------------------------------------------
echo
echo "=== vectors: the published file matches what both self-tests print ==="
crate_file="$temporary_folder/klyvren-core.crate"
expected_hash=""
if curl --fail --silent --show-error --location -o "$crate_file" \
     "$CRATE_DOWNLOAD_ADDRESS/klyvren-core/klyvren-core-$version.crate" \
   && tar -xzf "$crate_file" -C "$temporary_folder" "klyvren-core-$version/vectors/vectors.json"; then
  expected_hash="$(hash_file "$temporary_folder/klyvren-core-$version/vectors/vectors.json" | without_carriage_returns)"
  echo "published vectors.json: $expected_hash"
  echo "crates.io self-test:    ${cratesio_hash:-missing}"
  echo "PyPI self-test:         ${pypi_hash:-missing}"
  if [ "$expected_hash" = "$cratesio_hash" ] && [ "$expected_hash" = "$pypi_hash" ]; then
    record "vectors hash" 0
  else
    record "vectors hash" 1
  fi
else
  record "vectors hash" 1
fi

# 4. GitHub release and attestations ---------------------------------------------
echo
echo "=== GitHub: attestations and the program for this system ==="
release_folder="$temporary_folder/release"
mkdir -p "$release_folder"
if gh release download "v$version" --repo "$REPOSITORY" --dir "$release_folder" >/dev/null 2>&1 \
   && [ -n "$(ls -A "$release_folder")" ]; then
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

  # The crates.io upload has no attestation. The PyPI files are compared with the
  # attested files of the release instead: same names, same SHA-256.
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
      [ "$pypi_files" = "$attested_python_files" ] && break
    fi
    echo "PyPI does not list every file of klyvren $python_version yet (try $_try of $PYPI_RETRY_COUNT), waiting"
    sleep "$PYPI_RETRY_SECONDS"
  done
  if [ "$pypi_listed" -ne 0 ]; then
    echo "could not read the file list of klyvren $python_version from PyPI"
    pypi_compare_ok=1
  elif [ -n "$pypi_files" ] && [ "$pypi_files" = "$attested_python_files" ]; then
    echo "PyPI files are the attested files:"
    echo "$pypi_files"
  else
    echo "PyPI files differ from the attested release files"
    diff <(echo "$pypi_files") <(echo "$attested_python_files") || true
    pypi_compare_ok=1
  fi
  record "PyPI files are the attested release files" "$pypi_compare_ok"
  record "software bills of materials are valid" "$sbom_ok"

  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) program_name="klyvren-linux-x86_64" ;;
    Darwin-arm64) program_name="klyvren-macos-arm64" ;;
    MINGW*|MSYS*|CYGWIN*) program_name="klyvren-windows-x86_64.exe" ;;
    *) program_name="" ;;
  esac
  if [ -n "$program_name" ] && [ -f "$release_folder/$program_name" ]; then
    chmod +x "$release_folder/$program_name"
    if output="$("$release_folder/$program_name" self-test 2>&1)" \
       && [ "$(echo "$output" | vectors_hash_from)" = "$expected_hash" ]; then
      echo "$output"
      record "release program runs and matches the vectors" 0
    else
      echo "$output"
      record "release program runs and matches the vectors" 1
    fi
  else
    echo "no release program is built for this system ($(uname -s) $(uname -m)); skipped"
  fi
else
  echo "could not download the files of release v$version from GitHub"
  record "release files downloaded" 1
fi

# Summary ------------------------------------------------------------------------
echo
echo "================ summary ================"
echo "passed: ${#passed[@]}"
if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "Release $version verified."
