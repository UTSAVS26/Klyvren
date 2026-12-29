#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Write the notes of a GitHub release to standard output, in Markdown.
#
# Usage: scripts/release_notes.sh VERSION > notes.md
#   VERSION is the Rust form, for example 0.1.0-alpha.3 or 1.0.0.
#
# The notes hold the matching section of CHANGELOG.md, the list of issues
# closed in the GitHub milestone with the same title as the version, and how to
# check the files. Fails if CHANGELOG.md has no section for the version. Needs `gh` signed in. The repository comes from
# GITHUB_REPOSITORY.

set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/release_notes.sh VERSION   (for example 0.1.0-alpha.3)" >&2
  exit 2
fi

version="$1"
repository="${GITHUB_REPOSITORY:-UTSAVS26/Klyvren}"
changelog="$(dirname "$0")/../CHANGELOG.md"

case "$version" in
  *[!0-9A-Za-z.-]* | "")
    echo "not a version: $version" >&2
    exit 2
    ;;
esac

echo "# Klyvren $version"
echo

# The section of CHANGELOG.md whose heading names this version, without the heading.
section="$(awk -v version="$version" '
  /^## \[/ {
    if (printing) { exit }
    if (index($0, "[" version "]") > 0 || $0 ~ (" - " version "$")) { printing = 1; next }
  }
  printing { print }
' "$changelog")"
if [ -z "$section" ]; then
  echo "error: CHANGELOG.md has no '## [$version]' section with content. Rename [Unreleased] to the version heading before tagging." >&2
  exit 1
fi
echo "$section"
echo

milestone_number="$(gh api "repos/$repository/milestones?state=all&per_page=100" \
  --jq ".[] | select(.title == \"$version\") | .number")"
if [ -n "$milestone_number" ]; then
  echo "## Issues closed in this release"
  echo
  gh api "repos/$repository/issues?milestone=$milestone_number&state=closed&per_page=100" \
    --jq '.[] | select(.pull_request == null) | "- #\(.number) \(.title)"'
  echo
fi

cat <<NOTES
## Check the files

\`SHA256SUMS\` lists the SHA-256 of every file. Every program, wheel, source archive and software bill of materials also has a build attestation from this repository. After downloading:

\`\`\`
sha256sum --check SHA256SUMS
gh attestation verify FILE --repo $repository
\`\`\`

\`scripts/verify_release.sh $version\` does all of this, and installs the release from crates.io and PyPI. See [docs/VERIFY.md](https://github.com/$repository/blob/v$version/docs/VERIFY.md).
NOTES
