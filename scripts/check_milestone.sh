#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Fail if the GitHub milestone for a release still has open issues or has no
# closed issue.
#
# Usage: scripts/check_milestone.sh VERSION
#   VERSION is the Rust form, for example 0.1.0-alpha.3 or 1.0.0. The milestone
#   must have exactly that title.
#
# The release workflow runs this before anything is built, so a release cannot
# start while planned work is still open. Needs `gh` signed in (in the workflow
# the GH_TOKEN variable does that). The repository comes from GITHUB_REPOSITORY.

set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/check_milestone.sh VERSION   (for example 0.1.0-alpha.3)" >&2
  exit 2
fi

version="$1"
repository="${GITHUB_REPOSITORY:-UTSAVS26/Klyvren}"

case "$version" in
  *[!0-9A-Za-z.-]* | "")
    echo "not a version: $version" >&2
    exit 2
    ;;
esac

counts="$(gh api "repos/$repository/milestones?state=all&per_page=100" \
  --jq ".[] | select(.title == \"$version\") | \"\(.open_issues) \(.closed_issues)\"")"

if [ -z "$counts" ]; then
  echo "::error::There is no GitHub milestone titled $version. Create it and put the release's issues in it."
  exit 1
fi

open_count="${counts%% *}"
closed_count="${counts##* }"

if [ "$open_count" -ne 0 ]; then
  echo "::error::Milestone $version still has $open_count open issue(s). Close them or move them to a later milestone."
  exit 1
fi

if [ "$closed_count" -lt 1 ]; then
  echo "::error::Milestone $version has no closed issue. A release needs at least one closed issue in its milestone."
  exit 1
fi

echo "Milestone $version has no open issues ($closed_count closed)."
