#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check that a release tag matches the versions written in the project.

Usage: check_release_version.py <tag>        for example: v0.1.0-alpha.2

The tag must be "v" plus the Rust workspace version, and the Python package
version must be the same version written the Python way (0.1.0-alpha.2 is
0.1.0a2). The fuzz project has its own lock file, which must name the same
version for the Klyvren crates it uses. CHANGELOG.md must have a section
heading for the version. Exits with 0 if everything matches, 1
with a message if not.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRE_RELEASE_WORDS = {"alpha": "a", "beta": "b", "rc": "rc"}


def read_version(path: Path) -> str:
    """Return the first `version = "..."` line of a TOML file."""
    match = re.search(r'^version\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), re.M)
    if not match:
        sys.exit(f"no version found in {path}")
    return match.group(1)


def read_init_version(path: Path) -> str:
    """Return the `__version__ = "..."` value of the Python package."""
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), re.M)
    if not match:
        sys.exit(f"no __version__ found in {path}")
    return match.group(1)


def read_locked_version(path: Path, package_name: str) -> str:
    """Return the version a lock file records for one package."""
    match = re.search(
        rf'^name = "{re.escape(package_name)}"\s*\nversion = "([^"]+)"',
        path.read_text(encoding="utf-8"),
        re.M,
    )
    if not match:
        sys.exit(f"package {package_name} not found in {path}")
    return match.group(1)


def to_python_version(rust_version: str) -> str:
    """Write a Cargo version the way PEP 440 wants it: 0.1.0-alpha.2 -> 0.1.0a2."""
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-(alpha|beta|rc)\.(\d+))?", rust_version)
    if not match:
        sys.exit(f"unsupported version format: {rust_version}")
    base, word, number = match.groups()
    return base if word is None else f"{base}{PRE_RELEASE_WORDS[word]}{number}"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tag = sys.argv[1].removeprefix("refs/tags/")
    rust_version = read_version(ROOT / "Cargo.toml")
    python_version = read_version(ROOT / "crates/klyvren-python/pyproject.toml")
    init_version = read_init_version(ROOT / "crates/klyvren-python/python/klyvren/__init__.py")
    problems = []
    if tag != f"v{rust_version}":
        problems.append(f"tag {tag} does not match Cargo.toml version v{rust_version}")
    if python_version != to_python_version(rust_version):
        problems.append(
            f"pyproject.toml version {python_version} does not match "
            f"{to_python_version(rust_version)} (from Cargo.toml {rust_version})"
        )
    if init_version != to_python_version(rust_version):
        problems.append(
            f"klyvren/__init__.py __version__ {init_version} does not match "
            f"{to_python_version(rust_version)}"
        )
    for package_name in ("klyvren-core", "klyvren-format"):
        locked_version = read_locked_version(ROOT / "fuzz/Cargo.lock", package_name)
        if locked_version != rust_version:
            problems.append(
                f"fuzz/Cargo.lock records {package_name} {locked_version}, "
                f"not {rust_version}; run `cargo update --workspace` in fuzz/"
            )
    changelog_heading = re.compile(rf"^## \[{re.escape(rust_version)}\]", re.M)
    if not changelog_heading.search((ROOT / "CHANGELOG.md").read_text(encoding="utf-8")):
        problems.append(
            f"CHANGELOG.md has no '## [{rust_version}]' section; rename [Unreleased] "
            "to the version heading before tagging"
        )
    for problem in problems:
        print(f"error: {problem}")
    if not problems:
        print(f"ok: {tag}, Rust {rust_version}, Python {python_version}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
