# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check that the command-line tool and the Python package read each other's files.

For every combination below, one side seals and the other side opens, and the
plaintext must come back unchanged:

* key mode and passphrase mode,
* the default Argon2 settings and custom ones (passphrase mode),
* with and without a context,
* both directions (the command-line tool seals and Python opens; Python seals
  and the command-line tool opens).

It also checks that `klyvren inspect` reports the right mode and Argon2
settings for blobs made by Python.

Usage (the Python package `klyvren` must be installed):

    python -I tools/check_interoperability.py path/to/klyvren

Exit status is 0 only if every check passed.
"""

import base64
import os
import subprocess
import sys
import tempfile
import unicodedata

import klyvren

KEY_FILE_PREFIX = "KLYVREN-KEY-V1"
"""First word of a key file written by the command-line tool."""

CUSTOM_MEMORY_KIB = 19456
"""Custom Argon2 memory for the tests, the smallest value the format accepts."""
CUSTOM_ITERATIONS = 4
"""Custom Argon2 iteration count for the tests."""
CUSTOM_LANES = 2
"""Custom Argon2 lane count for the tests."""

KIB_PER_MIB = 1024
"""Kibibytes in one mebibyte, for the `--memory-mib` option of the command-line tool."""

PLAINTEXT = b"interoperability check \x00\x01\xff binary and text \xe2\x9c\x93"
"""Data sealed in every check: text, a zero byte and bytes that are not valid UTF-8."""

CONTEXTS = [b"", b"interoperability-context"]
"""The contexts tried: none, and one that must match on both sides."""

DIFFERENT_CONTEXT = b"a-different-context"
"""A context that must make opening fail."""

PASSPHRASE_COMPOSED = unicodedata.normalize("NFC", "p\u00e4ssw\u00f6rd caf\u00e9")
"""A passphrase with accented letters, each written as one character."""
PASSPHRASE_DECOMPOSED = unicodedata.normalize("NFD", PASSPHRASE_COMPOSED)
"""The same visible passphrase with each accent written as a separate character."""


class Checker:
    """Runs checks, counts the passed ones and remembers a description of each failure."""

    def __init__(self, command_line_tool):
        self.command_line_tool = command_line_tool
        self.passed = 0
        self.failures = []

    def run_command_line_tool(self, *arguments):
        """Run the command-line tool and return the finished process."""
        return subprocess.run(
            [self.command_line_tool, *arguments], capture_output=True, check=False
        )

    def check(self, name, condition, detail=""):
        """Record the result of one check."""
        if condition:
            self.passed += 1
        else:
            self.failures.append(f"{name}: {detail}" if detail else name)


def write(path, data):
    """Write `data` to a file."""
    with open(path, "wb") as handle:
        handle.write(data)


def read(path):
    """Read a whole file."""
    with open(path, "rb") as handle:
        return handle.read()


def key_from_file(path):
    """The 32 key bytes inside a key file that the command-line tool wrote."""
    word, encoded = read(path).split()
    assert word == KEY_FILE_PREFIX.encode(), "unexpected key file prefix"
    return base64.urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))


def seal_with_command_line_tool(checker, work, mode_arguments, context, cost_arguments):
    """Seal PLAINTEXT with the command-line tool; return the blob and an error text."""
    source = os.path.join(work, "plaintext-input")
    sealed = os.path.join(work, "sealed-output")
    write(source, PLAINTEXT)
    if os.path.exists(sealed):
        os.remove(sealed)
    finished = checker.run_command_line_tool(
        "seal", "--input", source, "--output", sealed,
        "--context", context.decode(), *mode_arguments, *cost_arguments,
    )  # fmt: skip
    if finished.returncode != 0:
        return None, finished.stderr.decode(errors="replace")
    return read(sealed), ""


def open_with_command_line_tool(checker, work, mode_arguments, context, blob):
    """Open `blob` with the command-line tool; return the plaintext and an error text."""
    sealed = os.path.join(work, "sealed-input")
    opened = os.path.join(work, "opened-output")
    write(sealed, blob)
    if os.path.exists(opened):
        os.remove(opened)
    finished = checker.run_command_line_tool(
        "open", "--input", sealed, "--output", opened,
        "--context", context.decode(), *mode_arguments,
    )  # fmt: skip
    if finished.returncode != 0:
        return None, finished.stderr.decode(errors="replace")
    return read(opened), ""


def inspect_text(checker, work, blob):
    """What `klyvren inspect` prints for `blob`."""
    path = os.path.join(work, "inspect-input")
    write(path, blob)
    finished = checker.run_command_line_tool("inspect", "--input", path)
    return finished.stdout.decode(errors="replace")


def check_key_mode(checker, work):
    """Key mode in both directions, for every context."""
    key_path = os.path.join(work, "key")
    made = checker.run_command_line_tool("generate-key", "--output", key_path)
    checker.check("generate-key", made.returncode == 0, made.stderr.decode(errors="replace"))
    key = key_from_file(key_path)
    mode_arguments = ["--key-file", key_path]
    for context in CONTEXTS:
        label = f"key mode, context {context!r}"
        blob, error = seal_with_command_line_tool(checker, work, mode_arguments, context, [])
        checker.check(f"{label}: command line seals", blob is not None, error)
        if blob is not None:
            try:
                plain = klyvren.open_with_key(key, blob, context)
            except klyvren.KlyvrenError as failure:
                checker.check(f"{label}: Python opens the command-line blob", False, str(failure))
            else:
                checker.check(
                    f"{label}: Python opens the command-line blob", plain == PLAINTEXT, "wrong plaintext"
                )
            checker.check(
                f"{label}: inspect says key", "mode: key" in inspect_text(checker, work, blob)
            )
        blob = klyvren.seal_with_key(key, PLAINTEXT, context)
        plain, error = open_with_command_line_tool(checker, work, mode_arguments, context, blob)
        checker.check(
            f"{label}: command line opens the Python blob", plain == PLAINTEXT, error or "wrong plaintext"
        )
        checker.check(
            f"{label}: inspect says key (Python blob)", "mode: key" in inspect_text(checker, work, blob)
        )
        if context:
            plain, _ = open_with_command_line_tool(checker, work, mode_arguments, DIFFERENT_CONTEXT, blob)
            checker.check(f"{label}: command line refuses a different context", plain is None)


def check_passphrase_mode(checker, work):
    """Passphrase mode in both directions, for every context and Argon2 setting."""
    # The command-line tool reads the passphrase file as text and normalises it
    # to NFKC; Python does the same for `str`. Using the composed form on one
    # side and the decomposed form on the other checks that both sides
    # normalise in the same way.
    passphrase_path = os.path.join(work, "passphrase")
    write(passphrase_path, PASSPHRASE_COMPOSED.encode() + b"\n")
    mode_arguments = ["--passphrase", "--passphrase-file", passphrase_path]
    custom_description = (
        f"memory: {CUSTOM_MEMORY_KIB} KiB, iterations: {CUSTOM_ITERATIONS}, lanes: {CUSTOM_LANES}"
    )
    settings = [
        ("default Argon2", [], {}, None),
        (
            "custom Argon2",
            [
                "--memory-mib", str(CUSTOM_MEMORY_KIB // KIB_PER_MIB),
                "--iterations", str(CUSTOM_ITERATIONS),
                "--lanes", str(CUSTOM_LANES),
            ],  # fmt: skip
            {
                "memory_mib": CUSTOM_MEMORY_KIB // KIB_PER_MIB,
                "iterations": CUSTOM_ITERATIONS,
                "lanes": CUSTOM_LANES,
            },
            custom_description,
        ),
    ]
    for name, command_line_cost, python_cost, expected_description in settings:
        for context in CONTEXTS:
            label = f"passphrase mode, {name}, context {context!r}"
            blob, error = seal_with_command_line_tool(
                checker, work, mode_arguments, context, command_line_cost
            )
            checker.check(f"{label}: command line seals", blob is not None, error)
            if blob is not None:
                try:
                    plain = klyvren.open_with_passphrase(PASSPHRASE_DECOMPOSED, blob, context)
                except klyvren.KlyvrenError as failure:
                    checker.check(f"{label}: Python opens the command-line blob", False, str(failure))
                else:
                    checker.check(
                        f"{label}: Python opens the command-line blob",
                        plain == PLAINTEXT,
                        "wrong plaintext",
                    )
                shown = inspect_text(checker, work, blob)
                checker.check(f"{label}: inspect says passphrase", "mode: passphrase" in shown)
                if expected_description:
                    checker.check(
                        f"{label}: inspect shows the settings", expected_description in shown, shown
                    )
            blob = klyvren.seal_with_passphrase(
                PASSPHRASE_DECOMPOSED, PLAINTEXT, context, **python_cost
            )
            plain, error = open_with_command_line_tool(checker, work, mode_arguments, context, blob)
            checker.check(
                f"{label}: command line opens the Python blob",
                plain == PLAINTEXT,
                error or "wrong plaintext",
            )
            shown = inspect_text(checker, work, blob)
            checker.check(f"{label}: inspect says passphrase (Python blob)", "mode: passphrase" in shown)
            if expected_description:
                checker.check(
                    f"{label}: inspect shows the settings (Python blob)",
                    expected_description in shown,
                    shown,
                )
            if context:
                plain, _ = open_with_command_line_tool(
                    checker, work, mode_arguments, DIFFERENT_CONTEXT, blob
                )
                checker.check(f"{label}: command line refuses a different context", plain is None)
    # A wrong passphrase must be refused.
    wrong_path = os.path.join(work, "wrong-passphrase")
    write(wrong_path, b"not the passphrase\n")
    blob = klyvren.seal_with_passphrase(PASSPHRASE_COMPOSED, PLAINTEXT, b"", **settings[1][2])
    plain, _ = open_with_command_line_tool(
        checker, work, ["--passphrase", "--passphrase-file", wrong_path], b"", blob
    )
    checker.check("passphrase mode: command line refuses a wrong passphrase", plain is None)


def main():
    """Run every check and return 0 only if all of them passed."""
    if len(sys.argv) != 2:
        print(f"usage: python -I {sys.argv[0]} path/to/klyvren", file=sys.stderr)
        return 2
    checker = Checker(os.path.abspath(sys.argv[1]))
    with tempfile.TemporaryDirectory() as work:
        check_key_mode(checker, work)
        check_passphrase_mode(checker, work)
    if checker.failures:
        print(
            f"interoperability FAILED: {len(checker.failures)} failed, {checker.passed} passed",
            file=sys.stderr,
        )
        for failure in checker.failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print(
        f"interoperability: {checker.passed} checks passed "
        "(the command line and Python read each other's files)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
