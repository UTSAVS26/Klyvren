# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Encrypt with a passphrase instead of a key file.

Run with: python examples/python/use_a_passphrase.py [FILE]
  Without FILE, the example makes a new file with random contents and a random
  length every time it runs, and tests that. With FILE, it tests a copy of your
  file (your file is never changed).
Needs the package installed: pip install klyvren
"""

import os
import pathlib
import random
import secrets
import sys

import klyvren


def main():
    if len(sys.argv) > 1:
        data = pathlib.Path(sys.argv[1]).read_bytes()
    else:
        data = os.urandom(random.randint(1, 5000))
    print("testing a file of", len(data), "bytes")
    # A new passphrase each run: four random words' worth of characters.
    passphrase = secrets.token_urlsafe(18)

    # The defaults (64 MiB of memory, 3 passes, 1 lane) suit most programs.
    sealed = klyvren.seal_with_passphrase(passphrase, data, b"vault")
    print("sealed:", len(sealed), "bytes")
    assert klyvren.open_with_passphrase(passphrase, sealed, b"vault") == data

    # Settings can be raised. The most a program accepts when opening must be
    # raised to match, or opening refuses the file.
    heavier = klyvren.seal_with_passphrase(
        passphrase, data, b"vault", memory_mib=128, iterations=4
    )
    restored = klyvren.open_with_passphrase(passphrase, heavier, b"vault", max_memory_mib=128)
    assert restored == data
    print("opened with the same passphrase")

    try:
        klyvren.open_with_passphrase(passphrase + "x", sealed, b"vault")
    except klyvren.KlyvrenError as error:
        print("wrong passphrase refused:", error)
    else:
        raise SystemExit("a wrong passphrase must not open the file")


if __name__ == "__main__":
    main()
