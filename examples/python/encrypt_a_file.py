# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Encrypt a file with a key, then decrypt it again.

Run with: python examples/python/encrypt_a_file.py [FILE]
  Without FILE, the example makes a new file with random contents and a random
  length every time it runs, and tests that. With FILE, it tests a copy of your
  file (your file is never changed).
Needs the package installed: pip install klyvren
"""

import os
import pathlib
import random
import shutil
import sys
import tempfile

import klyvren


def main():
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        notes = folder / "notes.txt"
        if len(sys.argv) > 1:
            shutil.copyfile(sys.argv[1], notes)
        else:
            notes.write_bytes(os.urandom(random.randint(1, 5000)))
        original = notes.read_bytes()
        print("testing a file of", len(original), "bytes")

        # Make a key once and keep it safe. Anyone with this key can open the file.
        key = klyvren.generate_key()

        # The context says what the data is for. It is not stored in the file,
        # so the same text must be given again to open it.
        sealed = klyvren.seal_with_key(key, original, b"notes")
        (folder / "notes.sealed").write_bytes(sealed)

        restored = klyvren.open_with_key(key, sealed, b"notes")
        assert restored == original
        print("the restored file is identical")

        # A wrong context, a wrong key or a changed file all fail the same way.
        try:
            klyvren.open_with_key(key, sealed, b"other purpose")
        except klyvren.KlyvrenError as error:
            print("wrong context refused:", error)
        else:
            raise SystemExit("a wrong context must not open the file")


if __name__ == "__main__":
    main()
