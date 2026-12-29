# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Sign a file and check the signature.

Run with: python examples/python/sign_and_verify.py [FILE]
  Without FILE, the example makes a new file with random contents and a random
  length every time it runs, and tests that. With FILE, it tests a copy of your
  file (your file is never changed).
Needs the package installed: pip install klyvren
"""

import os
import pathlib
import random
import sys

import klyvren


def main():
    if len(sys.argv) > 1:
        release = pathlib.Path(sys.argv[1]).read_bytes()
    else:
        release = os.urandom(random.randint(1, 5000))
    print("testing a file of", len(release), "bytes")

    # The signing key stays secret. The public key can be given to anyone.
    signing_key, public_key = klyvren.generate_signing_key()
    assert klyvren.verifying_key_from_signing_key(signing_key) == public_key

    signature = klyvren.sign(signing_key, release, b"release")

    klyvren.verify(public_key, release, signature, b"release")  # returns None when valid
    print("signature is valid")

    # The same file with one extra byte, or a different context, is refused.
    attempts = [
        (release + b"x", b"release"),
        (release, b"test build"),
    ]
    for message, context in attempts:
        try:
            klyvren.verify(public_key, message, signature, context)
        except klyvren.KlyvrenError as error:
            print("refused:", error)
        else:
            raise SystemExit("a changed message or context must not verify")


if __name__ == "__main__":
    main()
