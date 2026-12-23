# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Klyvren: a small, hard-to-misuse cryptography toolkit.

EXPERIMENTAL and NOT independently audited. Do not use it to protect real
secrets yet.

Messages and blobs are ``bytes``. Keys are :class:`Key` objects or 32 raw
``bytes``; passphrases are ``str`` (normalised to Unicode NFKC) or ``bytes``
(used exactly). Every failure to open
or verify raises :class:`KlyvrenError` with the same message, so a wrong key, a
wrong context and tampered data cannot be told apart.

Python cannot wipe secrets from memory, so keys handled here may stay in
memory until garbage collection. See docs/THREAT_MODEL.md.
"""
from ._klyvren import (
    Key,
    KlyvrenError,
    derive_key,
    generate_key,
    generate_signing_key,
    open_with_key,
    open_with_passphrase,
    seal_with_key,
    seal_with_passphrase,
    self_test,
    sha256,
    sign,
    verify,
    verifying_key_from_signing_key,
)

__all__ = [
    "Key",
    "KlyvrenError",
    "derive_key",
    "generate_key",
    "generate_signing_key",
    "open_with_key",
    "open_with_passphrase",
    "seal_with_key",
    "seal_with_passphrase",
    "self_test",
    "sha256",
    "sign",
    "verify",
    "verifying_key_from_signing_key",
]
__version__ = "0.1.0a1"
