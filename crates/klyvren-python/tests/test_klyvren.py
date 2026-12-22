# SPDX-License-Identifier: Apache-2.0 OR MIT
import pytest

import klyvren


def test_seal_open_roundtrip_and_context():
    key = klyvren.generate_key()
    blob = klyvren.seal_with_key(key, b"hello", b"ctx")
    assert klyvren.open_with_key(key, blob, b"ctx") == b"hello"
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.open_with_key(key, blob, b"other")


def test_all_open_failures_look_the_same():
    key, other = klyvren.generate_key(), klyvren.generate_key()
    blob = klyvren.seal_with_key(key, b"hello", b"ctx")
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    messages = set()
    for args in ((other, blob, b"ctx"), (key, blob, b"x"), (key, tampered, b"ctx"), (key, b"", b"")):
        with pytest.raises(klyvren.KlyvrenError) as error:
            klyvren.open_with_key(*args)
        messages.add(str(error.value))
    assert messages == {"klyvren: operation failed"}


def test_passphrase_roundtrip():
    blob = klyvren.seal_with_passphrase(b"correct horse", b"hello", b"c")
    assert klyvren.open_with_passphrase(b"correct horse", blob, b"c") == b"hello"
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.open_with_passphrase(b"wrong", blob, b"c")


def test_sha256_known_answer():
    assert klyvren.sha256(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def test_derive_key():
    parent = klyvren.generate_key()
    assert klyvren.derive_key(parent, b"a") == klyvren.derive_key(parent, b"a")
    assert klyvren.derive_key(parent, b"a") != klyvren.derive_key(parent, b"b")
    with pytest.raises(ValueError):
        klyvren.derive_key(parent, b"")


def test_sign_verify():
    secret, public = klyvren.generate_signing_key()
    assert klyvren.verifying_key_from_signing_key(secret) == public
    signature = klyvren.sign(secret, b"msg", b"ctx")
    assert klyvren.verify(public, b"msg", signature, b"ctx") is None
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.verify(public, b"msg", signature, b"other")


def test_wrong_key_length_is_a_value_error():
    with pytest.raises(ValueError):
        klyvren.seal_with_key(b"short", b"x")


def test_self_test():
    checks, vectors_hash = klyvren.self_test()
    assert checks > 100 and len(vectors_hash) == 64
