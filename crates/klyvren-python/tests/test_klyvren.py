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


def test_key_handle_is_opaque_and_interchangeable_with_bytes():
    key = klyvren.Key.generate()
    assert repr(key) == "Key(..)"
    blob = klyvren.seal_with_key(key, b"hello", b"c")
    assert klyvren.open_with_key(key.export(), blob, b"c") == b"hello"
    assert klyvren.open_with_key(klyvren.Key.from_bytes(key.export()), blob, b"c") == b"hello"
    with pytest.raises(ValueError):
        klyvren.Key.from_bytes(b"short")
    with pytest.raises(TypeError):
        klyvren.seal_with_key(12345, b"x")


def test_derive_key_returns_the_type_it_was_given():
    parent = klyvren.Key.generate()
    assert isinstance(klyvren.derive_key(parent, b"a"), klyvren.Key)
    assert isinstance(klyvren.derive_key(parent.export(), b"a"), bytes)
    assert klyvren.derive_key(parent, b"a").export() == klyvren.derive_key(parent.export(), b"a")


def test_text_passphrases_are_normalised_but_bytes_are_exact():
    composed, decomposed = "caf\u00e9", "cafe\u0301"
    blob = klyvren.seal_with_passphrase(composed, b"x", memory_mib=19, iterations=2)
    assert klyvren.open_with_passphrase(decomposed, blob) == b"x"
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.open_with_passphrase(decomposed.encode(), blob)
    with pytest.raises(TypeError):
        klyvren.open_with_passphrase(12345, blob)


def test_passphrase_cost_settings_and_open_limit():
    blob = klyvren.seal_with_passphrase(b"pw", b"x", memory_mib=32, iterations=2)
    assert klyvren.open_with_passphrase(b"pw", blob) == b"x"
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.open_with_passphrase(b"pw", blob, max_memory_mib=16)
    assert klyvren.open_with_passphrase(b"pw", blob, max_memory_mib=32) == b"x"
    with pytest.raises(ValueError):
        klyvren.seal_with_passphrase(b"pw", b"x", memory_mib=0)


def test_open_limits_for_iterations_and_lanes():
    blob = klyvren.seal_with_passphrase(
        b"pw", b"x", memory_mib=19, iterations=4, lanes=2
    )
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.open_with_passphrase(b"pw", blob, max_iterations=3)
    with pytest.raises(klyvren.KlyvrenError):
        klyvren.open_with_passphrase(b"pw", blob, max_lanes=1)
    assert klyvren.open_with_passphrase(b"pw", blob) == b"x"
    assert (
        klyvren.open_with_passphrase(b"pw", blob, max_iterations=4, max_lanes=2)
        == b"x"
    )


def _ticks_while(call):
    """Run `call` while another thread counts ticks; return how many it counted."""
    import threading
    import time

    ticks = []
    stop = threading.Event()

    def tick():
        while not stop.is_set():
            ticks.append(time.perf_counter())
            time.sleep(0.001)

    worker = threading.Thread(target=tick)
    worker.start()
    try:
        call()
    finally:
        stop.set()
        worker.join()
    return len(ticks)


def test_other_threads_run_while_hashing_signing_and_verifying():
    message = bytes(512 * 1024 * 1024)
    secret, public = klyvren.generate_signing_key()
    assert _ticks_while(lambda: klyvren.sha256(message)) > 5
    signature = []
    assert _ticks_while(lambda: signature.append(klyvren.sign(secret, message))) > 5
    assert _ticks_while(lambda: klyvren.verify(public, message, signature[0])) > 5


def test_other_threads_run_while_argon2_works():
    import threading
    import time

    ticks = []
    stop = threading.Event()

    def tick():
        while not stop.is_set():
            ticks.append(time.perf_counter())
            time.sleep(0.001)

    worker = threading.Thread(target=tick)
    worker.start()
    try:
        klyvren.seal_with_passphrase(b"pw", b"x", memory_mib=128, iterations=4)
    finally:
        stop.set()
        worker.join()
    # If the interpreter lock were held for the whole call, the ticker could
    # not have run more than a couple of times.
    assert len(ticks) > 5


def test_every_public_name_is_documented():
    assert (klyvren.__doc__ or "").strip()
    for name in klyvren.__all__:
        documented = getattr(klyvren, name)
        assert (documented.__doc__ or "").strip(), f"klyvren.{name} has no documentation"
    for method in ("generate", "from_bytes"):
        assert (getattr(klyvren.Key, method).__doc__ or "").strip(), f"Key.{method} has no documentation"
