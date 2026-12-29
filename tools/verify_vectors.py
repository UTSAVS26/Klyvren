# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the published vectors using only independent software.

Run:  pip install pynacl && python tools/verify_vectors.py
It re-computes every vector with tools/klyvren_reference.py (PyNaCl/libsodium
and the standard library, no Klyvren code) and checks that every must_fail blob
is rejected. Exit status 0 means everything agreed.
"""
import hashlib
import json
import pathlib
import sys

import klyvren_reference as ref

PATH = pathlib.Path(__file__).resolve().parent.parent / "crates/klyvren-core/vectors/vectors.json"
H = bytes.fromhex


def raises_value_error(function, *arguments) -> bool:
    try:
        function(*arguments)
    except ValueError:
        return True
    return False


def main() -> int:
    raw = PATH.read_bytes()
    data = json.loads(raw)
    passed = failed = 0

    def check(ok: bool, what: str):
        nonlocal passed, failed
        if ok:
            passed += 1
        else:
            failed += 1
            print("FAIL:", what)

    for v in data["sha256"]:
        check(ref.sha256(H(v["input"])).hex() == v["output"], "sha256")
    for v in data["derive_key"]:
        check(ref.derive_key(H(v["parent"]), H(v["label"])).hex() == v["output"], "derive_key")
    for v in data["signatures"]:
        seed, ctx, msg = H(v["seed"]), H(v["context"]), H(v["message"])
        check(ref.public_key(seed).hex() == v["public"], "public key")
        check(ref.sign(seed, ctx, msg).hex() == v["signature"], "sign")
        check(ref.verify(H(v["public"]), ctx, msg, H(v["signature"])), "verify")
        check(not ref.verify(H(v["public"]), ctx + b"x", msg, H(v["signature"])), "verify wrong context")
    for v in data["derive_key_must_fail"]:
        check(raises_value_error(ref.derive_key, H(v["parent"]), H(v["label"])), "derive_key_must_fail " + v["name"])
    for v in data["signature_must_fail"]:
        args = (H(v["public"]), H(v["context"]), H(v["message"]), H(v["signature"]))
        check(not ref.verify(*args), "signature_must_fail " + v["name"])
    for v in data["seal_key"]:
        blob = ref.seal_key(H(v["key"]), H(v["context"]), H(v["nonce"]), H(v["plaintext"]))
        check(blob.hex() == v["blob"], "seal_key " + v["name"])
        check(ref.open_blob(blob, H(v["context"]), key=H(v["key"])) == H(v["plaintext"]), "open key")
    for v in data["seal_passphrase"]:
        kdf = (v["memory_kib"], v["iterations"], v["lanes"], H(v["salt"]))
        blob = ref.seal_passphrase(H(v["passphrase"]), kdf, H(v["context"]), H(v["nonce"]), H(v["plaintext"]))
        check(blob.hex() == v["blob"], "seal_passphrase " + v["name"])
        got = ref.open_blob(blob, H(v["context"]), passphrase=H(v["passphrase"]))
        check(got == H(v["plaintext"]), "open passphrase")
    for v in data["must_fail"]:
        secret = H(v["secret"])
        kwargs = {"key": secret} if v["kind"] == "key" else {"passphrase": secret}
        check(ref.open_blob(H(v["blob"]), H(v["context"]), **kwargs) is None, "must_fail " + v["name"])

    print(f"vectors.json sha256: {hashlib.sha256(raw).hexdigest()}")
    print(f"{passed} checks passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
