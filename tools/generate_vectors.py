# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Generate crates/klyvren-core/vectors/vectors.json from the reference code.

Run:  python tools/generate_vectors.py
The output is deterministic. Before writing, the reference code is checked
against published RFC/NIST known answers.
"""
import hashlib
import json
import pathlib

import klyvren_reference as ref

OUT = pathlib.Path(__file__).resolve().parent.parent / "crates/klyvren-core/vectors/vectors.json"
H = bytes.fromhex


def hx(b: bytes) -> str:
    return b.hex()


def check_against_published_answers():
    # NIST SHA-256
    assert ref.sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    # RFC 5869, test case 1
    okm = ref.hkdf_sha256(H("0b" * 22), H("f0f1f2f3f4f5f6f7f8f9"), 42, H("000102030405060708090a0b0c"))
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")
    # RFC 8032, test 1 (empty message), raw Ed25519
    seed = H("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert ref.public_key(seed).hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = ref.SigningKey(seed).sign(b"").signature
    assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


def build():
    check_against_published_answers()
    key = bytes(range(32))
    nonce = bytes(range(100, 124))
    salt = bytes(range(200, 216))
    out = {"version": 1}

    out["sha256"] = [
        {"input": hx(m), "output": hx(ref.sha256(m))}
        for m in (b"", b"abc", b"The quick brown fox jumps over the lazy dog", bytes(range(256)))
    ]
    out["derive_key"] = [
        {"parent": hx(key), "label": hx(lbl), "output": hx(ref.derive_key(key, lbl))}
        for lbl in (b"a", b"database", b"x" * 255)
    ]
    out["derive_key_must_fail"] = [
        {"name": name, "parent": hx(key), "label": hx(lbl)}
        for name, lbl in (("empty-label", b""), ("label-256-bytes", b"x" * 256))
    ]
    seeds = [H("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), bytes([5] * 32)]
    out["signatures"] = []
    for seed in seeds:
        for ctx, msg in ((b"", b""), (b"ctx", b"message"), (b"release", bytes(range(200))),
                         (b"long-context/" * 100, b"message")):
            out["signatures"].append({
                "seed": hx(seed), "public": hx(ref.public_key(seed)),
                "context": hx(ctx), "message": hx(msg), "signature": hx(ref.sign(seed, ctx, msg)),
            })

    forger = bytes([5] * 32)
    forger_public = ref.public_key(forger)
    valid_signature = ref.sign(forger, b"ctx", b"message")
    forgeries = [
        ("s-plus-group-order", forger_public, ref.signature_with_group_order_added(valid_signature)),
        ("identity-key-with-forged-signature", ref.IDENTITY_POINT, ref.IDENTITY_POINT + bytes(32)),
        ("small-order-r-with-valid-equation", forger_public,
         ref.signature_with_zero_nonce(forger, b"ctx", b"message", ref.IDENTITY_POINT)),
        ("non-canonical-r-sign-bit-set", forger_public,
         ref.signature_with_zero_nonce(forger, b"ctx", b"message", ref.IDENTITY_WITH_SIGN_BIT)),
        ("non-canonical-r-unreduced-y", forger_public,
         ref.signature_with_zero_nonce(forger, b"ctx", b"message", ref.IDENTITY_WITH_UNREDUCED_Y)),
    ]
    out["signature_must_fail"] = [
        {"name": name, "public": hx(public), "context": hx(b"ctx"), "message": hx(b"message"),
         "signature": hx(signature)}
        for name, public, signature in forgeries
    ]

    out["seal_key"] = []
    for name, ctx, pt in (("empty", b"", b""), ("basic", b"ctx", b"hello klyvren"),
                          ("long", b"purpose/1", bytes(range(256)) * 4),
                          ("long-context", b"purpose/long/" * 300, b"hello klyvren")):
        out["seal_key"].append({
            "name": name, "key": hx(key), "context": hx(ctx), "nonce": hx(nonce),
            "plaintext": hx(pt), "blob": hx(ref.seal_key(key, ctx, nonce, pt)),
        })

    out["seal_passphrase"] = []
    for name, kdf, pw, ctx, pt in (
        ("floor-settings", (19_456, 2, 1, salt), b"correct horse", b"ctx", b"hello klyvren"),
        ("default-settings", (65_536, 3, 1, salt), "pässwörd".encode(), b"", b""),
        ("long-context", (19_456, 2, 1, salt), b"correct horse", b"purpose/long/" * 300, b"hello klyvren"),
    ):
        out["seal_passphrase"].append({
            "name": name, "passphrase": hx(pw), "memory_kib": kdf[0], "iterations": kdf[1],
            "lanes": kdf[2], "salt": hx(kdf[3]), "context": hx(ctx), "nonce": hx(nonce),
            "plaintext": hx(pt), "blob": hx(ref.seal_passphrase(pw, kdf, ctx, nonce, pt)),
        })

    # Blobs that must NOT open (key mode and passphrase mode).
    good_key = ref.seal_key(key, b"ctx", nonce, b"data")
    pw = b"pw"
    cheap = (19_456, 2, 1, salt)
    good_pw = ref.seal_passphrase(pw, cheap, b"ctx", nonce, b"data")
    must_fail = []

    def add(name, kind, blob, context=b"ctx"):
        entry = {"name": name, "kind": kind, "context": hx(context), "blob": hx(blob)}
        entry["secret"] = hx(key if kind == "key" else pw)
        must_fail.append(entry)

    add("wrong-context", "key", good_key, b"other")
    add("wrong-context", "passphrase", good_pw, b"other")
    for i in range(len(good_key)):
        add(f"flip-byte-{i}", "key", good_key[:i] + bytes([good_key[i] ^ 1]) + good_key[i + 1:])
    for n in range(len(good_key)):
        add(f"truncate-to-{n}", "key", good_key[:n])
    for i in range(0, len(good_pw), 3):
        add(f"flip-byte-{i}", "passphrase", good_pw[:i] + bytes([good_pw[i] ^ 1]) + good_pw[i + 1:])
    add("wrong-version", "key", good_key[:4] + b"\x02" + good_key[5:])
    add("wrong-suite", "key", good_key[:5] + b"\x02" + good_key[6:])
    add("wrong-mode", "key", good_key[:6] + b"\x03" + good_key[7:])
    add("key-blob-as-passphrase", "passphrase", good_key)
    add("passphrase-blob-as-key", "key", good_pw)
    add("nonzero-kem-length", "key", good_key[:7] + b"\x00\x01" + good_key[9:])
    # Weakened or oversized Argon2 settings must be refused before any hashing.
    for name, mem, it, ln in (("memory-below-floor", 19_455, 2, 1), ("memory-above-ceiling", 1_048_577, 2, 1),
                              ("iterations-below-floor", 19_456, 1, 1), ("iterations-above-ceiling", 19_456, 101, 1),
                              ("lanes-zero", 19_456, 2, 0), ("lanes-above-ceiling", 19_456, 2, 17)):
        header = (b"KLV1\x01\x01\x02" + mem.to_bytes(4, "big") + it.to_bytes(4, "big")
                  + ln.to_bytes(4, "big") + salt + b"\x00\x00")
        add(name, "passphrase", header + nonce + b"\x00" * 16)
    out["must_fail"] = must_fail
    return out


if __name__ == "__main__":
    data = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=1, sort_keys=True) + "\n"
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT} ({len(text)} bytes, sha256 {hashlib.sha256(text.encode()).hexdigest()})")
