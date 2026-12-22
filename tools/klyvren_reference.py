# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Independent reference implementation of Klyvren format v1.

Written from docs/FORMAT.md using other libraries (PyNaCl/libsodium and the
Python standard library). It shares no code with the Rust implementation, so
agreement between the two is evidence that both follow the specification.

Needs: pip install pynacl
"""
import hashlib
import hmac

from nacl import bindings as sodium
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

MAGIC = b"KLV1"
VERSION = 1
SUITE_CLASSICAL = 1
MODE_KEY = 1
MODE_PASSPHRASE = 2
NONCE_SIZE = 24
TAG_SIZE = 16
SALT_SIZE = 16
MEMORY_KIB_RANGE = (19_456, 1_048_576)
ITERATIONS_RANGE = (2, 100)
LANES_RANGE = (1, 16)
DERIVE_TAG = b"klyvren v1 derive"
SIGNATURE_TAG = b"KLYVREN-SIG-V1"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"") -> bytes:
    """RFC 5869 HKDF-SHA-256 (empty salt means a string of zero bytes)."""
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def derive_key(parent: bytes, label: bytes) -> bytes:
    assert 1 <= len(label) <= 255
    return hkdf_sha256(parent, DERIVE_TAG + b"\x00" + label)


def _associated_data(header: bytes, context: bytes) -> bytes:
    return header + len(context).to_bytes(8, "big") + context


def _passphrase_key(passphrase, memory_kib, iterations, lanes, salt) -> bytes:
    if lanes != 1:
        raise ValueError("libsodium supports one lane only")
    return sodium.crypto_pwhash_alg(
        32, passphrase, salt, iterations, memory_kib * 1024,
        sodium.crypto_pwhash_ALG_ARGON2ID13,
    )


def _header(mode, kdf=None) -> bytes:
    out = MAGIC + bytes([VERSION, SUITE_CLASSICAL, mode])
    if kdf:
        memory_kib, iterations, lanes, salt = kdf
        out += memory_kib.to_bytes(4, "big") + iterations.to_bytes(4, "big")
        out += lanes.to_bytes(4, "big") + salt
    return out + b"\x00\x00"


def seal_key(key, context, nonce, plaintext) -> bytes:
    header = _header(MODE_KEY)
    ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
        plaintext, _associated_data(header, context), nonce, key)
    return header + nonce + ct


def seal_passphrase(passphrase, kdf, context, nonce, plaintext) -> bytes:
    memory_kib, iterations, lanes, salt = kdf
    key = _passphrase_key(passphrase, memory_kib, iterations, lanes, salt)
    header = _header(MODE_PASSPHRASE, kdf)
    ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
        plaintext, _associated_data(header, context), nonce, key)
    return header + nonce + ct


def open_blob(blob: bytes, context: bytes, key=None, passphrase=None):
    """Return the plaintext, or None for any failure (as the spec requires)."""
    try:
        if blob[:4] != MAGIC or len(blob) < 7:
            return None
        if blob[4] != VERSION or blob[5] != SUITE_CLASSICAL:
            return None
        mode, pos = blob[6], 7
        kdf = None
        if mode == MODE_KEY:
            if key is None:
                return None
        elif mode == MODE_PASSPHRASE:
            if passphrase is None:
                return None
            memory_kib = int.from_bytes(blob[7:11], "big")
            iterations = int.from_bytes(blob[11:15], "big")
            lanes = int.from_bytes(blob[15:19], "big")
            salt = blob[19:35]
            if len(salt) != SALT_SIZE:
                return None
            if not (MEMORY_KIB_RANGE[0] <= memory_kib <= MEMORY_KIB_RANGE[1]
                    and ITERATIONS_RANGE[0] <= iterations <= ITERATIONS_RANGE[1]
                    and LANES_RANGE[0] <= lanes <= LANES_RANGE[1]
                    and memory_kib >= 8 * lanes):
                return None
            kdf, pos = (memory_kib, iterations, lanes, salt), 35
        else:
            return None
        if blob[pos:pos + 2] != b"\x00\x00":
            return None
        pos += 2
        header = blob[:pos]
        nonce = blob[pos:pos + NONCE_SIZE]
        body = blob[pos + NONCE_SIZE:]
        if len(nonce) != NONCE_SIZE or len(body) < TAG_SIZE:
            return None
        if mode == MODE_PASSPHRASE:
            key = _passphrase_key(passphrase, *kdf)
        return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
            body, _associated_data(header, context), nonce, key)
    except Exception:  # any failure is the same failure
        return None


def _signed_input(context: bytes, message: bytes) -> bytes:
    return SIGNATURE_TAG + b"\x00" + len(context).to_bytes(8, "big") + context + message


def public_key(seed: bytes) -> bytes:
    return bytes(SigningKey(seed).verify_key)


def sign(seed: bytes, context: bytes, message: bytes) -> bytes:
    return SigningKey(seed).sign(_signed_input(context, message)).signature


def verify(public: bytes, context: bytes, message: bytes, signature: bytes) -> bool:
    try:
        VerifyKey(public).verify(_signed_input(context, message), signature)
        return True
    except (BadSignatureError, Exception):
        return False
