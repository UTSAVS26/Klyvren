# klyvren (Python)

A small, hard-to-misuse cryptography toolkit with a Rust core: seal and open data with a key or a passphrase, hash, derive keys, sign and verify.

> **Experimental. Not independently audited. Do not use it to protect real secrets yet.**

```python
import klyvren

key = klyvren.generate_key()
blob = klyvren.seal_with_key(key, b"attack at dawn", b"orders/1")
assert klyvren.open_with_key(key, blob, b"orders/1") == b"attack at dawn"

# A wrong key, wrong context or tampered blob all raise the same error:
try:
    klyvren.open_with_key(key, blob, b"other")
except klyvren.KlyvrenError as error:
    print(error)  # klyvren: operation failed

checks, vectors_hash = klyvren.self_test()  # checks this build against published test vectors
```

Uses existing, widely reviewed algorithms only (XChaCha20-Poly1305, Argon2id, HKDF-SHA-256, SHA-256, Ed25519). Python cannot wipe secrets from memory; see the [threat model](https://github.com/UTSAVS26/Klyvren/blob/main/docs/THREAT_MODEL.md). Check it yourself: [verify guide](https://github.com/UTSAVS26/Klyvren/blob/main/docs/VERIFY.md).

Licence: MIT or Apache-2.0, at your option.
