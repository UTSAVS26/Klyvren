# klyvren

A small, hard-to-misuse cryptography toolkit for Rust: seal and open data with a key or a passphrase, hash, derive keys, sign and verify.

> **Experimental. Not independently audited. Do not use it to protect real secrets yet.**

```rust
use klyvren::{Key, open_with_key, seal_with_key};

let key = Key::generate()?;
let blob = seal_with_key(&key, b"attack at dawn", b"orders/1")?;
let plain = open_with_key(&key, &blob, b"orders/1")?;
assert_eq!(plain, b"attack at dawn");
```

Uses existing, widely reviewed algorithms only (XChaCha20-Poly1305, Argon2id, HKDF-SHA-256, SHA-256, Ed25519). Nothing is invented. Verify it yourself: <https://github.com/UTSAVS26/Klyvren/blob/main/docs/VERIFY.md>.

Licence: MIT or Apache-2.0, at your option.
