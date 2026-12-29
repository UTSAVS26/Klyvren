# Test vectors

`vectors.json` is language-neutral JSON. Binary values are lowercase hex. It is used by the Rust self-test (`klyvren self-test`, `klyvren.self_test()`, `run_self_test()`), by the Rust and Python tests, and by `tools/verify_vectors.py`.

It is produced by `tools/generate_vectors.py` using `tools/klyvren_reference.py`, an implementation that shares no code with the Rust crates (it uses libsodium through PyNaCl and Python's standard library). Before writing the file the generator checks its own code against published known answers (NIST SHA-256, RFC 5869 test case 1, RFC 8032 test 1). The Rust build must reproduce every byte.

| List | Each entry | A build passes if |
|---|---|---|
| `sha256` | `input`, `output` | SHA-256 of `input` equals `output` |
| `derive_key` | `parent`, `label`, `output` | `derive_key(parent, label)` equals `output` |
| `signatures` | `seed`, `public`, `context`, `message`, `signature` | the public key and the (deterministic) signature match, it verifies, and it does not verify under another context |
| `derive_key_must_fail` | `parent`, `label`, `name` | `derive_key` refuses the label (empty or over 255 bytes) |
| `signature_must_fail` | `public`, `context`, `message`, `signature`, `name` | verification fails: a signature with S shifted by the group order, a non-canonical R, or an identity (small-order) key with a forged signature |
| `seal_key` | `key`, `context`, `nonce`, `plaintext`, `blob` | sealing with the fixed `nonce` gives exactly `blob`, and opening `blob` gives `plaintext` |
| `seal_passphrase` | `passphrase`, `memory_kib`, `iterations`, `lanes`, `salt`, `context`, `nonce`, `plaintext`, `blob` | the same, with the fixed `salt` and `nonce` |
| `must_fail` | `kind` (`key` or `passphrase`), `secret`, `context`, `blob`, `name` | opening `blob` fails. The `name` is a label for humans only. Includes every single-byte flip and every truncation of a small key blob, a wrong context, wrong version, suite and mode, a non-zero `kem_len`, and Argon2 settings below the floor and above the ceiling. |

No public function accepts a nonce or salt; the fixed values exist only inside the self-test. Everything in this file is made-up test data, not a secret.
