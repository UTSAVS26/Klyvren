# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Pre-release versions may change without notice.

## [0.1.0-alpha.1] - 2026-12-22

First pre-release. Experimental and not independently audited. Published to crates.io (`klyvren`, `klyvren-core`, `klyvren-format`, `klyvren-cli`) and PyPI (`klyvren`).

### Added
- Sealing with a 32-byte key and with a passphrase (XChaCha20-Poly1305, Argon2id), with an authenticated header and caller-supplied context.
- SHA-256, labelled key derivation (HKDF-SHA-256) and Ed25519 signatures bound to a context.
- Rust crates `klyvren`, `klyvren-core`, `klyvren-format` and `klyvren-cli` (the `klyvren` program), and the Python package `klyvren`.
- Published test vectors, a built-in self-test, and an independent Python checker (`tools/verify_vectors.py`).
- Format specification, threat model and verification guide in `docs/`.

### Known limitations
- No independent security review yet. Do not use it to protect real secrets.
- Ed25519 signatures are not resistant to quantum computers. A hybrid suite is planned; the file format reserves room for it.
- Python cannot wipe keys from memory.
- No forward secrecy, no rollback protection, and no independent constant-time claim (see `docs/THREAT_MODEL.md`).
