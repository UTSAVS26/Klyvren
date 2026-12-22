# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Pre-release versions may change without notice.

## [0.1.0-alpha.1] - unreleased

First pre-release. Experimental and not independently audited.

### Added
- Sealing with a 32-byte key and with a passphrase (XChaCha20-Poly1305, Argon2id), with an authenticated header and caller-supplied context.
- SHA-256, labelled key derivation (HKDF-SHA-256) and Ed25519 signatures bound to a context.
- Rust crates `klyvren`, `klyvren-core`, `klyvren-format` and `klyvren-cli` (the `klyvren` program), and the Python package `klyvren`.
- Published test vectors, a built-in self-test, and an independent Python checker (`tools/verify_vectors.py`).
- Format specification, threat model and verification guide in `docs/`.
