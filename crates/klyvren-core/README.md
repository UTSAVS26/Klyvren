# klyvren-core

The implementation behind [`klyvren`](https://crates.io/crates/klyvren): sealing with a key or a passphrase, SHA-256, key derivation and Ed25519 signatures, plus a built-in self-test (`run_self_test`) that checks the build against published test vectors made by an independent implementation.

Most programs should depend on the `klyvren` crate instead.

> **Experimental. Not independently audited.**

Licence: MIT or Apache-2.0, at your option.
