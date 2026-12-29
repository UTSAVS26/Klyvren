# Contributing to Klyvren

Thanks for helping. Klyvren is a security project, so the rules are stricter than usual.

## Ground rules

- **No new cryptographic primitives.** We use vetted RustCrypto crates. Design effort goes into nonces, keys, secret handling, constant time and the API.
- **Security bugs go to the private channel** in [SECURITY.md](SECURITY.md), never to public issues.
- **One change per pull request**, with tests. Small is better.
- Every pull request must pass CI: fmt, clippy (`-D warnings`), tests on Linux, macOS and Windows, MSRV, cargo-deny, cargo-audit, and docs.
- Library code may not use `unwrap`, `expect`, `panic!`, indexing, or unchecked arithmetic. Return an error instead. Tests may.
- No `unsafe` code. The single reviewed exception (memory locking) is added in a later phase.
- Open an issue to discuss before changing a design choice (see "Fixed design choices" in the README).

## Local checks

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

## Commits

Use a short imperative subject, for example `fix: reject empty context`. Signed commits are required on `main` for everyone except repository admins.

## Licence

By contributing you agree that your work is licensed under `Apache-2.0 OR MIT`, as in the README.
