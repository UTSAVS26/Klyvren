# Fuzz targets

Each target feeds random bytes to a function that parses untrusted input and checks it never panics.

| Target | Function |
|---|---|
| `parse_blob` | the blob parser in `klyvren-format` |
| `parse_header` | the header-only parser in `klyvren-format` (must agree with `parse_blob`) |
| `open_with_key` | opening a key-mode blob |
| `open_with_passphrase` | opening a passphrase-mode blob (with a small open policy) |

Run one locally (needs nightly Rust and `cargo install cargo-fuzz`):

```
cargo +nightly fuzz run parse_blob -- -max_total_time=60
```

CI runs all four for a few minutes every week (`.github/workflows/fuzz.yml`). A crash is saved under `fuzz/artifacts/`; commit the file as a regression input.

## Regression inputs

`fuzz/regressions/` holds inputs that must always be refused without a panic: hand-made hostile blobs, and any crashing input the fuzzer has found (copy it from `fuzz/artifacts/<target>/` into this folder). The ordinary test `crates/klyvren-core/tests/fuzz_regressions.rs` replays every file in it through the parsers and both open functions on every `cargo test`, so a fixed crash cannot come back.
