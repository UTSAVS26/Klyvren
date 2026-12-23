# Fuzz targets

Each target feeds random bytes to a function that parses untrusted input and checks it never panics.

| Target | Function |
|---|---|
| `parse_blob` | the blob parser in `klyvren-format` |
| `open_with_key` | opening a key-mode blob |
| `open_with_passphrase` | opening a passphrase-mode blob (with a small open policy) |

Run one locally (needs nightly Rust and `cargo install cargo-fuzz`):

```
cargo +nightly fuzz run parse_blob -- -max_total_time=60
```

CI runs all three for a few minutes every week (`.github/workflows/fuzz.yml`). A crash is saved under `fuzz/artifacts/`; commit the file as a regression input.
