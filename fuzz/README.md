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

CI runs all four (`.github/workflows/fuzz.yml`):

| When | Time per target |
|---|---|
| Pull request that changes the format or core crates, `fuzz/`, `Cargo.lock` or the workflow | 5 minutes |
| Merge into `main` | 20 minutes |
| Merge into a release branch (`release/**`, for example `release/1.0.0`) | 15 minutes |
| The 1st and 15th of each month | 50 minutes, with a table in the run summary and an issue if a target crashes |
| By hand: `gh workflow run fuzz.yml -f duration_seconds=3000` | as chosen |

What the fuzzer learned is cached between runs, so a short run continues from the long one. A crash is saved as the artifact `fuzz-crash-TARGET` of the run (and under `fuzz/artifacts/` locally); commit the file as a regression input.

## Regression inputs

`fuzz/regressions/` holds inputs that must always be refused without a panic: hand-made hostile blobs, and any crashing input the fuzzer has found (copy it from `fuzz/artifacts/<target>/` into this folder). The ordinary test `crates/klyvren-core/tests/fuzz_regressions.rs` replays every file in it through the parsers and both open functions on every `cargo test`, so a fixed crash cannot come back.
