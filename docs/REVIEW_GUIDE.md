# Guide for reviewers

Status: 0.1.0-rc.1, release candidate, not independently reviewed. This page lets an outside reviewer start without asking questions: what is in scope, how to build and run every check, which test or review stands behind each claim, where an attack is most likely to succeed, and how to report what is found.

## 1. Scope

In scope:
- The file format in [FORMAT.md](FORMAT.md) and its reference implementation in `crates/klyvren-format` and `crates/klyvren-core`.
- The claims C1 to C11 in [THREAT_MODEL.md](THREAT_MODEL.md), and the non-goals in its section 4 (a non-goal that should be a goal is a finding).
- The command-line tool (`crates/klyvren-cli`) and the Python package (`crates/klyvren-python`), as users of the library.
- The test vectors (`crates/klyvren-core/vectors/vectors.json`) and the independent checker `tools/verify_vectors.py`.
- The release and continuous-integration configuration in `.github/workflows/`.

Out of scope:
- The algorithms themselves and the third-party crates that implement them (XChaCha20-Poly1305, Argon2id, HKDF, SHA-256, Ed25519). Problems there belong with those projects; Klyvren should be told as well.
- Attacks that need a compromised machine, side channels beyond what those crates provide, and denial of service by inputs that a function documents as unbounded. See [SECURITY.md](../SECURITY.md).

## 2. Build and run every check

Needed: Rust (the exact version is pinned in `rust-toolchain.toml`; the minimum supported version is 1.98) and Python 3.9 or later with `maturin` and `pytest`.

| What | Command | What it covers |
|---|---|---|
| Everything at once | `bash scripts/check.sh` | formatting, lints, tests, documentation, the minimum Rust version, dependency policy and advisories, the package dry run, the test vectors, the Python tests and the interoperability check |
| Rust tests | `cargo test --workspace --all-targets --locked` | unit tests, property tests (`proptest`), command-line tests |
| Test vectors, two ways | `klyvren self-test` and `python tools/verify_vectors.py` | the build and an independent implementation both agree with the published vectors; [VERIFY.md](VERIFY.md) explains how |
| Python tests | in `crates/klyvren-python`: `maturin develop --release`, then `pytest tests` | the Python package |
| Interoperability | `python -I tools/check_interoperability.py <path to the built klyvren program>` | the command line and Python read each other's sealed files |
| Fuzzing | in `fuzz/` with a nightly Rust toolchain and `cargo install cargo-fuzz`: `cargo +nightly fuzz run <target> -- -max_total_time=300` | the targets `parse_blob`, `open_with_key` and `open_with_passphrase` (see `fuzz/README.md`). The weekly workflow `.github/workflows/fuzz.yml` runs them in CI and a manual run can set the duration |
| Benchmarks | `cargo bench -p klyvren-core` | speed only, no security claim |

## 3. Which check stands behind which claim

Names are Rust test functions unless a different kind is stated. The paths are relative to `crates/`.

| Claim | Where it is checked | Gaps |
|---|---|---|
| C1 Confidentiality | `vectors.json` sealing cases, reproduced by `tools/verify_vectors.py`; the cipher is the RustCrypto implementation | Rests on the cipher; there is no test that could show confidentiality |
| C2 Any change is detected | `every_single_byte_change_and_truncation_is_rejected` (`klyvren-core/src/sealing/key_sealing.rs`); `tampering_with_any_byte_is_rejected` (`passphrase_sealing.rs`); `changing_any_single_bit_of_a_blob_makes_opening_fail` and `opening_arbitrary_bytes_never_panics_and_never_succeeds` (`klyvren-core/tests/properties.rs`); `every_truncation_is_rejected` and `changing_any_byte_never_panics` (`klyvren-format/src/blob/sealed_blob.rs`); the failing cases in the vectors; the fuzz targets | Fuzz runs have so far been short; a longer run before each release is on the release checklist in [PUBLISHING.md](PUBLISHING.md) |
| C3 Context is bound | `wrong_key_and_wrong_context_fail_identically` and `wrong_passphrase_and_context_fail_identically`; `a_different_context_never_opens_the_blob` (`klyvren-core/tests/properties.rs`); `test_seal_open_roundtrip_and_context` (Python) | |
| C4 The header is authenticated (redundantly today; see the threat model) | `the_tag_covers_every_byte_of_the_header_and_the_context` (`klyvren-core/tests/header_is_authenticated.rs`); `key_mode_header_bytes_are_fixed_except_the_mode` and `passphrase_mode_header_bytes_are_fixed_except_the_mode_settings_and_salt` (`klyvren-format/tests/header_bytes_are_fixed_or_key_inputs.rs`); `unknown_header_fields_are_rejected` (`klyvren-format`); `key_mode_blob_does_not_open_as_passphrase_and_vice_versa` (`passphrase_sealing.rs`); `layout_is_header_then_length_then_context` (`associated_data.rs`); the vectors | |
| C5 Argon2 settings cannot be weakened or inflated | `out_of_limit_password_params_are_rejected_at_parse` and `floors_and_ceilings_are_inclusive` (`klyvren-format`); `too_weak_or_too_heavy_settings_are_refused`, `a_blob_with_weakened_header_is_rejected_on_open`, `a_blob_above_the_open_policy_is_refused_before_argon2_runs`, `a_custom_policy_can_allow_or_refuse` (`passphrase_sealing.rs`); `a_header_rewritten_outside_the_limits_does_not_parse` and `a_header_rewritten_outside_the_limits_is_refused_before_argon2_runs` (`klyvren-core/tests/weakened_header_refusal.rs`; the older `a_blob_with_weakened_header_is_rejected_on_open` has a zero tag and would fail authentication whatever its header said); `test_passphrase_cost_settings_and_open_limit` and `test_open_limits_for_iterations_and_lanes` (Python); `argon2_cost_options_are_stored_and_enforced_on_open` (`klyvren-cli/tests/command_line.rs`) | |
| C6 Nonces are never reused through the API | Code review: only crate-private functions take a nonce (see [KEY_LIFECYCLE.md](KEY_LIFECYCLE.md) section 7). The test `two_seals_of_the_same_data_differ` (`key_sealing.rs`) checks one pair of key-mode seals; `ten_thousand_seals_never_repeat_a_nonce` (`key_sealing.rs`) checks many key-mode nonces for distinctness | Passphrase mode draws its nonce through the same function and has no distinctness test of its own |
| C7 All failures look the same | `wrong_key_and_wrong_context_fail_identically`, `wrong_passphrase_and_context_fail_identically`; `every_way_of_failing_to_open_gives_the_same_error_and_text` (`klyvren-core/tests/open_failures_indistinguishable.rs`); `failures_to_open_all_look_the_same` (`klyvren-cli/tests/command_line.rs`); `test_all_open_failures_look_the_same` (Python) | |
| C8 Secrets are wiped and never printed | `debug_output_hides_the_secret` (`klyvren-core/src/keys/key.rs`); `debug_output_hides_key_material` (`signing.rs`); `a_bad_key_file_is_reported_without_echoing_its_contents` (command line). Wiping is by the `Drop` implementations of `Key` and `SigningKey` | There is no test that memory is actually overwritten; wiping is checked by code review only, and it is best effort |
| C9 Signatures are bound to their context | `wrong_context_message_key_or_signature_fail` and `context_and_message_cannot_be_shifted_into_each_other` (`signing.rs`); `signatures_verify_only_for_the_same_message_and_context` (`klyvren-core/tests/properties.rs`); strict verification by `klyvren-core/tests/strict_signatures.rs` (a shifted `S`, small-order keys, non-canonical `R`) and the `signature_must_fail` vectors, which `klyvren-core/tests/published_vectors.rs` and `tools/verify_vectors.py` check; the vectors | |
| C10 The random source is the operating system's, and failure fails closed | Code review of `klyvren-core/src/random.rs` and its callers. `two_draws_differ` checks only that two draws differ. `failed_random_source_gives_no_bytes`, `sealing_fails_if_the_random_source_fails` and `passphrase_sealing_fails_if_the_random_source_fails` inject a failing source | Key and signing key generation call the random function directly and are covered by code review only |
| C11 File handling of the command line | `a_new_file_is_written_whole_and_leaves_no_temporary_file`, `an_existing_file_is_never_overwritten_and_nothing_is_left_behind`, `a_symbolic_link_at_the_output_path_is_never_followed` and the owner-only permission test (`klyvren-cli/src/files/file_io.rs`; the permission and symbolic link tests run only on Unix, so they run in continuous integration on Linux and macOS); `existing_files_are_never_overwritten`, `damaged_or_mismatched_input_never_leaves_output_behind`, `writing_into_a_missing_folder_fails_cleanly` (`klyvren-cli/tests/command_line.rs`) | On Windows the owner-only rule is not applied; the folder's permissions govern |

## 4. Where an attack is most likely to succeed

1. **The parser** (`klyvren-format/src/header`, `blob`). Look for a length that is trusted before it is checked, an integer that overflows, a blob that parses differently under `parse_header` and `parse_blob`, or a field that is not authenticated. `parse_header` reads only the front of a blob.
2. **Argon2 limits.** The settings in a blob are used before the blob is authenticated. Look for a combination that passes the format and the open policy but is still very expensive, or one that gets under the floor. Every limit is listed in [LIMITS.md](LIMITS.md).
3. **The signature input** (`klyvren-core/src/signing.rs`). The signed bytes are a fixed tag, a zero byte, the context length, the context and the message. Look for two different (context, message) pairs that give the same bytes, and for any path that does not use strict verification.
4. **Nonce and randomness handling.** Look for any route by which a caller, a test hook or a default could choose or repeat a nonce, or for a random-source failure that is ignored.
5. **File writing in the command line** (`klyvren-cli/src/files/file_io.rs`). Look for a race between the check and the write, a symbolic link or hard link trick, a partial file left behind, or a secret written with wider permissions than intended.
6. **Passphrase handling.** The command line and the Python package normalise text passphrases to Unicode NFKC; the library does not. Look for a case where two inputs that should match do not, or where a passphrase is logged or kept longer than needed.
7. **The release process.** The release workflow's checks of the tag, the signed commit and the approval steps.

## 5. Known limits of the checks

- The independent Python implementation (`tools/klyvren_reference.py`) can only run Argon2 with one lane, so the test vectors cross-check one-lane passphrase blobs only. Blobs with more lanes are tested against the Rust code, and the limits on lanes are covered by tests, but no second implementation confirms the bytes.
- The check that memory is wiped when a key is dropped is a code review, not a test.
- No timing test of any kind has been done (see the threat model, section 4).

## 6. Reporting findings

Report a vulnerability privately, as described in [SECURITY.md](../SECURITY.md). Ordinary questions, documentation errors without security impact and suggestions for the threat model can be opened as public issues. Include the version or commit, steps to reproduce and the effect expected. A written review is welcome in any form; it will be credited unless the reviewer prefers otherwise.
