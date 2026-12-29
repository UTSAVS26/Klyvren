// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Replays every file in `fuzz/regressions/` through the parsers and both open
//! functions. The files are hostile inputs (hand-made, or crashes found by
//! fuzzing and fixed since), so each must be refused and none may panic.
//!
//! A crashing input found by the fuzzer is copied into that folder; from then
//! on this test fails if the crash ever comes back.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::PathBuf;

use klyvren_core::{Key, open_with_key, open_with_passphrase};
use klyvren_format::{parse_blob, parse_header};

/// The fewest seed files the folder must hold, so an accidentally emptied
/// folder makes this test fail instead of passing without checking anything.
const MINIMUM_SEED_FILE_COUNT: usize = 8;

/// The key and passphrase used to try to open each input.
const TEST_KEY_BYTES: [u8; 32] = [9; 32];
const TEST_PASSPHRASE: &[u8] = b"regression test passphrase";

fn regression_folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fuzz")
        .join("regressions")
}

#[test]
fn every_saved_hostile_input_is_refused() {
    let mut replayed_count = 0_usize;
    for entry in fs::read_dir(regression_folder()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let input = fs::read(&path).unwrap();
        let name = path.display();

        // The parsers may accept or refuse; they must not panic. The header
        // parser must accept everything the blob parser accepts.
        let header_result = parse_header(&input);
        if parse_blob(&input).is_ok() {
            assert!(header_result.is_ok(), "{name}: header parser disagrees");
        }

        // Every seed is hostile, so neither open function may succeed.
        let key = Key::from_bytes(TEST_KEY_BYTES);
        assert!(
            open_with_key(&key, &input, b"").is_err(),
            "{name}: key mode"
        );
        assert!(
            open_with_passphrase(TEST_PASSPHRASE, &input, b"").is_err(),
            "{name}: passphrase mode"
        );
        replayed_count += 1;
    }
    assert!(
        replayed_count >= MINIMUM_SEED_FILE_COUNT,
        "only {replayed_count} regression files found"
    );
}
