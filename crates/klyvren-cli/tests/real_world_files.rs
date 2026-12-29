// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The command-line tool on the kinds of files people really have: empty,
//! one byte, binary, large, with spaces and non-English letters in the name,
//! and several programs writing to the same output at once.
//!
//! The 100 MiB test is marked `#[ignore]` so an ordinary `cargo test` stays
//! fast. Run it with `cargo test -p klyvren-cli --test real_world_files -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use tempfile::TempDir;

const LARGE_FILE_BYTES: usize = 100 * 1024 * 1024;
const WRITER_COUNT: usize = 8;
const WRITER_ROUNDS: usize = 5;

fn klyvren_command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_klyvren"))
}

fn klyvren(arguments: &[&Path]) -> Output {
    klyvren_command().args(arguments).output().unwrap()
}

fn text(value: &str) -> PathBuf {
    PathBuf::from(value)
}

fn make_key(directory: &TempDir) -> PathBuf {
    let key = directory.path().join("the key.key");
    let output = klyvren(&[&text("generate-key"), &text("--output"), &key]);
    assert!(output.status.success());
    key
}

/// Seal `plain_path` to `sealed_path` with the key, open it again, and check
/// that the bytes are identical.
fn assert_round_trip_with_key(key: &Path, plain_path: &Path, sealed_path: &Path) {
    let sealed = klyvren(&[
        &text("seal"),
        &text("--key-file"),
        key,
        &text("--input"),
        plain_path,
        &text("--output"),
        sealed_path,
        &text("--context"),
        &text("real world"),
    ]);
    assert!(sealed.status.success(), "seal failed for {plain_path:?}");
    let reopened = klyvren(&[
        &text("open"),
        &text("--key-file"),
        key,
        &text("--input"),
        sealed_path,
        &text("--context"),
        &text("real world"),
    ]);
    assert!(reopened.status.success(), "open failed for {plain_path:?}");
    assert_eq!(reopened.stdout, fs::read(plain_path).unwrap());
}

#[test]
fn an_empty_file_and_a_one_byte_file_round_trip() {
    let directory = TempDir::new().unwrap();
    let key = make_key(&directory);
    for (name, bytes) in [("empty", Vec::new()), ("one byte", vec![0x00])] {
        let plain = directory.path().join(name);
        fs::write(&plain, &bytes).unwrap();
        let sealed = directory.path().join(format!("{name}.sealed"));
        assert_round_trip_with_key(&key, &plain, &sealed);
    }
}

#[test]
fn a_binary_file_with_every_byte_value_round_trips() {
    let directory = TempDir::new().unwrap();
    let key = make_key(&directory);
    let plain = directory.path().join("every byte.bin");
    let bytes: Vec<u8> = (0..4096_u32).map(|index| (index % 256) as u8).collect();
    fs::write(&plain, &bytes).unwrap();
    assert_round_trip_with_key(&key, &plain, &directory.path().join("every byte.sealed"));
}

#[test]
fn file_names_with_spaces_and_non_english_letters_work() {
    let directory = TempDir::new().unwrap();
    let key = make_key(&directory);
    for name in [
        "my notes 2026.txt",
        "relatório final.txt",
        "日本語のメモ.txt",
        "заметки.txt",
        "emoji 🔐 file.txt",
    ] {
        let plain = directory.path().join(name);
        fs::write(&plain, format!("contents of {name}")).unwrap();
        let sealed = directory.path().join(format!("{name}.sealed"));
        assert_round_trip_with_key(&key, &plain, &sealed);
    }
}

#[test]
fn a_context_with_non_english_letters_must_match_exactly() {
    let directory = TempDir::new().unwrap();
    let key = make_key(&directory);
    let plain = directory.path().join("plain.txt");
    let sealed = directory.path().join("plain.sealed");
    fs::write(&plain, b"data").unwrap();
    let seal = klyvren(&[
        &text("seal"),
        &text("--key-file"),
        &key,
        &text("--input"),
        &plain,
        &text("--output"),
        &sealed,
        &text("--context"),
        &text("заказ №42"),
    ]);
    assert!(seal.status.success());
    let same = klyvren(&[
        &text("open"),
        &text("--key-file"),
        &key,
        &text("--input"),
        &sealed,
        &text("--context"),
        &text("заказ №42"),
    ]);
    assert_eq!(same.stdout, b"data");
    let different = klyvren(&[
        &text("open"),
        &text("--key-file"),
        &key,
        &text("--input"),
        &sealed,
        &text("--context"),
        &text("заказ №43"),
    ]);
    assert_eq!(different.status.code(), Some(1));
}

#[test]
fn an_empty_and_a_one_byte_file_round_trip_with_a_passphrase() {
    let directory = TempDir::new().unwrap();
    let passphrase_file = directory.path().join("passphrase file.txt");
    fs::write(&passphrase_file, "pässwörd with spaces\n").unwrap();
    for (name, bytes) in [("empty", Vec::new()), ("one byte", vec![0xFF])] {
        let plain = directory.path().join(name);
        let sealed = directory.path().join(format!("{name}.sealed"));
        fs::write(&plain, &bytes).unwrap();
        let seal = klyvren(&[
            &text("seal"),
            &text("--passphrase"),
            &text("--passphrase-file"),
            &passphrase_file,
            &text("--memory-mib"),
            &text("19"),
            &text("--iterations"),
            &text("2"),
            &text("--input"),
            &plain,
            &text("--output"),
            &sealed,
        ]);
        assert!(seal.status.success());
        let open = klyvren(&[
            &text("open"),
            &text("--passphrase"),
            &text("--passphrase-file"),
            &passphrase_file,
            &text("--input"),
            &sealed,
        ]);
        assert_eq!(open.stdout, bytes);
    }
}

/// Start `WRITER_COUNT` programs at nearly the same moment, all sealing to
/// one output path, and return their results.
fn seal_to_one_path_from_many_programs(key: &Path, plain: &Path, output: &Path) -> Vec<Output> {
    let children: Vec<Child> = (0..WRITER_COUNT)
        .map(|_| {
            klyvren_command()
                .args([
                    text("seal"),
                    text("--key-file"),
                    key.to_path_buf(),
                    text("--input"),
                    plain.to_path_buf(),
                    text("--output"),
                    output.to_path_buf(),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    children
        .into_iter()
        .map(|child| child.wait_with_output().unwrap())
        .collect()
}

#[test]
fn programs_writing_to_the_same_output_leave_exactly_one_whole_file() {
    let directory = TempDir::new().unwrap();
    let key = make_key(&directory);
    let plain = directory.path().join("plain.txt");
    fs::write(&plain, vec![0x42; 256 * 1024]).unwrap();
    for round in 0..WRITER_ROUNDS {
        let folder = directory.path().join(format!("round {round}"));
        fs::create_dir(&folder).unwrap();
        let output = folder.join("shared.sealed");
        let results = seal_to_one_path_from_many_programs(&key, &plain, &output);
        let succeeded = results
            .iter()
            .filter(|result| result.status.code() == Some(0))
            .count();
        let refused = results
            .iter()
            .filter(|result| result.status.code() == Some(3))
            .count();
        assert_eq!(succeeded, 1, "exactly one writer must win");
        assert_eq!(
            refused,
            WRITER_COUNT - 1,
            "every other writer must be refused"
        );
        // Only the winner's file is left: no temporary files, no partial file.
        let names: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "leftover files: {names:?}");
        let reopened = klyvren(&[
            &text("open"),
            &text("--key-file"),
            &key,
            &text("--input"),
            &output,
        ]);
        assert!(reopened.status.success());
        assert_eq!(reopened.stdout, fs::read(&plain).unwrap());
    }
}

#[test]
#[ignore = "slow: seals and opens 100 MiB; run with --ignored"]
fn a_100_mebibyte_file_round_trips_unchanged() {
    let directory = TempDir::new().unwrap();
    let key = make_key(&directory);
    let plain = directory.path().join("large.bin");
    let bytes: Vec<u8> = (0..LARGE_FILE_BYTES)
        .map(|index| (index.wrapping_mul(31) % 251) as u8)
        .collect();
    fs::write(&plain, &bytes).unwrap();
    let sealed = directory.path().join("large.sealed");
    let seal = klyvren(&[
        &text("seal"),
        &text("--key-file"),
        &key,
        &text("--input"),
        &plain,
        &text("--output"),
        &sealed,
    ]);
    assert!(seal.status.success());
    assert_eq!(
        fs::metadata(&sealed).unwrap().len(),
        (LARGE_FILE_BYTES + 49) as u64,
        "the blob adds exactly 49 bytes in key mode"
    );
    let restored = directory.path().join("large.restored");
    let open = klyvren(&[
        &text("open"),
        &text("--key-file"),
        &key,
        &text("--input"),
        &sealed,
        &text("--output"),
        &restored,
    ]);
    assert!(open.status.success());
    assert!(fs::read(&restored).unwrap() == bytes, "the bytes changed");
}
