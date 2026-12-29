// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End-to-end tests: run the real `klyvren` program and check what it does.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

fn klyvren(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_klyvren"))
        .args(args)
        .output()
        .unwrap()
}

fn path(dir: &TempDir, name: &str) -> String {
    dir.path().join(name).to_string_lossy().into_owned()
}

fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

#[test]
fn self_test_passes() {
    let out = klyvren(&["self-test"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("self-test passed"));
}

#[test]
fn hash_matches_the_known_answer() {
    let dir = TempDir::new().unwrap();
    let file = path(&dir, "abc.txt");
    std::fs::write(&file, b"abc").unwrap();
    let out = klyvren(&["hash", "--input", &file]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn seal_and_open_with_a_key_file() {
    let dir = TempDir::new().unwrap();
    let (key, plain, sealed, opened) = (
        path(&dir, "k"),
        path(&dir, "p"),
        path(&dir, "s"),
        path(&dir, "o"),
    );
    std::fs::write(&plain, b"top secret").unwrap();
    assert!(
        klyvren(&["generate-key", "--output", &key])
            .status
            .success()
    );
    let seal = klyvren(&[
        "seal",
        "--key-file",
        &key,
        "--input",
        &plain,
        "--output",
        &sealed,
        "--context",
        "c",
    ]);
    assert!(seal.status.success());
    let open = klyvren(&[
        "open",
        "--key-file",
        &key,
        "--input",
        &sealed,
        "--output",
        &opened,
        "--context",
        "c",
    ]);
    assert!(open.status.success());
    assert_eq!(std::fs::read(&opened).unwrap(), b"top secret");
}

#[test]
fn failures_to_open_all_look_the_same() {
    let dir = TempDir::new().unwrap();
    let (key, other, plain, sealed) = (
        path(&dir, "k"),
        path(&dir, "k2"),
        path(&dir, "p"),
        path(&dir, "s"),
    );
    std::fs::write(&plain, b"data").unwrap();
    klyvren(&["generate-key", "--output", &key]);
    klyvren(&["generate-key", "--output", &other]);
    klyvren(&[
        "seal",
        "--key-file",
        &key,
        "--input",
        &plain,
        "--output",
        &sealed,
        "--context",
        "c",
    ]);

    let wrong_key = klyvren(&[
        "open",
        "--key-file",
        &other,
        "--input",
        &sealed,
        "--context",
        "c",
    ]);
    let wrong_context = klyvren(&[
        "open",
        "--key-file",
        &key,
        "--input",
        &sealed,
        "--context",
        "x",
    ]);
    let mut tampered = std::fs::read(&sealed).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let bad = path(&dir, "bad");
    std::fs::write(&bad, tampered).unwrap();
    let tamper = klyvren(&[
        "open",
        "--key-file",
        &key,
        "--input",
        &bad,
        "--context",
        "c",
    ]);

    for out in [&wrong_key, &wrong_context, &tamper] {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty(), "no plaintext may be printed");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).trim(),
            "klyvren: operation failed"
        );
    }
}

#[test]
fn seal_and_open_with_a_passphrase_file() {
    let dir = TempDir::new().unwrap();
    let (pw, plain, sealed) = (path(&dir, "pw"), path(&dir, "p"), path(&dir, "s"));
    std::fs::write(&pw, b"correct horse\n").unwrap();
    std::fs::write(&plain, b"hello").unwrap();
    let seal = klyvren(&[
        "seal",
        "--passphrase",
        "--passphrase-file",
        &pw,
        "--input",
        &plain,
        "--output",
        &sealed,
    ]);
    assert!(seal.status.success());
    let open = klyvren(&[
        "open",
        "--passphrase",
        "--passphrase-file",
        &pw,
        "--input",
        &sealed,
    ]);
    assert_eq!(open.stdout, b"hello");
    let inspect = klyvren(&["inspect", "--input", &sealed]);
    assert!(String::from_utf8_lossy(&inspect.stdout).contains("passphrase"));
}

#[test]
fn argon2_cost_options_are_stored_and_enforced_on_open() {
    let directory = TempDir::new().unwrap();
    let (passphrase_file, plaintext_file, sealed) = (
        path(&directory, "passphrase_file"),
        path(&directory, "plaintext"),
        path(&directory, "sealed_file"),
    );
    std::fs::write(&passphrase_file, b"correct horse\n").unwrap();
    std::fs::write(&plaintext_file, b"hello").unwrap();
    let seal = klyvren(&[
        "seal",
        "--passphrase",
        "--passphrase-file",
        &passphrase_file,
        "--input",
        &plaintext_file,
        "--output",
        &sealed,
        "--memory-mib",
        "19",
        "--iterations",
        "4",
        "--lanes",
        "2",
    ]);
    assert!(
        seal.status.success(),
        "{}",
        String::from_utf8_lossy(&seal.stderr)
    );
    let base = [
        "open",
        "--passphrase",
        "--passphrase-file",
        passphrase_file.as_str(),
        "--input",
        sealed.as_str(),
    ];
    for limit in [
        ["--max-iterations", "3"],
        ["--max-lanes", "1"],
        ["--max-memory-mib", "18"],
    ] {
        let mut arguments = base.to_vec();
        arguments.extend(limit);
        let out = klyvren(&arguments);
        assert!(!out.status.success(), "{limit:?} must refuse the blob");
        assert!(out.stdout.is_empty());
    }
    let open = klyvren(&base);
    assert_eq!(open.stdout, b"hello");
}

#[test]
fn argon2_cost_options_need_a_passphrase_and_valid_values() {
    let directory = TempDir::new().unwrap();
    let (key, plaintext_file, passphrase_file) = (
        path(&directory, "key_file"),
        path(&directory, "plaintext"),
        path(&directory, "passphrase_file"),
    );
    std::fs::write(&plaintext_file, b"x").unwrap();
    std::fs::write(&passphrase_file, b"passphrase_file\n").unwrap();
    assert!(
        klyvren(&["generate-key", "--output", &key])
            .status
            .success()
    );
    let with_key = klyvren(&[
        "seal",
        "--key-file",
        &key,
        "--input",
        &plaintext_file,
        "--iterations",
        "3",
    ]);
    assert_eq!(with_key.status.code(), Some(2), "usage error");
    let too_weak = klyvren(&[
        "seal",
        "--passphrase",
        "--passphrase-file",
        &passphrase_file,
        "--input",
        &plaintext_file,
        "--memory-mib",
        "1",
    ]);
    assert!(!too_weak.status.success());
    assert!(
        too_weak.stdout.is_empty(),
        "nothing is written for a refused setting"
    );
}

#[test]
fn sign_and_verify() {
    let dir = TempDir::new().unwrap();
    let (secret, public, msg, sig) = (
        path(&dir, "sk"),
        path(&dir, "vk"),
        path(&dir, "m"),
        path(&dir, "sig"),
    );
    std::fs::write(&msg, b"release").unwrap();
    assert!(
        klyvren(&[
            "generate-signing-key",
            "--secret-output",
            &secret,
            "--public-output",
            &public
        ])
        .status
        .success()
    );
    assert!(
        klyvren(&[
            "sign",
            "--signing-key-file",
            &secret,
            "--input",
            &msg,
            "--output",
            &sig,
            "--context",
            "c"
        ])
        .status
        .success()
    );
    let good = klyvren(&[
        "verify",
        "--verifying-key-file",
        &public,
        "--signature-file",
        &sig,
        "--input",
        &msg,
        "--context",
        "c",
    ]);
    assert!(good.status.success());
    let bad = klyvren(&[
        "verify",
        "--verifying-key-file",
        &public,
        "--signature-file",
        &sig,
        "--input",
        &msg,
        "--context",
        "other",
    ]);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn derive_key_writes_a_different_key() {
    let dir = TempDir::new().unwrap();
    let (key, derived) = (path(&dir, "k"), path(&dir, "d"));
    klyvren(&["generate-key", "--output", &key]);
    assert!(
        klyvren(&[
            "derive-key",
            "--key-file",
            &key,
            "--label",
            "db",
            "--output",
            &derived
        ])
        .status
        .success()
    );
    assert_ne!(
        std::fs::read(&key).unwrap(),
        std::fs::read(&derived).unwrap()
    );
}

#[test]
fn existing_files_are_never_overwritten() {
    let dir = TempDir::new().unwrap();
    let key = path(&dir, "k");
    assert!(
        klyvren(&["generate-key", "--output", &key])
            .status
            .success()
    );
    let before = std::fs::read(&key).unwrap();
    let again = klyvren(&["generate-key", "--output", &key]);
    assert_eq!(again.status.code(), Some(3));
    assert_eq!(std::fs::read(&key).unwrap(), before);
    assert!(exists(&key));
}

#[test]
fn key_and_passphrase_together_is_a_usage_error() {
    let out = klyvren(&["seal", "--key-file", "k", "--passphrase"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_bad_key_file_is_reported_without_echoing_its_contents() {
    let dir = TempDir::new().unwrap();
    let key = path(&dir, "k");
    std::fs::write(&key, "KLYVREN-KEY-V1 SECRETLOOKING!!").unwrap();
    let out = klyvren(&["seal", "--key-file", &key, "--input", &key]);
    assert_eq!(out.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("SECRETLOOKING"));
}

#[test]
fn input_larger_than_the_limit_is_refused_and_nothing_is_written() {
    let directory = TempDir::new().unwrap();
    let (key_file, plaintext_file, sealed_file) = (
        path(&directory, "key_file"),
        path(&directory, "plaintext_file"),
        path(&directory, "sealed_file"),
    );
    std::fs::write(&plaintext_file, vec![7_u8; 2 * 1024 * 1024]).unwrap();
    assert!(
        klyvren(&["generate-key", "--output", &key_file])
            .status
            .success()
    );
    let refused = klyvren(&[
        "seal",
        "--key-file",
        &key_file,
        "--input",
        &plaintext_file,
        "--output",
        &sealed_file,
        "--max-input-mib",
        "1",
    ]);
    assert_eq!(refused.status.code(), Some(3));
    assert!(!exists(&sealed_file), "no output for a refused input");
    let accepted = klyvren(&[
        "seal",
        "--key-file",
        &key_file,
        "--input",
        &plaintext_file,
        "--output",
        &sealed_file,
        "--max-input-mib",
        "2",
    ]);
    assert!(accepted.status.success());
}

#[test]
fn damaged_or_mismatched_input_never_leaves_output_behind() {
    let directory = TempDir::new().unwrap();
    let (key_file, other_key_file, plaintext_file, sealed_file) = (
        path(&directory, "key_file"),
        path(&directory, "other_key_file"),
        path(&directory, "plaintext_file"),
        path(&directory, "sealed_file"),
    );
    std::fs::write(&plaintext_file, b"important data").unwrap();
    for key in [&key_file, &other_key_file] {
        assert!(klyvren(&["generate-key", "--output", key]).status.success());
    }
    assert!(
        klyvren(&[
            "seal",
            "--key-file",
            &key_file,
            "--input",
            &plaintext_file,
            "--output",
            &sealed_file,
        ])
        .status
        .success()
    );
    let sealed_bytes = std::fs::read(&sealed_file).unwrap();

    let truncated_file = path(&directory, "truncated_file");
    std::fs::write(&truncated_file, &sealed_bytes[..sealed_bytes.len() - 5]).unwrap();
    let mut flipped_bytes = sealed_bytes.clone();
    let last_index = flipped_bytes.len() - 1;
    flipped_bytes[last_index] ^= 1;
    let flipped_file = path(&directory, "flipped_file");
    std::fs::write(&flipped_file, &flipped_bytes).unwrap();

    let cases = [
        (&truncated_file, &key_file),
        (&flipped_file, &key_file),
        (&sealed_file, &other_key_file),
    ];
    for (index, (input_file, key)) in cases.into_iter().enumerate() {
        let output_file = path(&directory, &format!("opened_{index}"));
        let result = klyvren(&[
            "open",
            "--key-file",
            key,
            "--input",
            input_file,
            "--output",
            &output_file,
        ]);
        assert!(!result.status.success(), "case {index} must fail");
        assert!(result.stdout.is_empty(), "case {index} printed data");
        assert!(!exists(&output_file), "case {index} left a file behind");
    }
}

#[test]
fn writing_into_a_missing_folder_fails_cleanly() {
    let directory = TempDir::new().unwrap();
    let (key_file, plaintext_file) = (
        path(&directory, "key_file"),
        path(&directory, "plaintext_file"),
    );
    std::fs::write(&plaintext_file, b"data").unwrap();
    assert!(
        klyvren(&["generate-key", "--output", &key_file])
            .status
            .success()
    );
    let missing_output = path(&directory, "no_such_folder/sealed_file");
    let result = klyvren(&[
        "seal",
        "--key-file",
        &key_file,
        "--input",
        &plaintext_file,
        "--output",
        &missing_output,
    ]);
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
    assert!(!exists(&missing_output));
}

#[cfg(unix)]
#[test]
fn writing_into_a_read_only_folder_fails_and_leaves_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new().unwrap();
    let (key_file, plaintext_file) = (
        path(&directory, "key_file"),
        path(&directory, "plaintext_file"),
    );
    std::fs::write(&plaintext_file, b"data").unwrap();
    assert!(
        klyvren(&["generate-key", "--output", &key_file])
            .status
            .success()
    );
    let read_only_directory = directory.path().join("read_only");
    std::fs::create_dir(&read_only_directory).unwrap();
    std::fs::set_permissions(&read_only_directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let output_file = read_only_directory
        .join("sealed_file")
        .to_string_lossy()
        .into_owned();
    let result = klyvren(&[
        "seal",
        "--key-file",
        &key_file,
        "--input",
        &plaintext_file,
        "--output",
        &output_file,
    ]);
    // Restore access so the temporary folder can be removed.
    std::fs::set_permissions(&read_only_directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A user who can ignore folder permissions (root) can still write; only check the refusal otherwise.
    if !exists(&output_file) {
        assert_eq!(result.status.code(), Some(3));
        assert!(
            std::fs::read_dir(&read_only_directory)
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[test]
fn inspect_reads_only_the_front_of_the_file() {
    let directory = TempDir::new().unwrap();
    let (key_file, plaintext_file, sealed_file, front_file) = (
        path(&directory, "key_file"),
        path(&directory, "plaintext_file"),
        path(&directory, "sealed_file"),
        path(&directory, "front_file"),
    );
    std::fs::write(&plaintext_file, vec![1_u8; 1000]).unwrap();
    assert!(
        klyvren(&["generate-key", "--output", &key_file])
            .status
            .success()
    );
    assert!(
        klyvren(&[
            "seal",
            "--key-file",
            &key_file,
            "--input",
            &plaintext_file,
            "--output",
            &sealed_file,
        ])
        .status
        .success()
    );
    let sealed_bytes = std::fs::read(&sealed_file).unwrap();
    // Only the header and the nonce: not a complete blob, but enough to inspect.
    std::fs::write(&front_file, &sealed_bytes[..33]).unwrap();
    let result = klyvren(&["inspect", "--input", &front_file]);
    let text = String::from_utf8_lossy(&result.stdout).into_owned();
    assert!(result.status.success(), "{text}");
    assert!(text.contains("mode: key"));
    assert!(text.contains("total size: 33 bytes"));
    let whole = klyvren(&["inspect", "--input", &sealed_file]);
    assert!(
        String::from_utf8_lossy(&whole.stdout)
            .contains(&format!("total size: {} bytes", sealed_bytes.len()))
    );
}

#[test]
fn a_failed_open_never_prints_the_passphrase_or_the_data() {
    let directory = TempDir::new().unwrap();
    let right_passphrase_file = path(&directory, "right");
    let wrong_passphrase_file = path(&directory, "wrong");
    let plain = path(&directory, "plain");
    let sealed = path(&directory, "sealed");
    std::fs::write(&right_passphrase_file, b"RIGHTSECRETWORDS\n").unwrap();
    std::fs::write(&wrong_passphrase_file, b"WRONGSECRETWORDS\n").unwrap();
    std::fs::write(&plain, b"PLAINTEXTMARKER").unwrap();
    let seal = klyvren(&[
        "seal",
        "--passphrase",
        "--passphrase-file",
        &right_passphrase_file,
        "--input",
        &plain,
        "--output",
        &sealed,
    ]);
    assert!(seal.status.success());
    let open = klyvren(&[
        "open",
        "--passphrase",
        "--passphrase-file",
        &wrong_passphrase_file,
        "--input",
        &sealed,
    ]);
    assert_eq!(open.status.code(), Some(1));
    assert!(open.stdout.is_empty());
    let message = String::from_utf8_lossy(&open.stderr).into_owned();
    assert_eq!(message.trim(), "klyvren: operation failed");
    assert!(!message.contains("SECRETWORDS"));
    assert!(!message.contains("PLAINTEXTMARKER"));
}
