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
        pw.as_str(),
        "--input",
        sealed.as_str(),
    ];
    for limit in [
        ["--max-iterations", "3"],
        ["--max-lanes", "1"],
        ["--max-memory-mib", "18"],
    ] {
        let mut args = base.to_vec();
        args.extend(limit);
        let out = klyvren(&args);
        assert!(!out.status.success(), "{limit:?} must refuse the blob");
        assert!(out.stdout.is_empty());
    }
    let open = klyvren(&base);
    assert_eq!(open.stdout, b"hello");
}

#[test]
fn argon2_cost_options_need_a_passphrase_and_valid_values() {
    let dir = TempDir::new().unwrap();
    let (key, plain, pw) = (path(&dir, "k"), path(&dir, "p"), path(&dir, "pw"));
    std::fs::write(&plain, b"x").unwrap();
    std::fs::write(&pw, b"pw\n").unwrap();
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
        &plain,
        "--iterations",
        "3",
    ]);
    assert_eq!(with_key.status.code(), Some(2), "usage error");
    let too_weak = klyvren(&[
        "seal",
        "--passphrase",
        "--passphrase-file",
        &pw,
        "--input",
        &plain,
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
