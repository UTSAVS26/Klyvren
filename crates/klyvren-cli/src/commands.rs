// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What each command does. Each function maps one command to library calls.

use klyvren_core::{
    Key, OpenPolicy, SigningKey, derive_key, open_with_key, open_with_passphrase_and_policy,
    run_self_test, seal_with_key, seal_with_passphrase, sha256_reader, sign, verify,
};
use klyvren_format::{Header, parse_blob};

use crate::cli_args::{
    DeriveKeyArgs, GenerateKeyArgs, GenerateSigningKeyArgs, HashArgs, InspectArgs, OpenArgs,
    SealArgs, SecretSource, SignArgs, VerifyArgs,
};
use crate::cli_error::CliError;
use crate::constants::KIB_PER_MIB;
use crate::file_io::{open_input, read_input, write_output};
use crate::key_files::{
    read_key, read_signature, read_signing_key, read_verifying_key, write_key, write_signature,
    write_signing_key, write_verifying_key,
};
use crate::passphrase_input::read_passphrase;

/// `generate-key`
pub fn generate_key(args: &GenerateKeyArgs) -> Result<(), CliError> {
    write_key(&args.output, &Key::generate()?)?;
    println!("wrote key file {}", args.output.display());
    Ok(())
}

/// `generate-signing-key`
pub fn generate_signing_key(args: &GenerateSigningKeyArgs) -> Result<(), CliError> {
    let key = SigningKey::generate()?;
    write_signing_key(&args.secret_output, &key)?;
    // All or nothing: if the public key cannot be written, do not leave a
    // lone secret key behind.
    if let Err(error) = write_verifying_key(&args.public_output, &key.verifying_key()) {
        let _ = std::fs::remove_file(&args.secret_output);
        return Err(error);
    }
    println!("wrote signing key {}", args.secret_output.display());
    println!("wrote public key {}", args.public_output.display());
    Ok(())
}

/// Which way of supplying the secret the user chose.
enum Secret {
    Key(Key),
    Passphrase(zeroize::Zeroizing<Vec<u8>>),
}

fn choose_secret(source: &SecretSource, confirm: bool) -> Result<Secret, CliError> {
    match (&source.key_file, source.passphrase) {
        (Some(path), false) => Ok(Secret::Key(read_key(path)?)),
        (None, true) => Ok(Secret::Passphrase(read_passphrase(
            source.passphrase_file.as_deref(),
            confirm,
        )?)),
        _ => Err(CliError::file(
            "give exactly one of --key-file or --passphrase",
        )),
    }
}

/// `seal`
pub fn seal(args: &SealArgs) -> Result<(), CliError> {
    let secret = choose_secret(&args.secret, true)?;
    let plaintext = zeroize::Zeroizing::new(read_input(&args.input)?);
    let blob = match &secret {
        Secret::Key(key) => seal_with_key(key, &plaintext, args.context.as_bytes())?,
        Secret::Passphrase(pass) => {
            seal_with_passphrase(pass, &plaintext, args.context.as_bytes())?
        }
    };
    write_output(args.output.as_deref(), &blob, false)
}

/// `open`
pub fn open(args: &OpenArgs) -> Result<(), CliError> {
    let secret = choose_secret(&args.secret, false)?;
    let blob = read_input(&args.input)?;
    let policy = OpenPolicy {
        max_memory_kib: args.max_memory_mib.saturating_mul(KIB_PER_MIB),
        ..OpenPolicy::default()
    };
    let plaintext = zeroize::Zeroizing::new(match &secret {
        Secret::Key(key) => open_with_key(key, &blob, args.context.as_bytes())?,
        Secret::Passphrase(pass) => {
            open_with_passphrase_and_policy(pass, &blob, args.context.as_bytes(), policy)?
        }
    });
    // Decrypted data is private: a new file is readable by its owner only.
    write_output(args.output.as_deref(), &plaintext, true)
}

/// `hash`
pub fn hash(args: &HashArgs) -> Result<(), CliError> {
    let digest = sha256_reader(open_input(&args.input)?)
        .map_err(|_| CliError::file("could not read the input"))?;
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    println!("{hex}");
    Ok(())
}

/// `derive-key`
pub fn derive(args: &DeriveKeyArgs) -> Result<(), CliError> {
    let parent = read_key(&args.key_file)?;
    let derived = derive_key(&parent, args.label.as_bytes())?;
    write_key(&args.output, &derived)?;
    println!("wrote key file {}", args.output.display());
    Ok(())
}

/// `sign`
pub fn sign_file(args: &SignArgs) -> Result<(), CliError> {
    let key = read_signing_key(&args.signing_key_file)?;
    let message = read_input(&args.input)?;
    let signature = sign(&key, args.context.as_bytes(), &message)?;
    write_signature(&args.output, &signature)?;
    println!("wrote signature {}", args.output.display());
    Ok(())
}

/// `verify`
pub fn verify_file(args: &VerifyArgs) -> Result<(), CliError> {
    let key = read_verifying_key(&args.verifying_key_file)?;
    let signature = read_signature(&args.signature_file)?;
    let message = read_input(&args.input)?;
    verify(&key, args.context.as_bytes(), &message, &signature)?;
    println!("signature ok");
    Ok(())
}

/// `inspect`
pub fn inspect(args: &InspectArgs) -> Result<(), CliError> {
    let blob = read_input(&args.input)?;
    let parsed = parse_blob(&blob).map_err(|_| CliError::OperationFailed)?;
    println!("Klyvren sealed blob, format version 1, classical suite");
    match &parsed.header {
        Header::Key => println!("mode: key"),
        Header::Passphrase(p) => {
            println!("mode: passphrase (Argon2id)");
            println!(
                "  memory: {} KiB, iterations: {}, lanes: {}",
                p.memory_kib, p.iterations, p.lanes
            );
        }
    }
    println!("total size: {} bytes", blob.len());
    println!("(this shows only the unencrypted header; it checks nothing about the contents)");
    Ok(())
}

/// `self-test`
pub fn self_test() -> Result<(), CliError> {
    match run_self_test() {
        Ok(report) => {
            let hex: String = report
                .vectors_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("self-test passed: {} checks", report.checks_passed);
            println!("vectors sha256: {hex}");
            Ok(())
        }
        Err(failure) => Err(CliError::file(failure.to_string())),
    }
}
