// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sign a new random message and check the signature.
//! Run with: `cargo run --example sign_and_verify -p klyvren`

use klyvren::{Key, SigningKey, sign, verify};

fn main() -> Result<(), klyvren::Error> {
    // A new random message on every run.
    let message = Key::generate()?.as_bytes().to_vec();
    let signing_key = SigningKey::generate()?;
    let public_key = signing_key.verifying_key();
    let signature = sign(&signing_key, b"release", &message)?;
    verify(&public_key, b"release", &message, &signature)?;
    println!("signature ok");

    let mut changed = message.clone();
    changed.push(0);
    println!(
        "tampered message accepted? {}",
        verify(&public_key, b"release", &changed, &signature).is_ok()
    );
    Ok(())
}
