// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sign a message and check the signature.
//! Run with: `cargo run --example sign_and_verify -p klyvren`

use klyvren::{SigningKey, sign, verify};

fn main() -> Result<(), klyvren::Error> {
    let signing_key = SigningKey::generate()?;
    let public_key = signing_key.verifying_key();
    let signature = sign(&signing_key, b"release", b"klyvren-1.0.tar.gz")?;
    verify(&public_key, b"release", b"klyvren-1.0.tar.gz", &signature)?;
    println!("signature ok");
    println!(
        "tampered message accepted? {}",
        verify(&public_key, b"release", b"other", &signature).is_ok()
    );
    Ok(())
}
