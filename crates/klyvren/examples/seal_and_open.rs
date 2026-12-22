// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Seal and open data with a key, then with a passphrase.
//! Run with: `cargo run --example seal_and_open -p klyvren`

use klyvren::{Key, open_with_key, open_with_passphrase, seal_with_key, seal_with_passphrase};

fn main() -> Result<(), klyvren::Error> {
    let key = Key::generate()?;
    let blob = seal_with_key(&key, b"hello", b"example/key")?;
    println!("sealed with a key: {} bytes", blob.len());
    println!(
        "opened: {:?}",
        String::from_utf8_lossy(&open_with_key(&key, &blob, b"example/key")?)
    );

    let blob = seal_with_passphrase(b"correct horse", b"hello", b"example/pass")?;
    println!("sealed with a passphrase: {} bytes", blob.len());
    let plain = open_with_passphrase(b"correct horse", &blob, b"example/pass")?;
    println!("opened: {:?}", String::from_utf8_lossy(&plain));
    Ok(())
}
