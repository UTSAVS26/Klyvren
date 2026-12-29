// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Seal and open new random data with a key, then with a passphrase.
//! Run with: `cargo run --example seal_and_open -p klyvren`

use klyvren::{Key, open_with_key, open_with_passphrase, seal_with_key, seal_with_passphrase};

fn main() -> Result<(), klyvren::Error> {
    // New random data and a new random passphrase on every run.
    let data = Key::generate()?.as_bytes().to_vec();
    let passphrase = Key::generate()?.as_bytes().to_vec();
    println!("testing {} bytes of new random data", data.len());

    let key = Key::generate()?;
    let blob = seal_with_key(&key, &data, b"example/key")?;
    println!("sealed with a key: {} bytes", blob.len());
    assert_eq!(open_with_key(&key, &blob, b"example/key")?, data);
    println!("opened: identical");

    let blob = seal_with_passphrase(&passphrase, &data, b"example/pass")?;
    println!("sealed with a passphrase: {} bytes", blob.len());
    assert_eq!(
        open_with_passphrase(&passphrase, &blob, b"example/pass")?,
        data
    );
    println!("opened: identical");
    Ok(())
}
