// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Encrypt a file with a key, write the sealed file, read it back and open it.
//!
//! Run with: `cargo run --example encrypt_a_file -p klyvren -- [FILE]`
//!
//! Without a file name, the example makes a new file with random contents and
//! a random length every time it runs, and tests that. With a file name, it
//! tests a copy of your file (your file is never changed).

use std::fs;

use klyvren::{Error, Key, open_with_key, seal_with_key};

/// Random bytes made with Klyvren's own random generator: between 1 and 8
/// keys' worth (32 to 256 bytes), cut to a random length.
fn random_contents() -> Result<Vec<u8>, Error> {
    let length_source = Key::generate()?;
    let first = length_source.as_bytes().first().copied().unwrap_or(0);
    let key_count = usize::from(first % 8).saturating_add(1);
    let mut contents = Vec::new();
    for _ in 0..key_count {
        contents.extend_from_slice(Key::generate()?.as_bytes());
    }
    let second = length_source.as_bytes().get(1).copied().unwrap_or(0);
    let cut = usize::from(second % 32);
    contents.truncate(contents.len().saturating_sub(cut).max(1));
    Ok(contents)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::temp_dir().join(format!("klyvren-example-{}", std::process::id()));
    fs::create_dir_all(&folder)?;
    let notes = folder.join("notes.txt");
    let sealed_file = folder.join("notes.sealed");
    match std::env::args().nth(1) {
        Some(your_file) => {
            fs::copy(your_file, &notes)?;
        }
        None => fs::write(&notes, random_contents()?)?,
    }
    let original = fs::read(&notes)?;
    println!("testing a file of {} bytes", original.len());

    // Make a key once and keep it safe. Anyone with this key can open the file.
    let key = Key::generate()?;

    // The context says what the data is for. It is not stored in the file, so
    // the same text must be given again to open it.
    let sealed = seal_with_key(&key, &original, b"notes")?;
    fs::write(&sealed_file, &sealed)?;

    let restored = open_with_key(&key, &fs::read(&sealed_file)?, b"notes")?;
    assert_eq!(restored, original);
    println!("the restored file is identical");

    // A wrong context, a wrong key or a changed file all fail the same way.
    let refused = open_with_key(&key, &sealed, b"other purpose");
    assert_eq!(refused, Err(Error::OperationFailed));
    println!("wrong context refused: {}", Error::OperationFailed);

    fs::remove_dir_all(&folder)?;
    Ok(())
}
