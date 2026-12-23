// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Feed arbitrary bytes to key-mode opening. It must never panic, and (apart
//! from a one-in-2^128 chance) must never succeed.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = klyvren_core::Key::from_bytes([7; 32]);
    assert!(klyvren_core::open_with_key(&key, data, b"fuzz").is_err());
});
