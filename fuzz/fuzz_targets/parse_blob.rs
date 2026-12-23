// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Feed arbitrary bytes to the blob parser. It must never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = klyvren_format::parse_blob(data);
});
