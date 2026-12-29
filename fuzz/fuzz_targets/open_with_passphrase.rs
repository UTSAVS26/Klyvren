// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Feed arbitrary bytes to passphrase-mode opening with a small policy, so a
//! blob asking for heavy Argon2 settings is refused and the fuzzer stays fast.
#![no_main]

use klyvren_core::OpenPolicy;
use libfuzzer_sys::fuzz_target;

const SMALL_POLICY: OpenPolicy = OpenPolicy::new()
    .with_max_memory_kib(19_456)
    .with_max_iterations(2)
    .with_max_lanes(1);

fuzz_target!(|data: &[u8]| {
    let _ = klyvren_core::open_with_passphrase_and_policy(b"fuzz", data, b"fuzz", SMALL_POLICY);
});
