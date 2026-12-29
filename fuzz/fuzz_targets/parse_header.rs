// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Feed arbitrary bytes to the header parser. It must never panic, and
//! whenever the whole-blob parser accepts the bytes, the header parser must
//! accept them too and agree on the header and the nonce.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let header_result = klyvren_format::parse_header(data);
    if let Ok(parsed_blob) = klyvren_format::parse_blob(data) {
        let parsed_header = header_result.expect("parse_blob accepted bytes that parse_header refused");
        assert_eq!(parsed_header.header, parsed_blob.header);
        assert_eq!(parsed_header.nonce, parsed_blob.nonce);
    }
});
