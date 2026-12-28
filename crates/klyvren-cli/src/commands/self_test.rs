// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `self-test`.

use klyvren_core::run_self_test;

use crate::cli_error::CliError;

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
