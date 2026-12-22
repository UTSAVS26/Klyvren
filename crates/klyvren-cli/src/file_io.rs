// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Reading inputs and writing outputs, with safe file creation.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::cli_error::CliError;
use crate::constants::STDIO_PATH_MARKER;

fn is_stdio(path: &Path) -> bool {
    path.as_os_str() == STDIO_PATH_MARKER
}

/// Read a whole file, or standard input if the path is `-`.
pub fn read_input(path: &Path) -> Result<Vec<u8>, CliError> {
    if is_stdio(path) {
        let mut data = Vec::new();
        io::stdin()
            .read_to_end(&mut data)
            .map_err(|_| CliError::file("could not read standard input"))?;
        Ok(data)
    } else {
        fs::read(path)
            .map_err(|e| CliError::file(format!("could not read {}: {}", path.display(), e.kind())))
    }
}

/// Write `data` to a new file, or to standard output if `path` is `None` or `-`.
/// An existing file is never overwritten.
pub fn write_output(path: Option<&Path>, data: &[u8]) -> Result<(), CliError> {
    match path {
        Some(path) if !is_stdio(path) => write_new_file(path, data, false),
        _ => io::stdout()
            .write_all(data)
            .and_then(|()| io::stdout().flush())
            .map_err(|_| CliError::file("could not write standard output")),
    }
}

/// Create a new file with `data`. If `owner_only` is set, only the current user
/// can read it (on Unix; on Windows the folder's permissions apply).
/// Fails if the file already exists, so nothing is ever overwritten.
pub fn write_new_file(path: &Path, data: &[u8], owner_only: bool) -> Result<(), CliError> {
    let mut file = create_new(path, owner_only)?;
    file.write_all(data)
        .and_then(|()| file.flush())
        .map_err(|e| CliError::file(format!("could not write {}: {}", path.display(), e.kind())))
}

#[cfg(unix)]
fn create_new(path: &Path, owner_only: bool) -> Result<File, CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    if owner_only {
        options.mode(0o600);
    }
    options.open(path).map_err(|e| open_error(path, &e))
}

#[cfg(not(unix))]
fn create_new(path: &Path, _owner_only: bool) -> Result<File, CliError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| open_error(path, &e))
}

fn open_error(path: &Path, error: &io::Error) -> CliError {
    if error.kind() == io::ErrorKind::AlreadyExists {
        CliError::file(format!(
            "{} already exists; refusing to overwrite it",
            path.display()
        ))
    } else {
        CliError::file(format!(
            "could not create {}: {}",
            path.display(),
            error.kind()
        ))
    }
}
