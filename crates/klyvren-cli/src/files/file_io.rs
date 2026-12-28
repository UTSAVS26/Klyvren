// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Reading inputs and writing outputs, with safe file creation.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cli_error::CliError;
use crate::constants::{MAX_SMALL_FILE_SIZE_BYTES, STDIO_PATH_MARKER};

fn is_stdio(path: &Path) -> bool {
    path.as_os_str() == STDIO_PATH_MARKER
}

/// Read a whole file, or standard input if the path is `-`, refusing more
/// than `maximum_bytes`.
pub fn read_input(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, CliError> {
    read_input_limited(path, maximum_bytes)
}

/// The first bytes of a file, and the size of the whole file when it is known.
pub struct FileFront {
    /// At most the requested number of bytes from the start of the input.
    pub bytes: Vec<u8>,
    /// The full size in bytes, or `None` for standard input and anything else
    /// that is not a regular file.
    pub total_size_bytes: Option<u64>,
}

/// Read at most `count` bytes from the start of a file (or standard input for
/// `-`) without reading the rest. The total size comes from the file's
/// metadata, so a very large file costs no more than a small one.
pub fn read_front(path: &Path, count: u64) -> Result<FileFront, CliError> {
    let total_size_bytes = if is_stdio(path) {
        None
    } else {
        fs::metadata(path)
            .ok()
            .filter(fs::Metadata::is_file)
            .map(|metadata| metadata.len())
    };
    let mut bytes = Vec::new();
    open_input(path)?
        .take(count)
        .read_to_end(&mut bytes)
        .map_err(|_| CliError::file("could not read the input"))?;
    Ok(FileFront {
        bytes,
        total_size_bytes,
    })
}

/// Read a small file (key, signature, passphrase), refusing more than
/// [`MAX_SMALL_FILE_SIZE_BYTES`].
pub fn read_small_input(path: &Path) -> Result<Vec<u8>, CliError> {
    read_input_limited(path, MAX_SMALL_FILE_SIZE_BYTES)
}

/// Open a file (or standard input for `-`) for streaming reads.
pub fn open_input(path: &Path) -> Result<Box<dyn Read>, CliError> {
    if is_stdio(path) {
        Ok(Box::new(io::stdin()))
    } else {
        File::open(path)
            .map(|f| Box::new(f) as Box<dyn Read>)
            .map_err(|e| CliError::file(format!("could not read {}: {}", path.display(), e.kind())))
    }
}

/// Read at most `limit` bytes; one byte more means the input is too large.
fn read_input_limited(path: &Path, limit: u64) -> Result<Vec<u8>, CliError> {
    let mut reader = open_input(path)?.take(limit.saturating_add(1));
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .map_err(|_| CliError::file("could not read the input"))?;
    if u64::try_from(data.len()).map_or(true, |len| len > limit) {
        zeroize::Zeroize::zeroize(&mut data);
        return Err(CliError::file(format!(
            "input is larger than the {limit}-byte limit"
        )));
    }
    Ok(data)
}

/// Write `data` to a new file, or to standard output if `path` is `None` or `-`.
/// An existing file is never overwritten. File output is owner-only when
/// `owner_only` is set (use it for decrypted data).
pub fn write_output(path: Option<&Path>, data: &[u8], owner_only: bool) -> Result<(), CliError> {
    match path {
        Some(path) if !is_stdio(path) => write_new_file(path, data, owner_only),
        _ => io::stdout()
            .write_all(data)
            .and_then(|()| io::stdout().flush())
            .map_err(|_| CliError::file("could not write standard output")),
    }
}

/// Create a new file with `data`, all or nothing.
///
/// The data is written to a temporary file next to the target and then linked
/// into place, so the target never exists half-written, and an existing file
/// is never overwritten. If `owner_only` is set, only the current user can
/// read it (on Unix; on Windows the folder's permissions apply).
pub fn write_new_file(path: &Path, data: &[u8], owner_only: bool) -> Result<(), CliError> {
    let temp_path = temporary_path_beside(path)?;
    let result = write_temp_then_link(&temp_path, path, data, owner_only);
    let _ = fs::remove_file(&temp_path);
    result
}

fn write_temp_then_link(
    temp_path: &Path,
    path: &Path,
    data: &[u8],
    owner_only: bool,
) -> Result<(), CliError> {
    let mut file = create_new(temp_path, owner_only)?;
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|e| CliError::file(format!("could not write {}: {}", path.display(), e.kind())))?;
    drop(file);
    // `hard_link` fails if `path` exists, so this never overwrites.
    fs::hard_link(temp_path, path).map_err(|e| open_error(path, &e))
}

/// A fresh file name in the same folder as `path`. It cannot clobber anything:
/// the temporary file is created with `create_new`, which also refuses a
/// symbolic link planted at that name.
fn temporary_path_beside(path: &Path) -> Result<PathBuf, CliError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tag = format!("{}-{nanos:08x}", std::process::id());
    let name = path
        .file_name()
        .ok_or_else(|| CliError::file("the output path has no file name"))?
        .to_string_lossy();
    Ok(path.with_file_name(format!(".{name}.{tag}.tmp")))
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_new_file_is_written_whole_and_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out.bin");
        write_new_file(&target, b"data", true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"data");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_existing_file_is_never_overwritten_and_nothing_is_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out.bin");
        fs::write(&target, b"old").unwrap();
        assert!(write_new_file(&target, b"new", false).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn input_over_the_limit_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("big");
        fs::write(&file, [0u8; 10]).unwrap();
        assert!(read_input_limited(&file, 10).is_ok());
        assert!(read_input_limited(&file, 9).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_at_the_output_path_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        let link = dir.path().join("out.bin");
        // One link to an existing file, one to a path that does not exist yet.
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(write_new_file(&link, b"attack", false).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        fs::remove_file(&link).unwrap();
        let missing = dir.path().join("missing");
        std::os::unix::fs::symlink(&missing, &link).unwrap();
        assert!(write_new_file(&link, b"attack", false).is_err());
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_files_are_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret");
        write_new_file(&target, b"x", true).unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
