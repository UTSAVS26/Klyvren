// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Deriving independent sub-keys from one parent key.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::key::Key;
use crate::constants::{
    DERIVE_KEY_DOMAIN_TAG, DERIVE_KEY_LABEL_MAX_BYTES, DERIVE_KEY_LABEL_MIN_BYTES,
    DERIVE_KEY_SEPARATOR_BYTE, KEY_SIZE_BYTES,
};
use crate::error::Error;

/// Derive a new [`Key`] from `parent` and a `label` that names its purpose.
///
/// The same parent and label always give the same key; a different label gives
/// an unrelated key. Use it to get one key per purpose (for example
/// `b"database"` and `b"backups"`) from a single master key. Uses
/// HKDF-SHA-256 (RFC 5869) with a Klyvren-specific prefix.
///
/// # Errors
/// [`Error::InvalidArgument`] if the label is empty or longer than 255 bytes.
///
/// # Examples
/// ```
/// use klyvren_core::{Key, derive_key};
/// let master = Key::from_bytes([7; 32]);
/// let a = derive_key(&master, b"database").unwrap();
/// let b = derive_key(&master, b"backups").unwrap();
/// assert_ne!(a.as_bytes(), b.as_bytes());
/// ```
pub fn derive_key(parent: &Key, label: &[u8]) -> Result<Key, Error> {
    if !(DERIVE_KEY_LABEL_MIN_BYTES..=DERIVE_KEY_LABEL_MAX_BYTES).contains(&label.len()) {
        return Err(Error::InvalidArgument);
    }
    let mut info = Vec::with_capacity(
        DERIVE_KEY_DOMAIN_TAG
            .len()
            .saturating_add(1)
            .saturating_add(label.len()),
    );
    info.extend_from_slice(DERIVE_KEY_DOMAIN_TAG);
    info.push(DERIVE_KEY_SEPARATOR_BYTE);
    info.extend_from_slice(label);

    let hkdf = Hkdf::<Sha256>::new(None, parent.as_bytes());
    let mut derived = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    hkdf.expand(&info, &mut *derived)
        .map_err(|_| Error::OperationFailed)?;
    // The key takes its own copy; the temporary one is wiped when it goes out of scope.
    Ok(Key::from_bytes(*derived))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_inputs_same_key_different_label_different_key() {
        let parent = Key::from_bytes([9; KEY_SIZE_BYTES]);
        let a1 = derive_key(&parent, b"a").unwrap();
        let a2 = derive_key(&parent, b"a").unwrap();
        let b = derive_key(&parent, b"b").unwrap();
        assert_eq!(a1.as_bytes(), a2.as_bytes());
        assert_ne!(a1.as_bytes(), b.as_bytes());
    }

    #[test]
    fn label_length_limits() {
        let parent = Key::from_bytes([9; KEY_SIZE_BYTES]);
        assert_eq!(
            derive_key(&parent, b"").unwrap_err(),
            Error::InvalidArgument
        );
        assert!(derive_key(&parent, &[b'x'; 255]).is_ok());
        assert_eq!(
            derive_key(&parent, &[b'x'; 256]).unwrap_err(),
            Error::InvalidArgument
        );
    }
}
