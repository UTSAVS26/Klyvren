// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A bounds-checked cursor over untrusted bytes.
//!
//! Blobs come from outside, so they can be truncated or hostile. This type is
//! the only place that slices input bytes. Every method returns `None` when
//! there are not enough bytes left, and none of them can panic. A failed read
//! consumes nothing.

/// Reads big-endian fields off the front of a byte slice, one after another.
///
/// Internal to the crate: parsing code uses it so it never indexes into a
/// slice by hand.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Create a reader positioned at the first byte of `bytes`.
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The bytes that have not been consumed yet.
    pub(crate) const fn unread_bytes(&self) -> &'a [u8] {
        self.rest
    }

    /// Consume exactly `n` bytes and return them, or `None` if fewer are left.
    pub(crate) fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n)?;
        self.rest = tail;
        Some(head)
    }

    /// Consume exactly `N` bytes and return them as a fixed-size array.
    pub(crate) fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.read_bytes(N)?.try_into().ok()
    }

    /// Consume one byte.
    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        self.read_array::<1>().map(|[b]| b)
    }

    /// Consume a big-endian `u16`.
    pub(crate) fn read_u16(&mut self) -> Option<u16> {
        self.read_array().map(u16::from_be_bytes)
    }

    /// Consume a big-endian `u32`.
    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        self.read_array().map(u32::from_be_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_in_order_and_tracks_remaining() {
        let mut r = Reader::new(&[1, 0, 2, 0, 0, 0, 3, 9]);
        assert_eq!(r.read_u8(), Some(1));
        assert_eq!(r.read_u16(), Some(2));
        assert_eq!(r.read_u32(), Some(3));
        assert_eq!(r.unread_bytes(), &[9]);
    }

    #[test]
    fn short_input_returns_none_and_consumes_nothing() {
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.read_u32(), None);
        assert_eq!(r.unread_bytes(), &[1, 2]);
        assert_eq!(r.read_bytes(3), None);
    }
}
