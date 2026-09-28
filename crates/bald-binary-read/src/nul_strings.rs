//! Validated byte ranges used by mergeable-string scanners.
#[derive(Clone, Copy)]
pub struct NulStrings<'a>(&'a [u8]);

impl<'a> NulStrings<'a> {
    /// Non-empty data with a final NUL guarantees a terminator in every suffix.
    #[inline(never)]
    pub fn new(data: &'a [u8]) -> Option<Self> {
        (data.last() == Some(&0)).then_some(Self(data))
    }
    #[inline]
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
    /// Panics if start is outside the byte range, including its exclusive end.
    #[inline]
    pub fn suffix(self, start: usize) -> Self {
        assert!(start < self.0.len());
        Self(&self.0[start..])
    }
    /// Locate the first NUL at or after start. Panics if start is out of bounds.
    #[inline]
    pub fn first_nul_from(self, start: usize) -> usize {
        start
            + self.0[start..]
                .iter()
                .position(|&b| b == 0)
                .expect("validated NUL string suffix")
    }
    #[inline]
    #[cfg(test)]
    fn strings(self) -> impl Iterator<Item = &'a [u8]> {
        self.strings_with(|bytes| bytes.iter().position(|&byte| byte == 0))
    }

    /// Iterate using the caller's NUL scanner, keeping runtime dispatch out of
    /// this no_std crate. The scanner receives only validated nonempty suffixes.
    #[inline]
    pub fn strings_with(
        self,
        mut find_nul: impl FnMut(&[u8]) -> Option<usize>,
    ) -> impl Iterator<Item = &'a [u8]> {
        let mut remaining = self.0;
        core::iter::from_fn(move || {
            if remaining.is_empty() {
                return None;
            }
            let end = find_nul(remaining).expect("validated NUL string suffix") + 1;
            let (string, rest) = remaining.split_at(end);
            remaining = rest;
            Some(string)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_termination_and_preserves_empty_and_non_utf8_strings() {
        assert!(NulStrings::new(b"").is_none());
        assert!(NulStrings::new(b"a\0b").is_none());
        let strings = NulStrings::new(b"\0\xffa\0\0").unwrap();
        let mut iter = strings.strings();
        assert_eq!(iter.next(), Some(&b"\0"[..]));
        assert_eq!(iter.next(), Some(&b"\xffa\0"[..]));
        assert_eq!(iter.next(), Some(&b"\0"[..]));
        assert_eq!(iter.next(), None);
        assert_eq!(strings.suffix(1).first_nul_from(0), 2);
        assert_eq!(strings.first_nul_from(4), 4);
    }
    #[test]
    #[should_panic]
    fn rejects_empty_suffix() {
        NulStrings::new(b"a\0").unwrap().suffix(2);
    }
}
