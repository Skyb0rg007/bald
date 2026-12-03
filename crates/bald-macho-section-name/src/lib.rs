//! A Mach-O segment or section name, stored inline.
//!
//! Splitting a section into atoms copies its names once per atom, and
//! hot loops compare them per atom. A name lives in a 16-byte load-command
//! field, so it is kept as one: copying it allocates nothing, and comparing
//! two names compares 16 bytes in place.

use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

/// At most 16 bytes of UTF-8 with no NUL, padded with NULs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct SectionName([u8; 16]);

impl SectionName {
    /// `name`, when it fits a load-command field: 16 bytes, no NUL.
    pub const fn new(name: &str) -> Option<Self> {
        let bytes = name.as_bytes();
        if bytes.len() > 16 {
            return None;
        }
        let mut field = [0u8; 16];
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0 {
                return None;
            }
            field[i] = bytes[i];
            i += 1;
        }
        Some(Self(field))
    }

    /// A name known to fit, such as a literal; panics otherwise, at
    /// compile time in a constant.
    pub const fn literal(name: &str) -> Self {
        match Self::new(name) {
            Some(name) => name,
            None => panic!("a Mach-O segment or section name has at most 16 bytes and no NUL"),
        }
    }

    /// The name in a load command's field, trimmed at its first NUL, when
    /// that is UTF-8.
    pub fn from_field(field: &[u8; 16]) -> Option<Self> {
        let end = field.iter().position(|&byte| byte == 0).unwrap_or(16);
        let name = std::str::from_utf8(&field[..end]).ok()?;
        Self::new(name)
    }

    /// The load-command field: the name padded with NULs.
    pub const fn field(&self) -> [u8; 16] {
        self.0
    }

    pub fn as_str(&self) -> &str {
        // The padding is the field's high bytes, and no name byte is NUL.
        let len = 16 - (u128::from_le_bytes(self.0).leading_zeros() / 8) as usize;
        // SAFETY: every constructor stores a whole `str` followed by NULs.
        unsafe { std::str::from_utf8_unchecked(&self.0[..len]) }
    }
}

impl Deref for SectionName {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for SectionName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for SectionName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// Hashed as its `str`, so maps keyed by names can be probed with a `&str`.
impl Hash for SectionName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl PartialEq<str> for SectionName {
    fn eq(&self, other: &str) -> bool {
        Self::new(other).is_some_and(|other| *self == other)
    }
}

impl PartialEq<&str> for SectionName {
    fn eq(&self, other: &&str) -> bool {
        *self == **other
    }
}

impl PartialEq<String> for SectionName {
    fn eq(&self, other: &String) -> bool {
        *self == **other
    }
}

impl PartialEq<SectionName> for str {
    fn eq(&self, other: &SectionName) -> bool {
        *other == *self
    }
}

impl PartialEq<SectionName> for &str {
    fn eq(&self, other: &SectionName) -> bool {
        *other == **self
    }
}

impl PartialEq<SectionName> for String {
    fn eq(&self, other: &SectionName) -> bool {
        *other == **self
    }
}

impl fmt::Display for SectionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for SectionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::SectionName;

    #[test]
    fn names_round_trip_through_their_field() {
        for name in ["", "__TEXT", "__cstring", "0123456789abcdef", "é"] {
            let section = SectionName::new(name).expect("fits");
            assert_eq!(section.as_str(), name);
            assert_eq!(SectionName::from_field(&section.field()), Some(section));
            assert!(section == name);
        }
    }

    #[test]
    fn names_that_do_not_fit_are_refused() {
        assert_eq!(SectionName::new("0123456789abcdefg"), None);
        assert_eq!(SectionName::new("a\0b"), None);
        let mut invalid = [0u8; 16];
        invalid[0] = 0xff;
        assert_eq!(SectionName::from_field(&invalid), None);
    }

    #[test]
    fn order_matches_the_names() {
        let mut names = ["__text", "__TEXT", "__te", "__textcoal_nt", ""];
        let mut sections = names.map(SectionName::literal);
        names.sort_unstable();
        sections.sort_unstable();
        assert_eq!(sections.map(|section| section.to_string()), names.map(str::to_string));
    }
}
