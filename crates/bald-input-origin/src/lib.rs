//! Source identity survives parsing without interpreting display-name punctuation.

/// The GNU ABI flag and an archive display name's exact prefix length.
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub struct Origin(u32);

impl Origin {
    #[inline]
    pub fn gnu_osabi(self) -> bool {
        self.0 & 1 != 0
    }

    #[inline]
    pub fn archive_name_len(self) -> u32 {
        self.0 >> 1
    }

    #[inline]
    pub fn with_archive_name_len(self, length: u32) -> Self {
        assert!(length <= u32::MAX >> 1, "archive path is too long");
        Self((self.0 & 1) | (length << 1))
    }

    #[inline]
    pub fn file_names(self, name: &str) -> (&str, Option<&str>) {
        let length = self.archive_name_len() as usize;
        if length == 0 {
            return (name, None);
        }
        let (archive, member) = name.split_at(length);
        let member = member
            .strip_prefix('(')
            .and_then(|member| member.strip_suffix(')'))
            .expect("archive source has a complete display name");
        (archive, Some(member))
    }
}

impl From<bool> for Origin {
    #[inline]
    fn from(gnu_osabi: bool) -> Self {
        Self(u32::from(gnu_osabi))
    }
}
