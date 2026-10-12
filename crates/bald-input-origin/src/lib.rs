//! Source identity survives parsing without interpreting display-name punctuation.

/// An archive display name's exact prefix length; zero for ordinary objects.
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub struct Origin(u32);

impl Origin {
    #[inline]
    pub fn archive_name_len(self) -> u32 {
        self.0
    }

    #[inline]
    pub fn with_archive_name_len(self, length: u32) -> Self {
        Self(length)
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
