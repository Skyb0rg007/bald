//! Source identity survives parsing without interpreting display-name punctuation.

/// An archive display name's exact prefix length; zero for ordinary objects.
#[derive(Clone, Copy, Debug, Default)]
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

/// A filename and the provenance that distinguishes objects from archive members.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub name: &'a str,
    pub origin: Origin,
}

impl Origin {
    #[inline]
    pub fn source(self, name: &str) -> Source<'_> {
        Source { name, origin: self }
    }
}

impl<'a> From<&'a str> for Source<'a> {
    #[inline]
    fn from(name: &'a str) -> Self {
        Origin::default().source(name)
    }
}

/// GNU accepts actual archive basenames, rather than library-search aliases.
#[inline]
pub fn archive_member_is_excluded(name: &str, archive_name_len: u32, libs: &[String]) -> bool {
    if libs.is_empty() || archive_name_len == 0 {
        return false;
    }
    let archive = &name[..archive_name_len as usize];
    let base = archive.rsplit('/').next().unwrap_or(archive);
    libs.iter().any(|entry| entry == "ALL" || entry == base)
}
