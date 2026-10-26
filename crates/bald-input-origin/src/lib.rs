//! Source identity survives parsing without interpreting display-name punctuation.
pub mod native;

/// An archive display name's exact prefix length (zero for ordinary
/// objects), and the input's place in GNU ld's archive scan.
#[derive(Clone, Copy, Debug, Default)]
pub struct Origin {
    archive_name_len: u32,
    rank: u32,
    extraction_order: u32,
}

impl Origin {
    pub fn extraction_order(self) -> u32 {
        self.extraction_order
    }
    pub fn with_extraction_order(self, extraction_order: u32) -> Self {
        Self {
            extraction_order,
            ..self
        }
    }

    #[inline]
    pub fn archive_name_len(self) -> u32 {
        self.archive_name_len & 0x7fff_ffff
    }

    #[inline]
    pub fn with_archive_name_len(self, archive_name_len: u32) -> Self {
        assert!(archive_name_len < 0x8000_0000, "archive name too long");
        Self {
            archive_name_len: archive_name_len | (self.archive_name_len & 0x8000_0000),
            ..self
        }
    }

    /// Native paths use a cold side table without growing hot source records.
    pub fn with_native(mut self, native: bool) -> Self {
        self.archive_name_len =
            (self.archive_name_len & 0x7fff_ffff) | if native { 0x8000_0000 } else { 0 };
        self
    }
    #[inline]
    pub fn native(self, name: &str) -> Option<std::sync::Arc<native::NativeName>> {
        if self.archive_name_len & 0x8000_0000 == 0 {
            return None;
        }
        native::get(name)
    }
    /// Command-line inputs outside `--start-group` rank in order, one each;
    /// an archive's members share its rank, and so do a group's inputs.
    /// GNU ld can extract an archive member for a reference only from an
    /// archive of the same or a later rank.
    #[inline]
    pub fn rank(self) -> u32 {
        self.rank
    }

    #[inline]
    pub fn with_rank(self, rank: u32) -> Self {
        Self { rank, ..self }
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

/// GNU accepts actual archive basenames, rather than library-search aliases:
/// `libfoo.a` or, as GNU ld's `check_excluded_libs` also matches it, `libfoo`.
/// ld.lld (`lld`) compares the basename exactly.
#[inline]
pub fn archive_member_is_excluded(
    name: &str,
    archive_name_len: u32,
    libs: &[String],
    lld: bool,
) -> bool {
    if libs.is_empty() || archive_name_len == 0 {
        return false;
    }
    let archive = &name[..archive_name_len as usize];
    let base = archive.rsplit('/').next().unwrap_or(archive);
    let stem = base.strip_suffix(".a").filter(|_| !lld);
    libs.iter()
        .any(|entry| entry == "ALL" || entry == base || stem == Some(entry.as_str()))
}

#[cfg(test)]
mod tests {
    use super::archive_member_is_excluded;

    #[test]
    fn excluded_library_matches_basename_or_its_stem() {
        let name = "dir/libfoo.a(foo.o)";
        let len = "dir/libfoo.a".len() as u32;
        let excluded =
            |entry: &str| archive_member_is_excluded(name, len, &[entry.to_string()], false);
        assert!(excluded("libfoo.a"));
        assert!(excluded("libfoo"));
        assert!(excluded("ALL"));
        assert!(!excluded("foo"));
        assert!(!excluded("libfo"));
        assert!(!excluded("libfoo."));
    }

    #[test]
    fn lld_excluded_library_matches_the_exact_basename() {
        let excluded = |name: &str, entry: &str| {
            let len = name.find('(').unwrap() as u32;
            archive_member_is_excluded(name, len, &[entry.to_string()], true)
        };
        assert!(excluded("dir/libfoo.a(foo.o)", "libfoo.a"));
        assert!(excluded("dir/libfoo.a(foo.o)", "ALL"));
        assert!(!excluded("dir/libfoo.a(foo.o)", "libfoo"));
        assert!(excluded("dir/libfoo(foo.o)", "libfoo"));
    }
}

const _: [(); 12] = [(); std::mem::size_of::<Origin>()];
