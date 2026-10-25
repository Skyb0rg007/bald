//! Owned or mapped input storage for proved linker patches.

/// A changed input's bytes: read into memory, or mapped.
pub enum InputBytes {
    Read(Vec<u8>),
    Mapped(memmap2::Mmap),
}

impl std::ops::Deref for InputBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Read(bytes) => bytes,
            Self::Mapped(map) => map,
        }
    }
}

impl InputBytes {
    /// Map a candidate as a full link maps its inputs. Its identity must be the
    /// same (and the observed one, if any) before and after mapping, which
    /// proves its timestamp as a stable read does: a later rewrite moves it.
    pub fn map(
        path: &str,
        observed: Option<bald_input_name::MetadataIdentity>,
        limit: u64,
    ) -> Option<(Self, Option<bald_input_name::NoteTime>)> {
        let file = std::fs::File::open(path).ok()?;
        let before = bald_input_cache_io::stat_file(&file)?;
        if before.size > limit || observed.is_some_and(|observed| observed != before) {
            return None;
        }
        // SAFETY: a read-only view of an input, as every link takes; a later
        // change to the file is a change to the link's inputs.
        let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        let (after, time) = bald_input_cache_io::stat_file_timed(&file)?;
        if map.len() as u64 != before.size || after != before {
            return None;
        }
        Some((Self::Mapped(map), Some(time)))
    }

    /// The bytes for the rest of the process.
    pub fn leak(self) -> &'static [u8] {
        match self {
            Self::Read(bytes) => bytes.leak(),
            Self::Mapped(map) => Box::leak(Box::new(map)),
        }
    }
}

impl From<Vec<u8>> for InputBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Read(bytes)
    }
}
