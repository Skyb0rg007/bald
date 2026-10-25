//! Owned or mapped input storage for proved linker patches.

/// A changed input's bytes: read into memory, or mapped.
pub enum InputBytes {
    Read(Vec<u8>),
    Mapped(memmap2::Mmap, Option<bald_input_name::NoteTime>),
}

impl std::ops::Deref for InputBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Read(bytes) => bytes,
            Self::Mapped(map, _) => map,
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
        let (metadata, before) = bald_input_cache_io::stat_file_with_metadata(&file)?;
        let raw_time = bald_input_name::note_time(&metadata);
        if before.size > limit || observed.is_some_and(|observed| observed != before) {
            return None;
        }
        // SAFETY: a read-only view of an input, as every link takes; a later
        // change to the file is a change to the link's inputs.
        let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        let (metadata, after) = bald_input_cache_io::stat_file_with_metadata(&file)?;
        if map.len() as u64 != before.size
            || after != before
            || bald_input_name::note_time(&metadata) != raw_time
        {
            return None;
        }
        // A raw timestamp can guard borrowed reads even when the cache stamp
        // is zeroed for recency. Coarse clocks cannot certify this interval.
        let changed_ns = if cfg!(unix) {
            bald_input_name::change_time_ns(&metadata)
        } else {
            raw_time.mtime_ns
        };
        let recent = bald_input_name::changed_recently(&metadata);
        let time = bald_input_name::NoteTime {
            stamp: if recent { 0 } else { raw_time.stamp },
            ..raw_time
        };
        let read_time = (!recent
            || bald_input_name::timestamp_tick(std::time::Duration::from_nanos(changed_ns))
                .is_zero())
        .then_some(raw_time);
        Some((Self::Mapped(map, read_time), Some(time)))
    }

    /// Read small candidates and map large candidates, preserving stable-read
    /// checks and the caller's requested mapping policy.
    pub fn read(
        path: &str,
        observed: Option<bald_input_name::MetadataIdentity>,
        limit: u64,
        map: bool,
    ) -> Option<(Self, Option<bald_input_name::NoteTime>)> {
        if map {
            return Self::map(path, observed, limit);
        }
        let observed = observed.or_else(|| {
            bald_input_cache_io::stat_path(std::path::Path::new(path)).map(|(_, id)| id)
        })?;
        if observed.size > 4 << 20 {
            Self::map(path, Some(observed), limit)
        } else {
            let (data, time) =
                bald_input_cache_io::read_stable_patch_candidate(path, observed, limit)?;
            Some((Self::Read(data), Some(time)))
        }
    }

    /// Unsanitized handle observation for proving a later borrowed read.
    /// Absent for owned bytes and recently changed files on coarse clocks.
    pub fn read_time(&self) -> Option<bald_input_name::NoteTime> {
        match self {
            Self::Read(_) => None,
            Self::Mapped(_, time) => *time,
        }
    }

    /// The bytes for the rest of the process.
    pub fn leak(self) -> &'static [u8] {
        match self {
            Self::Read(bytes) => bytes.leak(),
            Self::Mapped(map, _) => Box::leak(Box::new(map)),
        }
    }
}

impl From<Vec<u8>> for InputBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Read(bytes)
    }
}
