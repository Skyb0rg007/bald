//! Owned or mapped input storage for proved linker patches.
use std::ops::Range;
use std::sync::Arc;

/// Above the largest ordinary owned-input cutoff, keep proved candidates mapped.
pub const MAP_ABOVE_BYTES: usize = 256 << 10;

pub struct View {
    owner: Arc<InputBytes>,
    range: Range<usize>,
}

/// A changed input's bytes: read into memory, or mapped.
pub enum InputBytes {
    Read(Vec<u8>),
    Mapped(memmap2::Mmap, Option<bald_input_name::NoteTime>, Option<bald_input_probe_digests::Generation>),
    View(View),
    /// Bytes that live for the rest of the process already.
    Lent(&'static [u8]),
}

impl std::ops::Deref for InputBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Read(bytes) => bytes,
            Self::Mapped(map, _, _) => map,
            Self::View(view) => &view.owner[view.range.clone()],
            Self::Lent(bytes) => bytes,
        }
    }
}

impl InputBytes {
    /// Keep a checked member range alive without copying its archive.
    pub fn view(owner: Arc<Self>, range: Range<usize>) -> Option<Self> {
        owner.get(range.clone())?;
        Some(Self::View(View { owner, range }))
    }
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
        let generation = bald_input_probe_digests::Generation::opened(&metadata);
        let raw_time = bald_input_name::note_time(&metadata);
        if before.size > limit || observed.is_some_and(|observed| observed != before) {
            return None;
        }
        // SAFETY: a read-only view of an input, as every link takes; a later
        // change to the file is a change to the link's inputs.
        let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        let (metadata, after) = bald_input_cache_io::stat_file_with_metadata(&file)?;
        if map.len() as u64 != before.size || after != before || bald_input_name::note_time(&metadata) != raw_time {
            return None;
        }
        // A raw timestamp can guard borrowed reads even when the cache stamp
        // is zeroed for recency. Coarse clocks cannot certify this interval.
        let changed_ns = if cfg!(unix) { bald_input_name::change_time_ns(&metadata) } else { raw_time.mtime_ns };
        let recent = bald_input_name::changed_recently(&metadata);
        let time = bald_input_name::NoteTime { stamp: if recent { 0 } else { raw_time.stamp }, ..raw_time };
        let read_time = (!recent
            || bald_input_name::timestamp_tick(std::time::Duration::from_nanos(changed_ns)).is_zero())
        .then_some(raw_time);
        let generation = generation.filter(|g| Some(*g) == bald_input_probe_digests::Generation::opened(&metadata));
        Some((Self::Mapped(map, read_time, generation), Some(time)))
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
        let observed =
            observed.or_else(|| bald_input_cache_io::stat_path(std::path::Path::new(path)).map(|(_, id)| id))?;
        if observed.size > MAP_ABOVE_BYTES as u64 {
            Self::map(path, Some(observed), limit)
        } else {
            let (data, time) = bald_input_cache_io::read_stable_patch_candidate(path, observed, limit)?;
            Some((Self::Read(data), Some(time)))
        }
    }

    /// Unsanitized handle observation for proving a later borrowed read.
    /// Absent for owned bytes and recently changed files on coarse clocks.
    pub fn read_time(&self) -> Option<bald_input_name::NoteTime> {
        match self {
            Self::Read(_) | Self::Lent(_) => None,
            Self::Mapped(_, time, _) => *time,
            Self::View(view) => view.owner.read_time(),
        }
    }

    /// Opened generation of a complete mapped input; member views cannot qualify.
    pub fn generation(&self) -> Option<bald_input_probe_digests::Generation> {
        match self {
            Self::Mapped(_, _, generation) => *generation,
            Self::Read(_) | Self::View(_) | Self::Lent(_) => None,
        }
    }

    /// The bytes for the rest of the process.
    pub fn leak(self) -> &'static [u8] {
        match self {
            Self::Read(bytes) => bytes.leak(),
            Self::Mapped(map, _, _) => Box::leak(Box::new(map)),
            view @ Self::View(_) => Box::leak(Box::new(view)),
            Self::Lent(bytes) => bytes,
        }
    }
}

impl From<Vec<u8>> for InputBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Read(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::InputBytes;
    use std::sync::Arc;
    #[test]
    fn checked_views_keep_the_source_allocation_alive_without_copying() {
        let original = Arc::new(InputBytes::from(vec![1, 2, 3, 4, 5, 6]));
        let pointer = original.as_ptr().wrapping_add(2);
        assert!(InputBytes::view(original.clone(), 7..8).is_none());
        let reverse = std::ops::Range { start: 4, end: 1 };
        assert!(InputBytes::view(original.clone(), reverse).is_none());
        let view = InputBytes::view(original.clone(), 2..5).unwrap();
        drop(original);
        assert_eq!(view.as_ptr(), pointer);
        assert_eq!(&*view, &[3, 4, 5]);
        assert!(view.read_time().is_none());
        let nested = InputBytes::view(Arc::new(view), 1..3).unwrap();
        assert_eq!(nested.leak(), &[4, 5]);
    }
}
