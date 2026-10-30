//! The cache's input notes: every file a link read, with the identity and
//! content hash a later relink re-checks, then the paths it probed and
//! missed, then its direct inputs in order.

use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
use bald_binary_write::{write_u32_le as put_u32, write_u64_le as put_u64};
use bald_input_name::NoteTime;
pub mod dependencies;
pub mod directory;
pub mod environment;
pub mod native_paths;
pub mod retained;

const NOTES_HEADER_LEN: usize = 16;
const NOTE_RECORD_HEADER_LEN: usize = 32;
const PATH_RECORD_HEADER_LEN: usize = 8;

/// Reporting links retain their open order; ordinary cache notes sort by path.
pub fn sort_notes<T>(
    notes: &mut [T],
    dependencies: &[std::path::PathBuf],
    path: impl Fn(&T) -> &str,
) {
    if dependencies.is_empty() {
        notes.sort_unstable_by(|a, b| path(a).cmp(path(b)));
    } else {
        if notes.len() < 2 {
            return;
        }
        let order: rustc_hash::FxHashMap<_, _> = dependencies
            .iter()
            .enumerate()
            .map(|(i, path)| (path.as_path(), i))
            .collect();
        notes.sort_unstable_by(|a, b| {
            let rank = |note| order.get(std::path::Path::new(path(note))).copied();
            rank(a).cmp(&rank(b)).then_with(|| path(a).cmp(path(b)))
        });
    }
}

fn align8(value: usize) -> Option<usize> {
    value.checked_add(7).map(|value| value & !7)
}

pub struct CacheNoteRecord<'a> {
    pub path: &'a str,
    pub size: u64,
    pub time: NoteTime,
    pub content_hash: u64,
}

/// A note's stamp field, from its mtime field: the stamp sits in the four
/// bytes after the path length, twelve before the mtime.
pub fn note_stamp_field_offset(mtime_field_offset: usize) -> usize {
    mtime_field_offset - 12
}

pub fn cache_notes_encoded_len<N, M, D, NP, MP, DP>(
    notes: N,
    misses: M,
    direct_inputs: D,
) -> Option<usize>
where
    N: Iterator<Item = NP>,
    M: Iterator<Item = MP>,
    D: Iterator<Item = DP>,
    NP: AsRef<str>,
    MP: AsRef<str>,
    DP: AsRef<str>,
{
    fn records_len(
        mut len: usize,
        header: usize,
        paths: impl Iterator<Item = impl AsRef<str>>,
    ) -> Option<usize> {
        for path in paths {
            len = align8(len.checked_add(header)?.checked_add(path.as_ref().len())?)?;
        }
        Some(len)
    }
    let len = records_len(NOTES_HEADER_LEN, NOTE_RECORD_HEADER_LEN, notes)?;
    let len = records_len(len, PATH_RECORD_HEADER_LEN, misses)?;
    records_len(len, PATH_RECORD_HEADER_LEN, direct_inputs)
}

/// Write path-only records from `offset`; returns the offset after them.
fn encode_path_records(
    data: &mut [u8],
    mut offset: usize,
    paths: impl Iterator<Item = impl AsRef<str>>,
) -> Option<usize> {
    for path in paths {
        let path = path.as_ref();
        let path_len = u32::try_from(path.len()).ok()?;
        let record_end = offset.checked_add(PATH_RECORD_HEADER_LEN)?;
        data.get(offset..record_end)?;
        put_u32(data, offset, path_len);
        let path_end = record_end.checked_add(path.len())?;
        data.get_mut(record_end..path_end)?
            .copy_from_slice(path.as_bytes());
        offset = align8(path_end)?;
    }
    Some(offset)
}

/// Encode the variable-width notes manifest. Callers size `data` with
/// `cache_notes_encoded_len`; all hashing stays in the teardown caller so the
/// wire-format crate never reads input files or adds work to the link path.
pub fn encode_cache_notes<'a, N, M, D, MP, DP>(
    notes: N,
    misses: M,
    direct_inputs: D,
    data: &mut [u8],
) -> Option<()>
where
    N: ExactSizeIterator<Item = CacheNoteRecord<'a>>,
    M: ExactSizeIterator<Item = MP>,
    D: ExactSizeIterator<Item = DP>,
    MP: AsRef<str>,
    DP: AsRef<str>,
{
    let note_count = u32::try_from(notes.len()).ok()?;
    let miss_count = u32::try_from(misses.len()).ok()?;
    let direct_count = u32::try_from(direct_inputs.len()).ok()?;
    data.get(..NOTES_HEADER_LEN)?;
    put_u32(data, 0, note_count);
    put_u32(data, 4, miss_count);
    put_u32(data, 8, direct_count);
    let mut offset = NOTES_HEADER_LEN;
    for note in notes {
        let path_len = u32::try_from(note.path.len()).ok()?;
        let record_end = offset.checked_add(NOTE_RECORD_HEADER_LEN)?;
        data.get(offset..record_end)?;
        put_u32(data, offset, path_len);
        put_u32(data, offset + 4, note.time.stamp);
        put_u64(data, offset + 8, note.size);
        put_u64(data, offset + 16, note.time.mtime_ns);
        put_u64(data, offset + 24, note.content_hash);
        let path_end = record_end.checked_add(note.path.len())?;
        data.get_mut(record_end..path_end)?
            .copy_from_slice(note.path.as_bytes());
        offset = align8(path_end)?;
    }
    let probes = std::cell::Cell::new(false);
    let offset = encode_path_records(
        data,
        offset,
        misses.inspect(|path| {
            if environment::is_probe(path.as_ref()) {
                probes.set(true);
            }
        }),
    )?;
    put_u32(data, 12, u32::from(probes.get()));
    let offset = encode_path_records(data, offset, direct_inputs)?;
    (offset == data.len()).then_some(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheNotesCounts {
    pub notes: usize,
    pub misses: usize,
    pub direct_inputs: usize,
}

pub struct CacheNoteView<'a> {
    pub path: &'a str,
    pub size: u64,
    pub mtime_ns: u64,
    pub stamp: u32,
    pub content_hash: u64,
    pub size_field_offset: usize,
    pub mtime_field_offset: usize,
    pub content_hash_field_offset: usize,
    pub path_field_offset: usize,
}

pub struct CachePathView<'a> {
    pub path: &'a str,
    pub field_offset: usize,
}

/// Checked cursor over a cache notes manifest. It exposes semantic fields and
/// absolute repair positions without exposing the record's byte geometry.
pub struct CacheNotesCursor<'a> {
    data: &'a [u8],
    file_offset: usize,
    position: usize,
}

pub struct DecodedCacheNotes<'a> {
    pub cursor: CacheNotesCursor<'a>,
    pub counts: CacheNotesCounts,
}

const _: [(); std::mem::size_of::<(CacheNotesCursor<'static>, CacheNotesCounts)>()] =
    [(); std::mem::size_of::<DecodedCacheNotes<'static>>()];

impl<'a> DecodedCacheNotes<'a> {
    /// Visit file notes without allocating a second collection of paths.
    pub fn into_notes(mut self) -> impl Iterator<Item = CacheNoteView<'a>> {
        (0..self.counts.notes).filter_map(move |_| self.cursor.next_note())
    }
    pub fn decode(data: &'a [u8], file_offset: usize) -> Option<Self> {
        if data.len() < NOTES_HEADER_LEN {
            return None;
        }
        let counts = CacheNotesCounts {
            notes: rd_u32(data, 0)? as usize,
            misses: rd_u32(data, 4)? as usize,
            direct_inputs: rd_u32(data, 8)? as usize,
        };
        let minimum_payload = counts
            .notes
            .checked_mul(NOTE_RECORD_HEADER_LEN)?
            .checked_add(
                counts
                    .misses
                    .checked_add(counts.direct_inputs)?
                    .checked_mul(PATH_RECORD_HEADER_LEN)?,
            )?;
        if minimum_payload > data.len() - NOTES_HEADER_LEN {
            return None;
        }
        Some(DecodedCacheNotes {
            cursor: CacheNotesCursor {
                data,
                file_offset,
                position: NOTES_HEADER_LEN,
            },
            counts,
        })
    }
}

impl<'a> CacheNotesCursor<'a> {
    pub fn next_note(&mut self) -> Option<CacheNoteView<'a>> {
        let record_offset = self.position;
        let (path, header_end) = self.record_path(NOTE_RECORD_HEADER_LEN)?;
        let field_offset = |relative: usize| {
            self.file_offset
                .checked_add(record_offset)?
                .checked_add(relative)
        };
        Some(CacheNoteView {
            path,
            size: rd_u64(self.data, record_offset + 8)?,
            mtime_ns: rd_u64(self.data, record_offset + 16)?,
            stamp: rd_u32(self.data, record_offset + 4)?,
            content_hash: rd_u64(self.data, record_offset + 24)?,
            size_field_offset: field_offset(8)?,
            mtime_field_offset: field_offset(16)?,
            content_hash_field_offset: field_offset(24)?,
            path_field_offset: self.file_offset.checked_add(header_end)?,
        })
    }

    pub fn next_path(&mut self) -> Option<CachePathView<'a>> {
        let (path, path_offset) = self.record_path(PATH_RECORD_HEADER_LEN)?;
        Some(CachePathView {
            path,
            field_offset: self.file_offset.checked_add(path_offset)?,
        })
    }

    fn record_path(&mut self, header_len: usize) -> Option<(&'a str, usize)> {
        let record_offset = self.position;
        let path_offset = record_offset.checked_add(header_len)?;
        if path_offset > self.data.len() {
            return None;
        }
        let path_len = rd_u32(self.data, record_offset)? as usize;
        let path_end = path_offset.checked_add(path_len)?;
        let path = std::str::from_utf8(self.data.get(path_offset..path_end)?).ok()?;
        self.position = path_end.next_multiple_of(8);
        (self.position <= self.data.len()).then_some((path, path_offset))
    }

    pub fn is_finished(&self) -> bool {
        self.position == self.data.len()
    }
}

/// A warning a full link gave that a null or patch relink repeats (GNU ld
/// gives some on every link), kept among the missed paths under a prefix no
/// file's path carries: the stat sweep finds nothing there. `order` keeps
/// the warnings in the order given once the misses are sorted.
const REPLAYED_WARNING: &str = "\0bald-warning\0";

pub fn replayed_warning_path(order: usize, text: &str) -> String {
    format!("{REPLAYED_WARNING}{order:08}\0{text}")
}

/// The warning a missed path `replayed_warning_path` made keeps, if it is
/// one.
pub fn replayed_warning(miss: &str) -> Option<&str> {
    Some(miss.strip_prefix(REPLAYED_WARNING)?.split_once('\0')?.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_codec_returns_semantic_repair_offsets() {
        let encoded_len = cache_notes_encoded_len(
            ["object.o"].into_iter(),
            ["missing.a"].into_iter(),
            ["direct.o"].into_iter(),
        )
        .unwrap();
        let mut data = vec![0u8; encoded_len];
        encode_cache_notes(
            [CacheNoteRecord {
                path: "object.o",
                size: 10,
                time: NoteTime {
                    mtime_ns: 20,
                    stamp: 40,
                },
                content_hash: 30,
            }]
            .into_iter(),
            ["missing.a"].into_iter(),
            ["direct.o"].into_iter(),
            &mut data,
        )
        .unwrap();

        let file_offset = 1_000;
        let decoded = DecodedCacheNotes::decode(&data, file_offset).unwrap();
        let mut cursor = decoded.cursor;
        let counts = decoded.counts;
        assert_eq!(counts.notes, 1);
        assert_eq!(counts.misses, 1);
        assert_eq!(counts.direct_inputs, 1);
        let note = cursor.next_note().unwrap();
        assert_eq!(note.path, "object.o");
        assert_eq!(note.size_field_offset, file_offset + 24);
        assert_eq!(note.mtime_field_offset, file_offset + 32);
        assert_eq!(note.stamp, 40);
        assert_eq!(
            note_stamp_field_offset(note.mtime_field_offset),
            file_offset + 20
        );
        assert_eq!(rd_u32(&data, 20), Some(40));
        assert_eq!(note.content_hash_field_offset, file_offset + 40);
        assert_eq!(note.path_field_offset, file_offset + 48);
        assert_eq!(cursor.next_path().unwrap().path, "missing.a");
        assert_eq!(cursor.next_path().unwrap().path, "direct.o");
        assert!(cursor.is_finished());
    }

    #[test]
    fn notes_decoder_rejects_impossible_counts_before_allocating() {
        let mut data = [0u8; NOTES_HEADER_LEN];
        data[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(DecodedCacheNotes::decode(&data, 0).is_none());
    }
}
