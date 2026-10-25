//! Digests remain valid only while the complete recorded input identity agrees.
use crate::{CacheNoteView, DecodedCacheNotes};
use bald_input_name::NoteTime;
use rustc_hash::FxHashMap;

pub struct RetainedNotes<'a>(FxHashMap<&'a str, CacheNoteView<'a>>);
impl<'a> RetainedNotes<'a> {
    /// Small recordings cannot amortize building another identity index.
    pub fn for_large_inputs(
        data: &'a [u8],
        offset: usize,
        sizes: impl Iterator<Item = usize>,
    ) -> Option<Self> {
        let count = DecodedCacheNotes::decode(data, offset)?.counts.notes;
        // The index includes all old notes, even when few inputs can reuse a
        // digest. Do not make many tiny files pay for one large contribution.
        let minimum = count.saturating_mul(4096).max(1 << 20);
        (sizes.fold(0usize, usize::saturating_add) >= minimum)
            .then(|| Self::decode(data, offset))
            .flatten()
    }

    pub fn decode(data: &'a [u8], offset: usize) -> Option<Self> {
        let mut decoded = DecodedCacheNotes::decode(data, offset)?;
        let mut notes =
            FxHashMap::with_capacity_and_hasher(decoded.counts.notes, Default::default());
        for _ in 0..decoded.counts.notes {
            let note = decoded.cursor.next_note()?;
            if notes.insert(note.path, note).is_some() {
                return None;
            }
        }
        Some(Self(notes))
    }

    /// Zero is retained as an unknown digest: it still carries an identity.
    /// Callers must reject racy current reads and recheck the file at publication.
    pub fn content_hash(&self, path: &str, size: u64, time: NoteTime) -> Option<u64> {
        let note = self.0.get(path)?;
        (note.size == size && note.mtime_ns == time.mtime_ns && note.stamp == time.stamp)
            .then_some(note.content_hash)
    }
}

/// Identity changes, missing notes and current racy reads require publication
/// of a new generation, even for files without parsed symbol tables.
pub fn notes_moved<'a>(
    stored: &[u8],
    offset: usize,
    mut notes: impl Iterator<Item = (&'a str, u64, NoteTime, bool)>,
) -> bool {
    let Some(known) = RetainedNotes::decode(stored, offset) else {
        return true;
    };
    notes.any(|(path, size, time, racy)| racy || known.content_hash(path, size, time).is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};

    fn encoded(hashes: &[u64]) -> Vec<u8> {
        let paths = vec!["object.o"; hashes.len()];
        let mut bytes = vec![
            0;
            cache_notes_encoded_len(
                paths.into_iter(),
                std::iter::empty::<&str>(),
                std::iter::empty::<&str>()
            )
            .unwrap()
        ];
        encode_cache_notes(
            hashes.iter().map(|&content_hash| CacheNoteRecord {
                path: "object.o",
                size: 10,
                time: NoteTime {
                    mtime_ns: 20,
                    stamp: 30,
                },
                content_hash,
            }),
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>(),
            &mut bytes,
        )
        .unwrap();
        bytes
    }

    #[test]
    fn retained_digests_require_size_mtime_and_stamp_including_unknowns() {
        let bytes = encoded(&[40]);
        let notes = RetainedNotes::decode(&bytes, 0).unwrap();
        let time = NoteTime {
            mtime_ns: 20,
            stamp: 30,
        };
        assert_eq!(notes.content_hash("object.o", 10, time), Some(40));
        assert_eq!(notes.content_hash("other.o", 10, time), None);
        assert_eq!(notes.content_hash("object.o", 11, time), None);
        assert_eq!(
            notes.content_hash(
                "object.o",
                10,
                NoteTime {
                    mtime_ns: 21,
                    ..time
                }
            ),
            None
        );
        assert_eq!(
            notes.content_hash("object.o", 10, NoteTime { stamp: !30, ..time }),
            None
        );
        let unknown = encoded(&[0]);
        assert_eq!(
            RetainedNotes::decode(&unknown, 0)
                .unwrap()
                .content_hash("object.o", 10, time),
            Some(0)
        );
    }

    #[test]
    fn identity_matching_does_not_allow_racy_reads_or_force_unknown_hashes() {
        let bytes = encoded(&[0]);
        let time = NoteTime {
            mtime_ns: 20,
            stamp: 30,
        };
        assert!(!notes_moved(
            &bytes,
            0,
            [("object.o", 10, time, false)].into_iter()
        ));
        assert!(notes_moved(
            &bytes,
            0,
            [("object.o", 10, time, true)].into_iter()
        ));
        assert!(RetainedNotes::for_large_inputs(&bytes, 0, [1048575].into_iter()).is_none());
        assert!(RetainedNotes::for_large_inputs(&bytes, 0, [524288, 524288].into_iter()).is_some());
        assert!(
            RetainedNotes::for_large_inputs(&bytes, 0, [usize::MAX, usize::MAX].into_iter())
                .is_some()
        );
    }

    #[test]
    fn malformed_and_duplicate_notes_do_not_supply_digests() {
        assert!(RetainedNotes::decode(&[], 0).is_none());
        let bytes = encoded(&[40, 40]);
        assert!(RetainedNotes::decode(&bytes, 0).is_none());
        let mut truncated = encoded(&[40]);
        truncated.truncate(32);
        assert!(RetainedNotes::decode(&truncated, 0).is_none());
    }
}
