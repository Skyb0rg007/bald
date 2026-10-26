//! Share a small source's final identity check between its fingerprint and hash.
use bald_input_fingerprint::probe_hash;
use bald_input_note::Note;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct HashMemo<'notes, 'link> {
    notes: &'notes [Note<'link>],
    index: BTreeMap<&'notes str, usize>,
    hashes: Vec<AtomicU64>,
    limit: usize,
}
impl<'notes, 'link> HashMemo<'notes, 'link> {
    pub fn new(notes: &'notes [Note<'link>], limit: usize) -> Self {
        Self {
            notes,
            limit,
            index: notes
                .iter()
                .enumerate()
                .map(|(i, n)| (n.path.as_str(), i))
                .collect(),
            hashes: notes.iter().map(|_| AtomicU64::new(0)).collect(),
        }
    }
    pub fn source_size(&self, path: &str, fallback: u64) -> u64 {
        self.index
            .get(path)
            .map_or(fallback, |&i| self.notes[i].size)
    }
    /// Only an exact raw view, matching initial time and absent digest qualify.
    /// Borrowed inputs need a final identity check; private bytes retain their generation.
    pub fn prepare(
        &self,
        path: &str,
        data: &[u8],
        size: u64,
        time: (u64, u32),
    ) -> Option<(usize, u64)> {
        let &i = self.index.get(path)?;
        let note = &self.notes[i];
        let verified = note.content_hash.verified_raw().filter(|_| note.stable);
        ((note.stable || !note.racy)
            && (note.content_hash.is_none() || verified.is_some())
            && note.size == size
            && note.size == data.len() as u64
            && note.time.mtime_ns == time.0
            && (note.time.stamp == time.1 || (note.stable && note.time.stamp == !time.1))
            && data.len() <= self.limit
            && std::ptr::eq(note.data, data))
        .then(|| (i, verified.unwrap_or_else(|| probe_hash(data))))
    }
    pub fn stable(&self, pending: Option<(usize, u64)>) -> bool {
        pending.is_some_and(|(i, _)| self.notes[i].stable)
    }
    /// Keep the record's legacy inverted-stamp check, but require the
    /// note's exact initial time before sharing a borrowed view's hash. Private
    /// immutable bytes need no path check. Disappearance keeps the existing policy.
    pub fn validate(
        &self,
        pending: Option<(usize, u64)>,
        record: (u64, u32),
        now: Option<bald_input_name::NoteTime>,
        vanished: impl FnOnce() -> bool,
    ) -> bool {
        if let Some((i, hash)) = pending.filter(|_| self.stable(pending)) {
            self.hashes[i].store(hash, Ordering::Relaxed);
            return true;
        }
        let record_matches = now.is_some_and(|n| {
            n.mtime_ns == record.0 && (n.stamp == record.1 || n.stamp == !record.1)
        });
        let note_matches = pending.is_some_and(|(i, _)| now == Some(self.notes[i].time));
        let gone = (!record_matches || (pending.is_some() && !note_matches)) && vanished();
        if let Some((i, hash)) = pending
            && (note_matches || gone)
        {
            self.hashes[i].store(hash, Ordering::Relaxed);
        }
        record_matches || gone
    }
    pub fn get_or_else(&self, note: &Note<'_>, fallback: impl FnOnce() -> u64) -> u64 {
        note.content_hash
            .unwrap_or_else(|| self.cached(&note.path).unwrap_or_else(fallback))
    }
    pub fn cached(&self, path: &str) -> Option<u64> {
        let hash = self.hashes[*self.index.get(path)?].load(Ordering::Relaxed);
        (hash != 0).then_some(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::HashMemo;
    use bald_input_name::NoteTime;
    use bald_input_note::Note;
    #[test]
    fn verified_raw_digests_require_a_private_exact_source_view() {
        use bald_input_copy_hash::Digest;
        let bytes = b"raw snapshot";
        let note = Note {
            path: "input.o".into(),
            size: bytes.len() as u64,
            time: NoteTime {
                mtime_ns: 2,
                stamp: 3,
            },
            racy: false,
            stable: true,
            data: bytes,
            content_hash: Digest::VerifiedRaw(bald_input_fingerprint::probe_hash(bytes)),
        };
        let notes = [note.clone()];
        let memo = HashMemo::new(&notes, 64);
        assert!(
            memo.prepare("input.o", bytes, bytes.len() as u64, (2, 3))
                .is_some()
        );
        let notes = [Note {
            stable: false,
            ..note.clone()
        }];
        assert!(
            HashMemo::new(&notes, 64)
                .prepare("input.o", bytes, bytes.len() as u64, (2, 3))
                .is_none()
        );
        let notes = [Note {
            content_hash: Digest::Known(1),
            ..note
        }];
        assert!(
            HashMemo::new(&notes, 64)
                .prepare("input.o", bytes, bytes.len() as u64, (2, 3))
                .is_none()
        );
    }
    #[test]
    fn immutable_raw_views_keep_the_linked_generation_without_path_checks() {
        let bytes = b"private generation";
        let note = Note {
            path: "input.o".into(),
            size: bytes.len() as u64,
            time: NoteTime {
                mtime_ns: 2,
                stamp: 3,
            },
            racy: true,
            stable: true,
            data: bytes,
            content_hash: Default::default(),
        };
        let notes = [note.clone()];
        let memo = HashMemo::new(&notes, 64);
        let pending = memo.prepare("input.o", bytes, bytes.len() as u64, (2, !3));
        assert!(memo.stable(pending));
        assert!(memo.validate(pending, (2, !3), None, || panic!(
            "no path observation required"
        )));
        assert_eq!(
            memo.cached("input.o"),
            Some(bald_input_fingerprint::probe_hash(bytes))
        );
        let foreign = bytes.to_vec();
        assert!(
            memo.prepare("input.o", &foreign, bytes.len() as u64, (2, !3))
                .is_none()
        );
        assert!(
            memo.prepare("input.o", bytes, bytes.len() as u64, (3, !3))
                .is_none()
        );
        let notes = [Note { size: 1, ..note }];
        assert!(
            HashMemo::new(&notes, 64)
                .prepare("input.o", bytes, 1, (2, !3))
                .is_none()
        );
    }
    #[test]
    fn only_identical_source_views_and_a_successful_final_check_share_a_hash() {
        let bytes = b"input bytes";
        let notes = [Note {
            path: "input.o".into(),
            size: bytes.len() as u64,
            time: NoteTime {
                mtime_ns: 2,
                stamp: 3,
            },
            racy: false,
            stable: false,
            data: bytes,
            content_hash: Default::default(),
        }];
        let memo = HashMemo::new(&notes, 32);
        let pending = memo.prepare("input.o", bytes, bytes.len() as u64, (2, 3));
        assert!(pending.is_some());
        assert!(!memo.validate(
            pending,
            (2, 3),
            Some(NoteTime {
                mtime_ns: 2,
                stamp: 4
            }),
            || false
        ));
        assert!(memo.cached("input.o").is_none());
        assert!(memo.validate(
            pending,
            (2, 3),
            Some(NoteTime {
                mtime_ns: 2,
                stamp: !3
            }),
            || false
        ));
        assert!(memo.cached("input.o").is_none());
        let foreign = bytes.to_vec();
        assert!(
            memo.prepare("input.o", &foreign, bytes.len() as u64, (2, 3))
                .is_none()
        );
        assert!(
            memo.prepare("input.o", bytes, bytes.len() as u64, (2, 4))
                .is_none()
        );
        assert!(memo.prepare("input.o", bytes, 7, (2, 3)).is_none());
        assert!(memo.validate(
            pending,
            (2, 3),
            Some(NoteTime {
                mtime_ns: 2,
                stamp: 3
            }),
            || panic!("identity already verified")
        ));
        assert_eq!(
            memo.cached("input.o"),
            Some(bald_input_fingerprint::probe_hash(bytes))
        );
        assert!(
            HashMemo::new(&notes, 1)
                .prepare("input.o", bytes, bytes.len() as u64, (2, 3))
                .is_none()
        );
    }
}
