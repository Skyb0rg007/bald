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
    /// Only an exact raw view, stable initial time and absent digest qualify.
    /// The caller must check that identity after both fingerprint and hash reads.
    pub fn prepare(
        &self,
        path: &str,
        data: &[u8],
        size: u64,
        time: (u64, u32),
    ) -> Option<(usize, u64)> {
        let &i = self.index.get(path)?;
        let note = &self.notes[i];
        (!note.racy
            && note.content_hash.is_none()
            && note.size == size
            && (note.time.mtime_ns, note.time.stamp) == time
            && data.len() <= self.limit
            && std::ptr::eq(note.data, data))
        .then(|| (i, probe_hash(data)))
    }
    /// Keep the record's legacy inverted-stamp check, but require the
    /// note's exact initial time before sharing its hash. One observation
    /// then covers both reads; disappearance retains the existing policy.
    pub fn validate(
        &self,
        pending: Option<(usize, u64)>,
        record: (u64, u32),
        now: Option<bald_input_name::NoteTime>,
        vanished: impl FnOnce() -> bool,
    ) -> bool {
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
