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
    pub fn get_or_else(
        &self,
        note: &Note<'_>,
        current: impl FnOnce() -> bool,
        fallback: impl FnOnce() -> u64,
    ) -> u64 {
        let deferred = note.content_hash.is_some() && note.content_hash.plan().is_some();
        let hash = note
            .content_hash
            .unwrap_or_else(|| self.cached(&note.path).unwrap_or_else(fallback));
        // A deferred mapped digest can read the body after the output writer.
        // Only a private generation may omit the final source identity check.
        if hash != 0 && deferred && !note.stable && !current() {
            0
        } else {
            hash
        }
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
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn borrowed_deferred_digests_cannot_publish_after_the_source_moves() {
        if !std::is_x86_feature_detected!("avx512f") {
            return;
        }
        let size = (4 << 20) + 64;
        let names = b"\0.data\0.shstrtab\0";
        let names_at = 64 + size;
        let table = (names_at + names.len()).next_multiple_of(8);
        let mut bytes = vec![0; table + 192];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 3), (62, 2)] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&(table as u64).to_le_bytes());
        for (i, name, kind, flags, offset, len) in [
            (1, 1u32, 1u32, 3u64, 64, size),
            (2, 7, 3, 0, names_at, names.len()),
        ] {
            let at = table + i * 64;
            bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&(len as u64).to_le_bytes());
        }
        bytes[names_at..names_at + names.len()].copy_from_slice(names);
        bytes[64..64 + size].fill(37);
        let hash = bald_input_fingerprint::probe_hash(&bytes);
        for racy in [false, true] {
            let digest =
                bald_input_copy_hash::Digest::new(&bytes, bytes.len() as u64, racy, None, true);
            let plans = bald_input_copy_hash::Plans::new(digest.plan().into_iter());
            let mut output = vec![0; size];
            assert!(plans.copy(&bytes[64..64 + size], &mut output));
            assert_eq!(output, bytes[64..64 + size]);
            let note = Note {
                path: "input.o".into(),
                size: bytes.len() as u64,
                time: NoteTime {
                    mtime_ns: 2,
                    stamp: 3,
                },
                racy,
                stable: false,
                data: &bytes,
                content_hash: digest,
            };
            let notes = [note.clone()];
            let memo = HashMemo::new(&notes, 64);
            let fallback = || panic!("the supplied digest bypasses hashing");
            assert_eq!(memo.get_or_else(&note, || false, fallback), 0);
            assert_eq!(memo.get_or_else(&note, || true, fallback), hash);
            let private = Note {
                stable: true,
                ..note
            };
            assert_eq!(
                memo.get_or_else(&private, || panic!("private generation"), fallback),
                hash
            );
        }
    }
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
