//! Match cold object provenance to the cache file a warm patch edits.
use bald_input_note::Note;
use rustc_hash::FxHashMap;

type Data<'a> = FxHashMap<(usize, usize), Option<&'a str>>;

pub(super) struct Origins<'a> {
    paths: FxHashMap<&'a str, &'a Note<'a>>,
    notes: &'a [Note<'a>],
    data: std::cell::OnceCell<Data<'a>>,
}
impl<'a> Origins<'a> {
    pub(super) fn new(notes: &'a [Note<'a>]) -> Self {
        Self {
            paths: notes
                .iter()
                .map(|note| (note.path.as_str(), note))
                .collect(),
            notes,
            data: std::cell::OnceCell::new(),
        }
    }
    fn data(&self) -> &Data<'_> {
        self.data.get_or_init(|| {
            let mut data = FxHashMap::default();
            for note in self.notes {
                let key = (note.data.as_ptr() as usize, note.data.len());
                let value = note.path.as_str();
                data.entry(key)
                    .and_modify(|path: &mut Option<&str>| {
                        if *path != Some(value) {
                            *path = None;
                        }
                    })
                    .or_insert(Some(value));
            }
            data
        })
    }
    pub(super) fn get<'b>(
        &'b self,
        path: &'b str,
        member: &'b str,
        bytes: &[u8],
    ) -> Option<(&'b str, &'b str)> {
        if self
            .paths
            .get(path)
            .is_some_and(|note| !note.data.starts_with(bald_ar::THIN_MAGIC))
        {
            return Some((path, member));
        }
        let path = self
            .data()
            .get(&(bytes.as_ptr() as usize, bytes.len()))?
            .as_ref()?;
        Some((path, ""))
    }
}

#[cfg(test)]
mod tests {
    use super::Origins;
    use bald_input_note::Note;
    fn note<'a>(path: &str, data: &'a [u8]) -> Note<'a> {
        Note {
            path: path.to_owned(),
            size: data.len() as u64,
            time: bald_input_name::NoteTime {
                mtime_ns: 0,
                stamp: 0,
            },
            racy: false,
            data,
            stable: false,
            content_hash: Default::default(),
        }
    }
    #[test]
    fn thin_source_uses_exact_external_mapping_and_ignores_punctuation() {
        let bytes = b"object";
        let notes = [
            note("odd(.a", bald_ar::THIN_MAGIC),
            note("external).o", bytes),
        ];
        let index = Origins::new(&notes);
        assert_eq!(
            index.get("odd(.a", "member(o)", bytes),
            Some(("external).o", ""))
        );
        assert_eq!(
            index.get("external).o", "", bytes),
            Some(("external).o", ""))
        );
        assert_eq!(index.get("missing", "", b"other"), None);
    }
    #[test]
    fn same_mapping_with_distinct_paths_is_ambiguous() {
        let bytes = b"object";
        let notes = [note("a", bytes), note("b", bytes), note("a", bytes)];
        let index = Origins::new(&notes);
        assert_eq!(index.get("unknown", "member", bytes), None);
        assert_eq!(index.get("a", "", bytes), Some(("a", "")));
    }
    #[test]
    fn regular_archive_preserves_exact_member_and_does_not_build_data_index() {
        let notes = [note("archive(a)", bald_ar::ARCHIVE_MAGIC)];
        let index = Origins::new(&notes);
        assert_eq!(
            index.get("archive(a)", "member(b)", b"object"),
            Some(("archive(a)", "member(b)"))
        );
        assert!(index.data.get().is_none());
    }
}
