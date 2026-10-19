//! Recover source identities after name-free null links retargeted the manifest.
use crate::Snapshot;
use bald_input_cache_notes::DecodedCacheNotes;
use rustc_hash::FxHashMap;

pub struct InputRenames {
    pub paths: Vec<(String, String)>,
    pub historical: bool,
}

impl Snapshot {
    pub fn input_renames(
        &self,
        notes: &[u8],
        notes_offset: usize,
        incoming: &[(String, String)],
    ) -> Option<InputRenames> {
        let decoded = DecodedCacheNotes::decode(notes, notes_offset)?;
        if decoded.counts.direct_inputs != self.direct_files.len() {
            return None;
        }
        let mut cursor = decoded.cursor;
        for _ in 0..decoded.counts.notes {
            cursor.next_note()?;
        }
        for _ in 0..decoded.counts.misses {
            cursor.next_path()?;
        }
        let current: FxHashMap<_, _> = incoming
            .iter()
            .map(|(old, new)| (old.as_str(), new.as_str()))
            .collect();
        let mut paths = Vec::new();
        let mut historical = false;
        for index in &self.direct_files {
            let cached = cursor.next_path()?.path;
            let Some(index) = index else { continue };
            let file = self.files.get(*index)?;
            historical |= file.path != cached;
            let now = current.get(cached).copied().unwrap_or(cached);
            if file.path != now {
                paths.push((file.path.clone(), now.to_owned()));
            }
        }
        if !cursor.is_finished() {
            return None;
        }
        // Preserve aliases for inputs omitted from a snapshot when there was
        // no intervening null rename. Otherwise positions recover the complete
        // mapping from the snapshot's original names to today's names.
        if !historical {
            paths = incoming.to_vec();
        }
        Some(InputRenames { paths, historical })
    }
}
