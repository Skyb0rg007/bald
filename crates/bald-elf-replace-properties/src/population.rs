//! Complete direct-input population for the rare changed-property proof.
use bald_elf_replace_state::State;
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_format::Loaded;
use bald_input_load::InputContext;

/// The already-proved relink inputs and their original manifest.
pub struct Population<'l, 'c, 'link> {
    pub loaded: &'l Loaded<'l>,
    pub changes: &'c ForeignChanges,
    pub state: Option<&'l State>,
    pub context: &'c InputContext<'link>,
}
use bald_elf_replace::Changed;
use bald_input_cache_notes::DecodedCacheNotes;

impl Population<'_, '_, '_> {
    pub(super) fn sources<'a>(
        &'a self,
        changed: &'a [Changed<'_>],
        donors: &[String],
    ) -> Result<Vec<(&'a str, &'a [u8])>, String> {
        // Every selected member is recorded, even one with no globals.
        // Archive descriptors alone do not imply any selected member.
        if self.loaded.index.keys().any(|key| key.ends_with(b")"))
            || self.state.is_some_and(|s| s.objects.iter().any(|o| o.hash != 0 && o.key.ends_with(')')))
            || changed.iter().any(|c| c.hash != 0 && c.key.ends_with(')'))
        {
            return Err("selected archive properties need a full link".into());
        }
        let notes = DecodedCacheNotes::decode(self.loaded.notes, self.loaded.notes_off)
            .ok_or("property input manifest is unreadable")?;
        let mut sources = Vec::new();
        for note in notes.into_notes().filter(|note| note.size != bald_input_cache_notes::directory::SIZE) {
            if donors.iter().any(|p| p == note.path)
                || self.changes.files.iter().any(|f| f.cache_path == note.path)
                || changed.iter().any(|c| c.key == note.path)
                || self.changes.churn.iter().any(|c| c.removed.iter().any(|p| p == note.path))
            {
                continue;
            }
            let path = self
                .changes
                .cache
                .rename
                .iter()
                .flat_map(|r| &r.renamed)
                .find(|(old, _)| old == note.path)
                .map_or(note.path, |(_, now)| now.as_str());
            let data = bald_input_load::shared::read_raw(self.context, std::path::Path::new(path))
                .map_err(|e| format!("property input {path} is unreadable: {e}"))?;
            sources.push((path, data));
        }
        // Synthetic empty objects stand for inputs that were removed.
        for c in changed.iter().filter(|c| c.hash != 0 && !donors.contains(&c.key)) {
            if !sources.iter().any(|(_, data)| data.as_ptr() == c.object.elf.data.as_ptr()) {
                sources.push((c.key.as_str(), c.object.elf.data));
            }
        }
        Ok(sources)
    }
}
