//! `.relr.dyn` sizing for a planning layout, from section placement alone.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_input_cache_state::CacheRecorder;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SectionFold};
use bald_layout_assign_sections::SectionOptions;
use bald_layout_placement::Deletions;
use bald_layout_retain::Prepared;
use bald_resolve_types::Resolution;

/// What a planning pass sizes `.relr.dyn` with.
pub struct Planner<'a, 'link> {
    diagnostics: &'a Diagnostics,
    cache: CacheRecorder<'link>,
    storage: &'link LinkStorage,
    word: u64,
}

impl<'a, 'link> Planner<'a, 'link> {
    pub fn new(
        diagnostics: &'a Diagnostics,
        cache: CacheRecorder<'link>,
        storage: &'link LinkStorage,
        word: u64,
    ) -> Self {
        Self { diagnostics, cache, storage, word }
    }

    /// `.relr.dyn`'s size once `prepared` is placed. A full planning layout
    /// also assigned every symbol value, only to discard them (40 ms of a
    /// 1.25 s Firefox debug link), but RELR sites need only the placement.
    /// `plan_in_full` serves memory-tagged images, whose sections move with
    /// symbol values, and checks the shortcut in debug builds.
    pub fn relr_size(
        &self,
        (files, folds): (&[FileRef<'link>], &[SectionFold]),
        sections: SectionOptions<'_>,
        resolution: &mut Resolution<'link>,
        prepared: &Prepared<'link>,
        plan_in_full: impl FnOnce(&mut Resolution<'link>) -> Result<bald_layout_types::Layout<'link>>,
    ) -> Result<u64> {
        let full = |resolution: &mut Resolution<'link>| -> Result<u64> {
            let layout = plan_in_full(resolution)?;
            Ok(bald_reloc::relr_words(files, resolution, &layout, self.word)?.len() as u64 * self.word)
        };
        let Some(size) = self.placed_size((files, folds), sections, resolution, prepared)? else {
            return full(resolution);
        };
        debug_assert_eq!(size, full(resolution)?, "RELR size from placement differs from a full planning layout");
        Ok(size)
    }

    // The placement `assign_addresses` starts from, as `finish` hands it over.
    fn placed_size(
        &self,
        (files, folds): (&[FileRef<'link>], &[SectionFold]),
        sections: SectionOptions<'_>,
        resolution: &Resolution<'link>,
        prepared: &Prepared<'link>,
    ) -> Result<Option<u64>> {
        let Prepared { mut bin, shape, .. } = prepared.duplicate(self.storage);
        bald_layout_placement::apply_folds(&mut bin.placements, folds);
        let folded = bald_folded_sections::FoldedSections::new(folds, files.iter().map(|file| file.sections.len()));
        let reuse =
            bald_relink_reuse::Session::open_derived(self.cache.read(), bald_relink_reuse::ReuseStore::ElfLayout);
        let deletions = Deletions::default();
        let bald_layout_assign_state::Prepared { layout, .. } = bald_layout_assign_link_order::prepare(
            (reuse.as_deref(), self.diagnostics),
            self.storage,
            files,
            resolution,
            bin,
            shape,
            sections,
            (&deletions, &folded),
        )?;
        if let Some(session) = reuse {
            session.save();
        }
        let dynamic = layout.synthetic.dyn_info.as_ref().filter(|info| info.layout.memtag_globals.is_none());
        let Some(dynamic) = dynamic else {
            return Ok(None);
        };
        let layout_view = bald_reloc::RelrLayout {
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            iplt: &layout.synthetic.iplt,
            abs64_sites: &layout.synthetic.abs64_sites,
            global_flags: &layout.synthetic.global_flags,
            glob_dat: &dynamic.metadata.glob_dat,
            pie: sections.pie || sections.shared,
            unaligned_words: bald_reloc::unaligned_dynamic_word(sections.arch, sections.lld, 1),
            lld: sections.lld,
            arch: sections.arch,
            word: self.word,
            memtag: None,
            deletions: &deletions,
        };
        Ok(Some(bald_reloc::relr_words_of(files, resolution, layout_view)?.len() as u64 * self.word))
    }
}
