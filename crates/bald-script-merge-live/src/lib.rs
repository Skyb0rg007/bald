//! Fragment roots for the script-owned merging path.
#![forbid(clippy::pub_use)]
use bald_elf_types::{SHF_ALLOC, STT_SECTION};
use bald_gc_edges::merge::MergeRoot;
use bald_input_types::{FileRef, InputSectionId, InputSymbolId};
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

#[derive(Default)]
pub struct Live {
    offsets: FxHashMap<InputSectionId, Vec<u64>>,
    whole: rustc_hash::FxHashSet<InputSectionId>,
}
impl Live {
    pub fn new(
        files: &[FileRef<'_>],
        resolution: &Resolution<'_>,
        placements: &[&mut [Placement]],
        roots: &[MergeRoot],
    ) -> anyhow::Result<Self> {
        let mut live = Self::default();
        let dropped = |file: usize, section: usize| {
            placements[file]
                .get(section)
                .is_none_or(|p| p.out_sec == DROPPED)
        };
        for root in roots {
            if root.needs_global_scan() {
                let fi = root.file.index();
                let obj = files[fi];
                for source in 0..obj.sections.len() {
                    if dropped(fi, source) || obj.sections[source].sh_flags & SHF_ALLOC == 0 {
                        continue;
                    }
                    for rela in obj.relas_for(source)? {
                        let sym = rela.sym() as usize;
                        if sym < obj.first_global {
                            continue;
                        }
                        let Some(&id) = resolution.file_globals[fi].get(sym - obj.first_global)
                        else {
                            continue;
                        };
                        let Definition::Section(target) = resolution.globals[id.index()].def else {
                            continue;
                        };
                        let owner = files[target.file.index()];
                        let symbol = &owner.symbols[target.sym.index()];
                        let addend = if symbol.sym_type() == STT_SECTION {
                            rela.r_addend as i128
                        } else {
                            0
                        };
                        live.symbol(files, target, addend);
                    }
                }
            } else if root.is_whole() {
                if !dropped(root.file.index(), root.target_section.index()) {
                    live.whole
                        .insert(InputSectionId::new(root.file, root.target_section));
                }
            } else if !dropped(root.file.index(), root.source().index()) {
                if let Some(id) = root.global_symbol() {
                    if let Definition::Section(target) = resolution.globals[id.index()].def {
                        live.symbol(files, target, 0);
                    }
                } else {
                    live.offsets
                        .entry(InputSectionId::new(root.file, root.target_section))
                        .or_default()
                        .push(root.offset as u64);
                }
            }
        }
        for offsets in live.offsets.values_mut() {
            offsets.sort_unstable();
            offsets.dedup();
        }
        Ok(live)
    }
    fn symbol(&mut self, files: &[FileRef<'_>], target: InputSymbolId, addend: i128) {
        let owner = files[target.file.index()];
        if let Some(section) = owner.sym_real_section(target.sym.index()) {
            let offset = owner.symbols[target.sym.index()].st_value as i128 + addend;
            if let Ok(offset) = u64::try_from(offset) {
                self.offsets
                    .entry(InputSectionId::new(target.file, section))
                    .or_default()
                    .push(offset);
            }
        }
    }
    pub fn whole(&mut self, section: InputSectionId) {
        self.whole.insert(section);
    }
    pub fn whole_input(&self, files: &[FileRef<'_>], section: InputSectionId, lld: bool) -> bool {
        let flags = files[section.file().index()].sections[section.section().index()].sh_flags;
        flags & SHF_ALLOC == 0
            || flags & (1 << 21) != 0
            || self.whole.contains(&section)
            || !lld
                && self
                    .offsets
                    .get(&section)
                    .is_some_and(|offsets| !offsets.is_empty())
    }
    pub fn keeps(
        &self,
        files: &[FileRef<'_>],
        section: InputSectionId,
        offset: u64,
        len: u64,
        lld: bool,
    ) -> bool {
        let flags = files[section.file().index()].sections[section.section().index()].sh_flags;
        flags & SHF_ALLOC == 0
            || flags & (1 << 21) != 0
            || self.whole.contains(&section)
            || self.offsets.get(&section).is_some_and(|offsets| {
                !lld || offsets
                    .get(offsets.partition_point(|&at| at < offset))
                    .is_some_and(|&at| at < offset + len)
            })
    }
}
