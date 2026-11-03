//! GNU retains debug sections reached from the debug information it keeps.
use crate::{Live, definition_section};
use bald_input_types::{FileRef, InputSectionId};

pub(super) fn sweep(
    pre: &bald_gc_pre::GcPre,
    live: &Live,
    files: &[FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    discarded: &mut [Option<Vec<bool>>],
    candidates: Vec<InputSectionId>,
) {
    let pending = Live::new(files);
    for &section in &candidates {
        pending.mark(section);
    }
    let reached = Live::new(files);
    let mut work = Vec::new();
    for (file, object) in files.iter().enumerate() {
        for (section, header) in object.sections.iter().enumerate() {
            let id = InputSectionId::from_usize_unchecked(file, section);
            if header.sh_flags & bald_elf_types::SHF_ALLOC == 0
                && object.sec_class[section].named()
                && bald_layout_bin_names::gnu_debugging_section(object.section_name(header))
                && !pending.get(id)
                && (live.get(id)
                    || pre.collectable[file].get(section / 64).is_none_or(|word| word & (1u64 << (section % 64)) == 0))
                && !discarded[file].as_ref().is_some_and(|mask| mask[section])
            {
                reached.mark(id);
                work.push(id);
            }
        }
    }
    while let Some(source) = work.pop() {
        let object = &files[source.file().index()];
        let Ok(relocations) = object.relas_for(source.section().index()) else {
            continue;
        };
        for relocation in relocations {
            let symbol = relocation.sym() as usize;
            if symbol >= object.symbols.len() {
                continue;
            }
            let target = if symbol < object.first_global {
                object.sym_real_section(symbol).map(|section| InputSectionId::new(source.file(), section))
            } else {
                resolution.file_globals[source.file().index()]
                    .get(symbol - object.first_global)
                    .and_then(|id| definition_section(files, resolution.globals[id.index()].def))
            };
            if let Some(target) = target
                && !files[target.file().index()].sec_class[target.section().index()].alloc()
                && !discarded[target.file().index()].as_ref().is_some_and(|mask| mask[target.section().index()])
                && reached.mark(target)
            {
                live.mark(target);
                work.push(target);
            }
        }
    }
    for section in candidates {
        if !reached.get(section) {
            let file = section.file().index();
            discarded[file].get_or_insert_with(|| vec![false; files[file].sections.len()])[section.section().index()] =
                true;
        }
    }
}
