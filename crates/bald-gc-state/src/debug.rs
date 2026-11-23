//! GNU retains debug sections reached from the debug information it keeps.
use crate::{Live, definition_section};
use bald_input_types::{FileRef, InputSectionId};
use rayon::iter::{IndexedParallelIterator, IntoParallelRefIterator, ParallelIterator};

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
    // Every file's kept debug sections start the walk; finding them reads
    // every section name (Firefox debug: millions), so do it per file in parallel.
    let mut work: Vec<InputSectionId> = (files.par_iter().enumerate())
        .flat_map_iter(|(file, object)| {
            let (pending, reached, discarded) = (&pending, &reached, &*discarded);
            object.sections.iter().enumerate().filter_map(move |(section, header)| {
                let id = InputSectionId::from_usize_unchecked(file, section);
                (header.sh_flags & bald_elf_types::SHF_ALLOC == 0
                    && object.sec_class[section].named()
                    && bald_layout_bin_names::gnu_debugging_section(object.section_name(header))
                    && !pending.get(id)
                    && (live.get(id)
                        || pre.collectable[file]
                            .get(section / 64)
                            .is_none_or(|word| word & (1u64 << (section % 64)) == 0))
                    && !discarded[file].as_ref().is_some_and(|mask| mask[section])
                    && reached.mark(id))
                .then_some(id)
            })
        })
        .collect();
    // With no global defined in a non-allocated section, a debug relocation
    // reaches only its own file. A file without candidates in which every
    // non-allocated section a local symbol names is already reached or
    // discarded can mark nothing: leave its sections out of the walk
    // (Firefox debug libxul: 185 of 3169 files remain).
    let local_only = !resolution.globals.par_iter().any(|global| {
        definition_section(files, global.def)
            .is_some_and(|t| !files[t.file().index()].sec_class[t.section().index()].alloc())
    });
    if local_only {
        let mut open = vec![false; files.len()];
        for section in &candidates {
            open[section.file().index()] = true;
        }
        let open: Vec<bool> = (files.par_iter().enumerate().zip(open))
            .map(|((file, object), open)| {
                open || (0..object.first_global).any(|symbol| {
                    object.sym_real_section(symbol).is_some_and(|section| {
                        !object.sec_class[section.index()].alloc()
                            && !reached
                                .get(InputSectionId::new(bald_input_types::FileId::from_usize_unchecked(file), section))
                            && !discarded[file].as_ref().is_some_and(|mask| mask[section.index()])
                    })
                })
            })
            .collect();
        work.retain(|section| open[section.file().index()]);
    }
    // Reachability marks are atomic and order-independent: walk each level of
    // the frontier in parallel. Firefox's debug libxul keeps hundreds of
    // millions of debug relocations, which one thread took 330 ms to read.
    let (reached, discarded_view): (&Live, &[Option<Vec<bool>>]) = (&reached, discarded);
    while !work.is_empty() {
        work = work
            .par_iter()
            .flat_map_iter(|&source| {
                let object = &files[source.file().index()];
                let relocations = object.relas_for(source.section().index()).ok();
                relocations.into_iter().flatten().filter_map(move |relocation| {
                    let symbol = relocation.sym() as usize;
                    if symbol >= object.symbols.len() {
                        return None;
                    }
                    let target = if symbol < object.first_global {
                        object.sym_real_section(symbol).map(|section| InputSectionId::new(source.file(), section))
                    } else {
                        resolution.file_globals[source.file().index()]
                            .get(symbol - object.first_global)
                            .and_then(|id| definition_section(files, resolution.globals[id.index()].def))
                    }?;
                    (!files[target.file().index()].sec_class[target.section().index()].alloc()
                        && !discarded_view[target.file().index()]
                            .as_ref()
                            .is_some_and(|mask| mask[target.section().index()])
                        && reached.mark(target))
                    .then(|| {
                        live.mark(target);
                        target
                    })
                })
            })
            .collect();
    }
    for section in candidates {
        if !reached.get(section) {
            let file = section.file().index();
            discarded[file].get_or_insert_with(|| vec![false; files[file].sections.len()])[section.section().index()] =
                true;
        }
    }
}
