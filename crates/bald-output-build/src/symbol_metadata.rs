//! Symbol-name size reduction before output mapping.
use bald_layout_types::SymtabPlan;
use rayon::prelude::*;

pub struct SymbolMetadata {
    pub n_locals: usize,
    pub local_bytes: Vec<usize>,
    pub global_chunk: usize,
    pub global_bytes: Vec<usize>,
}

pub fn symbol_metadata(symtab: &SymtabPlan<'_>, serial: bool) -> SymbolMetadata {
    let n_locals = symtab.local_chunks.iter().map(|chunk| chunk.len()).sum();
    let local_size = |chunk: &bald_layout_types::SymChunk<'_>| chunk.iter().map(|(_, name)| name.len() + 1).sum();
    let local_bytes = if serial {
        symtab.local_chunks.iter().map(local_size).collect()
    } else {
        symtab.local_chunks.par_iter().map(local_size).collect()
    };
    // Two chunks per worker hide name-length and page-fault skew on
    // export-heavy DSOs; ordinary links retain the 16-way floor.
    let chunks = (rayon::current_num_threads() * 2).clamp(16, 64);
    let global_chunk = (symtab.global_syms.len() / chunks).max(1024);
    let global_bytes = symtab
        .global_syms
        .par_chunks(global_chunk)
        .map(|chunk| chunk.iter().map(|(_, name)| name.len() + 1).sum())
        .collect();
    SymbolMetadata { n_locals, local_bytes, global_chunk, global_bytes }
}

/// Record the gathered input origins at their final static-symbol indices.
pub fn record_slots<'link>(
    cache: bald_input_cache_state::CacheRecorder<'link>,
    files: &[bald_input_types::FileRef<'link>],
    symtab: &SymtabPlan<'link>,
) {
    use bald_input_cache_types::SymbolSlot;
    use bald_input_types::{SymbolId, SymbolTableId};
    let SymtabPlan { local_chunks, local_idxs, global_origins, .. } = symtab;
    let mut per_file: Vec<Vec<SymbolSlot<SymbolTableId>>> = vec![Vec::new(); files.len()];
    let mut entry = 1u32;
    for (fi, idxs) in local_idxs.iter().enumerate() {
        // --emit-relocs appends synthetic section symbols after the input files.
        if files.get(fi).is_some_and(|file| file.cache_record.is_some()) {
            for (k, &in_idx) in idxs.iter().enumerate() {
                // Index zero owns the synthesized FILE name for input renames.
                per_file[fi]
                    .push(SymbolSlot::new(SymbolId::from_u32(in_idx), SymbolTableId::from_u32(entry + k as u32)));
            }
            // Without origins (no --incremental), still place the FILE
            // name the link synthesized first in the chunk: rustc renames
            // its codegen units on every link, and the rename repair
            // rewrites that name.
            let object = files[fi];
            if idxs.is_empty()
                && local_chunks[fi].first().is_some_and(|(symbol, _)| symbol.st_info == bald_elf_types::STT_FILE)
                && !object.symbols[..object.first_global.min(object.symbols.len())]
                    .iter()
                    .any(|symbol| symbol.sym_type() == bald_elf_types::STT_FILE)
            {
                per_file[fi].push(SymbolSlot::new(SymbolId::from_u32(0), SymbolTableId::from_u32(entry)));
            }
        }
        entry += local_chunks[fi].len() as u32;
    }
    for (k, origin) in global_origins.iter().enumerate() {
        if let Some(origin) = origin
            && files[origin.file.index()].cache_record.is_some()
        {
            per_file[origin.file.index()].push(SymbolSlot::new(origin.sym, SymbolTableId::from_u32(entry + k as u32)));
        }
    }
    for (fi, slots) in per_file.into_iter().enumerate() {
        if !slots.is_empty() {
            bald_input_cache_state::record_symtab_slots(cache, files[fi].cache_record, slots);
        }
    }
}

/// The `.symtab` entry a patch tells the object by, the first of its
/// local symbols' that [`record_slots`] records (`u32::MAX` for none):
/// `entry` is where its locals start, `indices` their origins.
pub fn owner<T>(
    object: bald_input_types::FileRef<'_>,
    indices: &[u32],
    chunk: &[(bald_elf_abi::Sym, T)],
    entry: u32,
) -> u32 {
    let named = |symbol: &bald_elf_abi::Sym| symbol.sym_type() == bald_elf_types::STT_FILE;
    let synthesized = chunk.first().is_some_and(|(symbol, _)| symbol.st_info == bald_elf_types::STT_FILE)
        && !object.symbols[..object.first_global.min(object.symbols.len())].iter().any(named);
    if object.cache_record.is_some() && (!indices.is_empty() || synthesized) { entry } else { u32::MAX }
}

/// What identical code folding did, for the re-placing patch: the file
/// extents sections were folded into, and the `.symtab` entries of the
/// symbols the folded sections define.
pub fn folds<'link>(
    files: &[bald_input_types::FileRef<'link>],
    symtab: &SymtabPlan<'link>,
    placements: &[&mut [bald_layout_placement::Placement]],
    outsecs: &[bald_layout_merge_types::OutputSection],
    folded: &bald_folded_sections::FoldedSections,
) -> (Vec<(u64, u64)>, Vec<u32>, Vec<bald_elf_replace_folds::Named>) {
    use bald_input_types::InputSectionId;
    let is_folded = |file: usize, section: usize| {
        section < files[file].sections.len() && folded.contains(&InputSectionId::from_usize_unchecked(file, section))
    };
    // A large link has millions of sections to ask this of.
    let held_in = |(file, &object): (usize, &bald_input_types::FileRef<'link>)| {
        let folded = (0..object.sections.len()).filter(move |&section| is_folded(file, section));
        folded.filter_map(move |section| {
            // A folded section has its representative's placement.
            let placement = placements[file][section];
            let output = placement.out_sec.output_section().and_then(|id| outsecs.get(id.index()))?;
            Some(((output.offset + placement.offset).get(), object.section_geometry(section).0))
        })
    };
    let held: Vec<(u64, u64)> = files.par_iter().enumerate().flat_map_iter(held_in).collect();
    let defined_in_fold = |file: usize, symbol: usize| {
        files[file].symbols.get(symbol).is_some_and(|symbol| is_folded(file, usize::from(symbol.st_shndx)))
    };
    let SymtabPlan { local_chunks, local_idxs, global_origins, .. } = symtab;
    // Each file's first `.symtab` entry. A large link folds hundreds of
    // thousands of sections, whose names take 100 ms to hash on one thread.
    let mut first = Vec::with_capacity(files.len());
    let mut entry = 1u32;
    for file in 0..files.len() {
        first.push(entry);
        entry += local_chunks.get(file).map_or(0, |chunk| chunk.len() as u32);
    }
    let per_file = |(file, &object): (usize, &bald_input_types::FileRef<'link>)| {
        let entry = first[file];
        let indices = local_idxs.get(file).copied().unwrap_or_default();
        let locals = indices.iter().enumerate().filter(|&(_, &index)| defined_in_fold(file, index as usize));
        let symbols: Vec<u32> = locals.map(|(k, _)| entry + k as u32).collect();
        // The globals `.symtab` leaves out with their folded sections, each
        // where its section's representative is.
        let owner = owner(object, indices, local_chunks.get(file).map_or(&[][..], |chunk| chunk), entry);
        let mut names = Vec::new();
        for index in (object.first_global..object.symbols.len()).filter(|&index| defined_in_fold(file, index)) {
            let symbol = &object.symbols[index];
            let placement = placements[file][usize::from(symbol.st_shndx)];
            let Some(output) = placement.out_sec.output_section().and_then(|id| outsecs.get(id.index())) else {
                continue;
            };
            names.push(bald_elf_replace_folds::Named {
                key: bald_elf_replace_folds::key(object.sym_name(symbol)),
                address: output.addr + placement.offset + symbol.st_value,
                size: symbol.st_size,
                info: symbol.st_info,
                other: symbol.st_other,
                owner,
            });
        }
        (symbols, names)
    };
    let (symbols, names): (Vec<Vec<u32>>, Vec<Vec<_>>) = files.par_iter().enumerate().map(per_file).unzip();
    let (mut symbols, mut names) = (symbols.concat(), names.concat());
    names.par_sort_unstable();
    // Entries past the files' (`--emit-relocs` adds section symbols) are
    // no input's.
    let entry: u32 = 1 + local_chunks.iter().map(|chunk| chunk.len() as u32).sum::<u32>();
    let folded = |origin: &bald_input_types::InputSymbolId| {
        origin.file.index() < files.len() && defined_in_fold(origin.file.index(), origin.sym.index())
    };
    let global = |(k, origin): (usize, &Option<bald_input_types::InputSymbolId>)| {
        origin.as_ref().is_some_and(folded).then_some(entry + k as u32)
    };
    symbols.par_extend(global_origins.par_iter().enumerate().filter_map(global));
    (held, symbols, names)
}
