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
    let local_size = |chunk: &bald_layout_types::SymChunk<'_>| {
        chunk.iter().map(|(_, name)| name.len() + 1).sum()
    };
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
    SymbolMetadata {
        n_locals,
        local_bytes,
        global_chunk,
        global_bytes,
    }
}
