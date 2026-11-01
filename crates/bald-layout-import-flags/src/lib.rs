//! Import kind bits and dense per-file import aggregation.
#![forbid(clippy::pub_use)]
pub mod finalize;
pub mod order;
use bald_input_types::GlobalId;
use bald_layout_dyn_select::{ImportFlags, RefFlags};
use bald_layout_types::ImportKind;
#[inline]
pub fn bit(kind: ImportKind) -> u16 {
    match kind {
        ImportKind::WeakCodeZero => RefFlags::WEAK_CODE_ZERO,
        ImportKind::Direct => RefFlags::DIRECT,
        ImportKind::Got => RefFlags::GOT,
        ImportKind::Tls => RefFlags::TLS,
        ImportKind::PltCall => RefFlags::PLT_CALL,
        ImportKind::AbsRef => RefFlags::ABS_REF,
        ImportKind::Size => RefFlags::SIZE,
        ImportKind::TextWord => RefFlags::TEXT_WORD,
        ImportKind::NotextDirect => RefFlags::NOTEXT_DIRECT,
    }
}

/// Import flags by global and the order of each import's first reference,
/// for links with many import references; `None` for the rest.
pub fn dense_imports(
    per_file: &[bald_reloc_scan::ScanResult],
    globals: usize,
) -> Option<(ImportFlags, Vec<GlobalId>)> {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU16, Ordering};
    const DENSE: usize = 1 << 17;
    let references: usize = per_file.iter().map(|scan| scan.imports.len()).sum();
    if references < DENSE || rayon::current_num_threads() == 1 {
        return None;
    }
    let kinds: Vec<AtomicU16> = (0..globals)
        .into_par_iter()
        .map(|_| AtomicU16::new(0))
        .collect();
    // Chunks of files, in order, list the globals they reference first,
    // while setting each global's kind bits once; a serial pass over those
    // short lists then keeps each global's first chunk.
    let chunk = per_file
        .len()
        .div_ceil(rayon::current_num_threads())
        .max(16);
    let chunk_firsts: Vec<Vec<GlobalId>> = per_file
        .par_chunks(chunk)
        .map(|scans| {
            let mut seen = vec![0u64; globals.div_ceil(64)];
            let mut firsts = Vec::new();
            for scan in scans {
                for &(gidx, kind) in &scan.imports {
                    let index = gidx.index();
                    let bit = bit(kind);
                    if kinds[index].load(Ordering::Relaxed) & bit == 0 {
                        kinds[index].fetch_or(bit, Ordering::Relaxed);
                    }
                    let word = &mut seen[index / 64];
                    if *word & (1 << (index % 64)) == 0 {
                        *word |= 1 << (index % 64);
                        firsts.push(gidx);
                    }
                }
            }
            firsts
        })
        .collect();
    let mut seen = vec![0u64; globals.div_ceil(64)];
    let mut order = Vec::new();
    for gidx in chunk_firsts.into_iter().flatten() {
        let word = &mut seen[gidx.index() / 64];
        if *word & (1 << (gidx.index() % 64)) == 0 {
            *word |= 1 << (gidx.index() % 64);
            order.push(gidx);
        }
    }
    let flags = RefFlags::from_atomic(kinds);
    Some((ImportFlags::Dense(flags), order))
}
