//! Symbol-value and parallel record utilities for ELF layout assignment.

pub mod prep;

use anyhow::{Result, bail};
use rayon::prelude::*;

use bald_elf_abi::Sym;
use bald_input_storage::par_collect_ok;
use bald_input_types::{
    FileRef, GlobalId, InputSectionId, InputSymbolId, ObjectFile, SectionId, SymbolId,
};
use bald_layout_merge_types::{FragMap, OutputSection};
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_parallel_write::{UninitVec, prefetch_ahead};
use bald_resolve_types::{Definition, Global, Resolution};

/// Only these records consult relocation liveness during GC-only filtering.
/// Imports already in .dynsym are listed independently of this bitmap.
pub fn gc_relocation_candidates(
    resolution: &Resolution,
    dynsym: Option<&bald_layout_types::DynsymMap>,
) -> Vec<bool> {
    resolution
        .globals
        .iter()
        .enumerate()
        .map(|(index, global)| match global.def {
            Definition::WeakUndef | Definition::DeferredUndef => true,
            Definition::Dynamic { source, .. } => {
                source.dso().is_none()
                    || dynsym
                        .is_some_and(|map| map.get(GlobalId::from_usize_unchecked(index)).is_none())
            }
            Definition::Section(_)
            | Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::DiscardedCommon { .. } => false,
        })
        .collect()
}

pub type NamedSymbol<'link> = (Sym, &'link [u8]);
pub type CachedSymbolOrigin = Option<InputSymbolId>;
pub type CompactedGlobalRecords<'link> = (Vec<NamedSymbol<'link>>, Vec<CachedSymbolOrigin>, usize);

#[cold]
fn unsupported_section_index(shndx: u16) -> anyhow::Error {
    bald_error::unsupported(format!("unsupported section index {shndx}"))
}

#[cold]
fn discarded_section(obj: &ObjectFile<'_>, shndx: usize) -> anyhow::Error {
    anyhow::anyhow!(
        "symbol defined in discarded section {}",
        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx]))
    )
}

/// Which globals a relocation names, by resolution index.
///
/// Symbol stripping under `--emit-relocs` must retain referenced globals.
/// Losing COMDAT-only declarations also need this to distinguish live uses
/// from undefined names left behind by discarded groups.
pub fn relocation_globals(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    resolution: &Resolution,
    eh: &bald_layout_script_types::EhFrames,
    candidates: Option<Vec<bool>>,
) -> Result<Vec<bool>> {
    let filter = candidates.as_deref();
    let per_file: Vec<Vec<GlobalId>> =
        par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| -> Result<_> {
            let mut named = Vec::new();
            if filter.is_some_and(|wanted| {
                !resolution.file_globals[fi]
                    .iter()
                    .any(|g| wanted[g.index()])
            }) {
                return Ok(named);
            }
            for (shndx, p) in placements[fi].iter().enumerate() {
                if p.out_sec == DROPPED {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = SymbolId::from_u32(rela.sym()).index();
                    if si >= obj.first_global {
                        let Some(&global) = resolution.file_globals[fi].get(si - obj.first_global)
                        else {
                            if p.out_sec == EH_FRAME_SEC
                                && eh
                                    .relocation_offset(
                                        InputSectionId::from_usize_unchecked(fi, shndx),
                                        rela.r_offset,
                                    )
                                    .is_none()
                            {
                                continue;
                            }
                            bail!("{}: relocation references bad symbol index {si}", obj.name);
                        };
                        if filter.is_some_and(|wanted| !wanted[global.index()]) {
                            continue;
                        }
                        if p.out_sec == EH_FRAME_SEC
                            && eh
                                .relocation_offset(
                                    InputSectionId::from_usize_unchecked(fi, shndx),
                                    rela.r_offset,
                                )
                                .is_none()
                        {
                            continue;
                        }
                        named.push(global);
                    }
                }
            }
            Ok(named)
        }))?;
    let mut needed = match candidates {
        Some(mut wanted) => {
            wanted.fill(false);
            wanted
        }
        None => vec![false; resolution.globals.len()],
    };
    for file in &per_file {
        for &gidx in file {
            needed[gidx.index()] = true;
        }
    }
    Ok(needed)
}

/// Resolve globals in parallel while keeping the rare malformed-input error
/// off Rayon's per-item result plumbing.
///
/// Each worker walks a run of globals in order. A global's definition
/// symbol and its section placement are scattered reads (two dependent
/// cache misses per global on a large link), so `prefetch` is asked to
/// fetch them a few globals ahead: first the defining object's fields that
/// locate both, `FARTHEST` globals ahead, then the symbol, `FAR` globals
/// ahead, and last what the then-cached symbol points at, `NEAR` globals
/// ahead. Only large links ask (`prefetch_ahead`).
#[inline]
pub fn collect_global_records<'link, T, F, P>(
    globals: &mut [Global<'link>],
    symbols_per_task: usize,
    resolve: F,
    prefetch: P,
) -> Result<Vec<Option<T>>>
where
    T: Send,
    F: Fn(usize, &mut Global<'link>) -> Result<Option<T>> + Sync,
    P: Fn(&Global<'link>, PrefetchStage) + Sync,
{
    const FARTHEST: usize = 24;
    const FAR: usize = 16;
    const NEAR: usize = 8;
    let run = symbols_per_task.max(1024);
    let err = std::sync::Mutex::new(None);
    let mut records = UninitVec::<Option<T>>::new(globals.len());
    let out = records.writer();
    let ahead_on = prefetch_ahead();
    globals
        .par_chunks_mut(run)
        .enumerate()
        .for_each(|(chunk_index, chunk)| {
            let base = chunk_index * run;
            if ahead_on {
                for global in chunk.iter().take(FARTHEST) {
                    prefetch(global, PrefetchStage::Object);
                }
                for global in chunk.iter().take(FAR) {
                    prefetch(global, PrefetchStage::Symbol);
                }
                for global in chunk.iter().take(NEAR) {
                    prefetch(global, PrefetchStage::Placement);
                }
            }
            for index in 0..chunk.len() {
                if ahead_on {
                    if let Some(ahead) = chunk.get(index + FARTHEST) {
                        prefetch(ahead, PrefetchStage::Object);
                    }
                    if let Some(ahead) = chunk.get(index + FAR) {
                        prefetch(ahead, PrefetchStage::Symbol);
                    }
                    if let Some(ahead) = chunk.get(index + NEAR) {
                        prefetch(ahead, PrefetchStage::Placement);
                    }
                }
                let record = match resolve(base + index, &mut chunk[index]) {
                    Ok(record) => record,
                    Err(e) => {
                        *err.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(e);
                        None
                    }
                };
                // SAFETY: chunks partition the globals, so each index is
                // written exactly once.
                unsafe { out.write(base + index, record) };
            }
        });
    // SAFETY: every slot was written above.
    let records = unsafe { records.assume_init() };
    let error = err
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(e) = error {
        return Err(e);
    }
    Ok(records)
}

/// Which of a global's scattered reads `collect_global_records` asks to
/// prefetch.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PrefetchStage {
    /// The defining object's symbol-table field and placement-table entry.
    Object,
    /// The defining input symbol.
    Symbol,
    /// The placement of the symbol's section (the symbol is cached by now).
    Placement,
}

/// Stable parallel compaction shared by the general global-symbol record and
/// the narrower giant-table record. `split` projects either representation to
/// the final symbol plus its optional incremental-cache origin. Records
/// `local` selects (globals made `STB_LOCAL`) are placed first, as ELF wants
/// every local before `sh_info`; each group keeps resolution order. Returns
/// the symbols, their origins and how many are local.
#[inline]
pub fn compact_global_records<'link, T, F, L>(
    records: &[Option<T>],
    record_origins: bool,
    local: L,
    split: F,
) -> CompactedGlobalRecords<'link>
where
    T: Copy + Sync,
    F: Fn(T, bool) -> (NamedSymbol<'link>, CachedSymbolOrigin) + Sync,
    L: Fn(&T) -> bool + Sync,
{
    const CCHUNK: usize = 4096;
    let counts: Vec<(usize, usize)> = records
        .par_chunks(CCHUNK)
        .map(|c| {
            c.iter()
                .flatten()
                .fold((0, 0), |(present, locals), record| {
                    (present + 1, locals + usize::from(local(record)))
                })
        })
        .collect();
    let n_locals: usize = counts.iter().map(|&(_, locals)| locals).sum();
    let mut starts: Vec<(usize, usize)> = Vec::with_capacity(counts.len());
    let (mut local_at, mut global_at) = (0usize, n_locals);
    for &(present, locals) in &counts {
        starts.push((local_at, global_at));
        local_at += locals;
        global_at += present - locals;
    }
    let n_globals = global_at;
    let mut syms = UninitVec::<NamedSymbol<'link>>::new(n_globals);
    let mut origins =
        UninitVec::<CachedSymbolOrigin>::new(if record_origins { n_globals } else { 0 });
    let sym_out = syms.writer();
    let origin_out = origins.writer();
    records.par_chunks(CCHUNK).zip(starts.par_iter()).for_each(
        |(chunk, &(mut local_at, mut global_at))| {
            for entry in chunk.iter().flatten() {
                let is_local = local(entry);
                let i = if is_local {
                    local_at += 1;
                    local_at - 1
                } else {
                    global_at += 1;
                    global_at - 1
                };
                let (sym, origin) = split(*entry, is_local);
                // SAFETY: i stays inside this chunk's reserved runs, and the
                // runs are disjoint.
                unsafe {
                    sym_out.write(i, sym);
                    if record_origins {
                        origin_out.write(i, origin);
                    }
                }
            }
        },
    );
    // SAFETY: every symbol slot was initialized exactly once above; origins
    // has the same property when enabled and is empty otherwise.
    let syms = unsafe { syms.assume_init() };
    let origins = unsafe { origins.assume_init() };
    (syms, origins, n_locals)
}

// Callers already need the effective section and its placement for dropped,
// merge, or symtab handling. Passing that matched pair through keeps this hot
// helper from decoding the section index and indexing the placement table a
// second time for every defined symbol.
pub fn section_sym_value(
    obj: &ObjectFile,
    origin: InputSymbolId,
    placed: Option<(SectionId, &Placement)>,
    outsecs: &[OutputSection],
    merge: &[FragMap],
    deletions: &Deletions,
) -> Result<u64> {
    let sym = &obj.symbols[origin.sym.index()];
    if sym.is_abs() {
        return Ok(sym.st_value);
    }
    let (shndx, p) = match placed {
        Some((x, p)) => (x.index(), p),
        _ => {
            // Copied to a local: `sym` is a packed ELF record, so the field
            // cannot be borrowed (which formatting would do).
            let shndx = sym.st_shndx;
            return Err(unsupported_section_index(shndx));
        }
    };
    if p.out_sec == MERGE_SEC {
        let fm = &merge[p.merge_map().index()];
        // Every non-empty mergeable input starts with a fragment at offset
        // zero. Section symbols name that offset, so answer the overwhelmingly
        // common zero value directly and keep the fragment radix lazy until a
        // caller actually needs an arbitrary offset.
        if sym.st_value == 0
            && let Some(f) = fm.first_fragment()
            && f.in_off == 0
            && f.len != 0
            && !f.discarded
        {
            return Ok(outsecs[fm.outsec].addr + f.out_off as u64);
        }
        // A named symbol can point inside a tiny merge section. A direct walk
        // is cheaper than allocating a radix solely to choose between one or
        // a handful of fragments.
        if bald_performance_policy::merge::PRODUCTION.direct_fragment_search(fm.fragment_count())
            && let Some(f) = fm
                .fragments()
                .iter()
                .rev()
                .find(|f| f.in_off as u64 <= sym.st_value)
        {
            let delta = sym.st_value - f.in_off as u64;
            if !f.discarded
                && (delta < f.len as u64
                    || (delta == f.len as u64 && sym.st_value == obj.sections[shndx].sh_size))
            {
                return Ok(outsecs[fm.outsec].addr + f.out_off as u64 + delta);
            }
        }
        return fm.map_addr(outsecs, sym.st_value);
    }
    if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
        return Err(discarded_section(obj, shndx));
    }
    let osec = &outsecs[p.out_sec.output_index()];
    // A symbol's position within a relaxed section moves down by the bytes
    // deleted before it (identity for every non-relaxed section).
    // A malformed st_value wraps, as it always did in release builds.
    Ok(osec
        .addr
        .wrapping_add(p.offset)
        .wrapping_add(deletions.remap(
            InputSectionId::new(origin.file, SectionId::from_usize_unchecked(shndx)),
            sym.st_value,
        )))
}

/// Only special placement tags need collected-fragment lookup. Keep this
/// work off ordinary output definitions' assignment path.
#[cold]
#[inline(never)]
pub fn discarded_special(placement: &Placement, merge: &[FragMap<'_>], offset: u64) -> bool {
    placement.out_sec == DROPPED
        || (placement.out_sec == MERGE_SEC
            && merge[placement.merge_map().index()].is_discarded(offset))
}
