//! Symbol-value and parallel record utilities for ELF layout assignment.

pub mod prep;

use anyhow::Result;
use rayon::prelude::*;

use bald_elf_abi::Sym;
use bald_input_storage::par_collect_ok;
use bald_input_types::{FileRef, GlobalId, InputSectionId, InputSymbolId, ObjectFile, SectionId};
use bald_layout_merge_types::{FragMap, OutputSection};
use bald_layout_placement::DROPPED;
use bald_layout_placement::Deletions;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_parallel_write::UninitVec;

pub type NamedSymbol<'link> = (Sym, &'link [u8]);
pub type CachedSymbolOrigin = Option<InputSymbolId>;
pub type CompactedGlobalRecords<'link> = (Vec<NamedSymbol<'link>>, Vec<CachedSymbolOrigin>);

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
/// Only `--retain-symbols-file` under `--emit-relocs` asks: the trimmed
/// symbol table still has to be able to describe every record it keeps.
pub fn relocation_globals(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    resolution: &bald_resolve_types::Resolution,
) -> Result<Vec<bool>> {
    let per_file: Vec<Vec<GlobalId>> =
        par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| -> Result<_> {
            let mut named = Vec::new();
            for (shndx, p) in placements[fi].iter().enumerate() {
                if p.out_sec == DROPPED {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                    if si >= obj.first_global {
                        named.push(resolution.file_globals[fi][si - obj.first_global]);
                    }
                }
            }
            Ok(named)
        }))?;
    let mut needed = vec![false; resolution.globals.len()];
    for file in &per_file {
        for &gidx in file {
            needed[gidx.index()] = true;
        }
    }
    Ok(needed)
}

/// Resolve globals in parallel while keeping the rare malformed-input error
/// off Rayon's per-item result plumbing.
#[inline]
pub fn collect_global_records<'link, T, F>(
    globals: &mut [bald_resolve_types::Global<'link>],
    symbols_per_task: usize,
    resolve: F,
) -> Result<Vec<Option<T>>>
where
    T: Send,
    F: Fn(usize, &mut bald_resolve_types::Global<'link>) -> Result<Option<T>> + Sync,
{
    let err = std::sync::Mutex::new(None);
    let records = globals
        .par_iter_mut()
        .with_min_len(symbols_per_task)
        .enumerate()
        .map(|(gidx, global)| match resolve(gidx, global) {
            Ok(record) => record,
            Err(e) => {
                *err.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(e);
                None
            }
        })
        .collect();
    let error = err
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(e) = error {
        return Err(e);
    }
    Ok(records)
}

/// Stable parallel compaction shared by the general global-symbol record and
/// the narrower giant-table record. `split` projects either representation to
/// the final symbol plus its optional incremental-cache origin.
#[inline]
pub fn compact_global_records<'link, T, F>(
    records: &[Option<T>],
    record_origins: bool,
    split: F,
) -> CompactedGlobalRecords<'link>
where
    T: Copy + Sync,
    F: Fn(T) -> (NamedSymbol<'link>, CachedSymbolOrigin) + Sync,
{
    const CCHUNK: usize = 4096;
    let counts: Vec<usize> = records
        .par_chunks(CCHUNK)
        .map(|c| c.iter().filter(|o| o.is_some()).count())
        .collect();
    let mut starts: Vec<usize> = Vec::with_capacity(counts.len());
    let mut acc = 0usize;
    for &count in &counts {
        starts.push(acc);
        acc += count;
    }
    let n_globals = acc;
    let mut syms = UninitVec::<NamedSymbol<'link>>::new(n_globals);
    let mut origins =
        UninitVec::<CachedSymbolOrigin>::new(if record_origins { n_globals } else { 0 });
    let sym_out = syms.writer();
    let origin_out = origins.writer();
    records
        .par_chunks(CCHUNK)
        .zip(starts.par_iter())
        .for_each(|(chunk, &start)| {
            for (i, entry) in (start..).zip(chunk.iter().flatten()) {
                let (sym, origin) = split(*entry);
                // SAFETY: i stays inside this chunk's reserved run, and the
                // runs are disjoint.
                unsafe {
                    sym_out.write(i, sym);
                    if record_origins {
                        origin_out.write(i, origin);
                    }
                }
            }
        });
    // SAFETY: every symbol slot was initialized exactly once above; origins
    // has the same property when enabled and is empty otherwise.
    let syms = unsafe { syms.assume_init() };
    let origins = unsafe { origins.assume_init() };
    (syms, origins)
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
            && let Some(f) = fm.fragments().first()
            && f.in_off == 0
            && f.len != 0
        {
            return Ok(outsecs[fm.outsec.index()].addr + f.out_off as u64);
        }
        // A named symbol can point inside a tiny merge section. A direct walk
        // is cheaper than allocating a radix solely to choose between one or
        // a handful of fragments.
        if bald_performance_policy::merge::PRODUCTION.direct_fragment_search(fm.fragments().len())
            && let Some(f) = fm
                .fragments()
                .iter()
                .rev()
                .find(|f| f.in_off as u64 <= sym.st_value)
        {
            let delta = sym.st_value - f.in_off as u64;
            if delta < f.len as u64 {
                return Ok(outsecs[fm.outsec.index()].addr + f.out_off as u64 + delta);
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
    Ok(osec.addr
        + p.offset
        + deletions.remap(
            InputSectionId::new(origin.file, SectionId::from_usize_unchecked(shndx)),
            sym.st_value,
        ))
}
