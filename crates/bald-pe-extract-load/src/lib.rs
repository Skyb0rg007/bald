mod equal;
use anyhow::Result;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_input_storage::par_collect_ok;
use rayon::prelude::*;
use std::sync::Arc;

use bald_pe_driver_lto::lto;
use bald_pe_extract_types::{CachedArchive, ExtractionCache, ParsedCoff};
pub enum Prepared<'a> {
    Complete(Vec<ParsedCoff<'a>>, Vec<coff_archive::ShortImport>),
    Eager(Vec<ParsedCoff<'a>>),
}
pub fn prepare<'a>(
    paths: &[std::path::PathBuf],
    datas: &[&'a [u8]],
    entry: &str,
    lazy: &[bool],
    cache: &mut ExtractionCache<'a>,
    lto: &mut lto::Lto<'_, 'a>,
    phase: &mut dyn FnMut(&str),
) -> Result<Prepared<'a>> {
    let ExtractionCache {
        names,
        indexed_inputs,
        object_slots,
        bitcode_slots,
        definers: ar_index,
        definer_ranks,
        archives,
        objects: cached_objects,
        missing_definers,
        pending_export_mangles,
        completed,
        rewrite_member,
        same_bytes,
        ..
    } = cache;
    // Every existing definer stays first in the append-only archive index.
    // Only a previously failed lookup can change the old traversal. Include
    // misses later satisfied by another member, not just final undefineds:
    // a new provider for an early miss can change which later member is pulled.
    let mut unchanged = !ar_index.is_empty() && !*pending_export_mangles;
    // Archive symbol index: name → (data index, member header offset). First
    // definer wins. Member vectors remain in file order, so selected offsets
    // can be found without building another hash table for every member.
    // Appended default libraries cannot replace any earlier archive's first
    // definer. Extend this immutable index once; restart only reachability.
    let indexed: Vec<_> = datas[*indexed_inputs..]
        .par_iter()
        .map(|data| coff_archive::is_archive(data).then(|| coff_archive::Archive::parse(data)))
        .collect();
    let mut parsed = Vec::new();
    for (offset, archive) in indexed.into_iter().enumerate() {
        let i = *indexed_inputs + offset;
        let d = datas[i];
        if let Some(archive) = archive {
            parsed.push((i, archive?, false));
        } else if lazy.get(i).copied().unwrap_or(false) && (coff::is_coff(d) || bald_llvm_lto::is_bitcode(d)) {
            // A `/START-LIB` object: an archive of one member, indexed by its
            // external definitions, as lld-link indexes lazy objects.
            let name = bald_input_name::stable_input_name(&bald_input_file_name::of_path(&paths[i])).into_owned();
            let object = if coff::is_coff(d) {
                Arc::new(coff::CoffObject::parse(name, d).map_err(bald_error_core::Error::into_anyhow)?)
            } else {
                lto.parse(name, d)?
            };
            let index = (object.symbols.iter().enumerate())
                .filter(|(_, symbol)| {
                    symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != 0 || symbol.value != 0)
                })
                .map(|(at, _)| {
                    let at = bald_coff_types::SymbolId::from_u32(at as u32);
                    (object.symbol_name_at(at), 0)
                })
                .collect();
            cached_objects.insert((i, 0), object.clone());
            parsed.push((
                i,
                coff_archive::Archive {
                    members: vec![(0, coff_archive::Member::Coff(d))],
                    names: vec![std::borrow::Cow::Borrowed("")],
                    index,
                    sorted_index: false,
                },
                true,
            ));
        } else if coff::is_coff(d) {
            object_slots.push(i);
        } else if bald_llvm_lto::is_bitcode(d) {
            object_slots.push(i);
            bitcode_slots.push(i);
        } else {
            anyhow::bail!("{} is neither a supported COFF object nor an archive", paths[i].display());
        }
    }
    let batch = parsed
        .iter()
        .flat_map(|(_, ar, _)| ar.index.iter().map(|&(name, _)| std::borrow::Cow::Borrowed(name)))
        .collect();
    let mut ids = names.intern_all(batch).into_iter();
    ar_index.resize(ar_index.len().max(names.symbol_count()), None);
    definer_ranks.resize(ar_index.len(), 0);
    for (i, mut ar, lazy_object) in parsed {
        // A lazy object's bytes are an input's, which the driver renamed.
        if let Some(rewrite) = rewrite_member.filter(|_| !lazy_object) {
            for (_, member) in &mut ar.members {
                if let coff_archive::Member::Coff(bytes) = member
                    && let Some(renamed) = rewrite(bytes)
                {
                    *bytes = renamed;
                }
            }
        }
        for (rank, (&(_, off), id)) in ar.index.iter().zip(ids.by_ref()).enumerate() {
            if ar_index[id].is_none() {
                unchanged = unchanged && !missing_definers.contains(&id);
                ar_index[id] = Some((i, off));
                definer_ranks[id] = u32::try_from(rank).unwrap_or(u32::MAX);
            } else if lto.gnu_ld() {
                // A later provider can replace a GNU backward-reference fallback.
                unchanged = false;
            }
        }
        archives.insert(
            i,
            CachedArchive {
                members: ar.members,
                names: ar.names,
                lazy_object,
                index: ar.index,
                sorted_index: ar.sorted_index,
            },
        );
    }
    *indexed_inputs = datas.len();
    phase("pe-archive-index");

    if let Some(previous) = completed.take()
        && unchanged
        && previous.entry == entry
        && previous.eager_count == object_slots.len()
    {
        phase("pe-archive-reuse");
        return Ok(Prepared::Complete(previous.objects, previous.imports));
    }
    missing_definers.clear();

    // libLTO's global context is serial; keep native COFF parsing parallel.
    for &i in bitcode_slots.iter() {
        if let std::collections::hash_map::Entry::Vacant(slot) = cached_objects.entry((i, u64::MAX)) {
            slot.insert(lto.parse(bald_input_file_name::of_path(&paths[i]).into_owned(), datas[i])?);
        }
    }
    if !same_bytes.is_empty() {
        equal::reuse(paths, datas, object_slots, same_bytes, cached_objects)?;
    }
    // Indexed parallel collection preserves command-line order, which keeps
    // first-definition and section-layout semantics deterministic.
    let mut objects: Vec<ParsedCoff> = par_collect_ok(object_slots.par_iter().map(|&i| {
        if let Some(object) = cached_objects.get(&(i, u64::MAX)) {
            return Ok(object.clone());
        }
        // rustc's per-link symbols object keeps one name (and PDB module).
        let name = bald_input_file_name::of_path(&paths[i]).into_owned();
        let name = bald_input_name::stable_input_name(&name).into_owned();
        coff::CoffObject::parse(name, datas[i])
            .map(|mut object| {
                object.origin = object
                    .origin
                    .with_rank(i as u32)
                    .with_archive_name_len(cache.archive_origins.get(&paths[i]).copied().unwrap_or(0));
                Arc::new(object)
            })
            .map_err(bald_error_core::Error::into_anyhow)
    }))?;
    if let Some(aliases) = lto.wrapped_aliases() {
        for (&slot, object) in object_slots.iter().zip(&mut objects) {
            if aliases.restore(object) {
                cached_objects.insert((slot, u64::MAX), object.clone());
            }
        }
    }
    let gnu = lto.gnu_ld();
    for (&slot, object) in object_slots.iter().zip(&mut objects) {
        if lto.has_ir() {
            // Byte-equal input reuse clones parsed metadata. Recompute the
            // slot's provenance so a native copy cannot inherit an LTO flag.
            let generated = lto.is_generated(datas[slot]);
            if object.lto_generated != generated {
                Arc::make_mut(object).lto_generated = generated;
            }
        }
        let length = cache.archive_origins.get(&paths[slot]).copied().unwrap_or(0);
        if object.origin.archive_name_len() != length || object.origin.rank() != slot as u32 {
            Arc::make_mut(object).origin = object.origin.with_archive_name_len(length).with_rank(slot as u32);
        }
        if gnu && object.has_non_gnu_directives() {
            Arc::make_mut(object).retain_gnu_directives();
        }
        cached_objects.entry((slot, u64::MAX)).or_insert_with(|| object.clone());
    }
    phase("pe-coff-objects");
    // Pure object links have no lazy members to discover. Avoid walking and
    // copying every object's symbol names twice to construct archive liveness
    // sets that cannot select anything.
    if ar_index.is_empty() {
        return Ok(Prepared::Complete(objects, cache.eager_imports.clone()));
    }
    Ok(Prepared::Eager(objects))
}
