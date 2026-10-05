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
        archives,
        objects: cached_objects,
        missing_definers,
        completed,
        ..
    } = cache;
    // Every existing definer stays first in the append-only archive index.
    // Only a previously failed lookup can change the old traversal. Include
    // misses later satisfied by another member, not just final undefineds:
    // a new provider for an early miss can change which later member is pulled.
    let mut unchanged = !ar_index.is_empty();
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
            parsed.push((i, archive?));
        } else if coff::is_coff(d) {
            object_slots.push(i);
        } else if bald_llvm_lto::is_bitcode(d) {
            object_slots.push(i);
            bitcode_slots.push(i);
        } else {
            anyhow::bail!(
                "{} is neither a supported COFF object nor an archive",
                paths[i].display()
            );
        }
    }
    let batch = parsed
        .iter()
        .flat_map(|(_, ar)| {
            ar.index
                .iter()
                .map(|&(name, _)| std::borrow::Cow::Borrowed(name))
        })
        .collect();
    let mut ids = names.intern_all(batch).into_iter();
    ar_index.resize(ar_index.len().max(names.symbol_count()), None);
    for (i, ar) in parsed {
        for ((_, off), id) in ar.index.into_iter().zip(ids.by_ref()) {
            if ar_index[id].is_none() {
                unchanged = unchanged && !missing_definers.contains(&id);
                ar_index[id] = Some((i, off));
            }
        }
        archives.insert(
            i,
            CachedArchive {
                members: ar.members,
                names: ar.names,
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
        if let std::collections::hash_map::Entry::Vacant(slot) = cached_objects.entry((i, u64::MAX))
        {
            slot.insert(lto.parse(paths[i].display().to_string(), datas[i])?);
        }
    }
    // Indexed parallel collection preserves command-line order, which keeps
    // first-definition and section-layout semantics deterministic.
    let objects: Vec<ParsedCoff> = par_collect_ok(object_slots.par_iter().map(|&i| {
        if let Some(object) = cached_objects.get(&(i, u64::MAX)) {
            return Ok(object.clone());
        }
        // rustc's per-link symbols object keeps one name (and PDB module).
        let name = paths[i].display().to_string();
        let name = bald_input_name::stable_input_name(&name).into_owned();
        coff::CoffObject::parse(name, datas[i])
            .map(Arc::new)
            .map_err(bald_error::Error::into_anyhow)
    }))?;
    for (&slot, object) in object_slots.iter().zip(&objects) {
        cached_objects
            .entry((slot, u64::MAX))
            .or_insert_with(|| object.clone());
    }
    phase("pe-coff-objects");
    // Pure object links have no lazy members to discover. Avoid walking and
    // copying every object's symbol names twice to construct archive liveness
    // sets that cannot select anything.
    if ar_index.is_empty() {
        return Ok(Prepared::Complete(objects, Vec::new()));
    }
    Ok(Prepared::Eager(objects))
}
