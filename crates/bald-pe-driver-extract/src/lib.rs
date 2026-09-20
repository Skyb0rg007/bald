use anyhow::{Context, Result};
use bald_archive_extract as archive_extract;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_input_storage::par_collect_ok;
use rayon::prelude::*;
use std::sync::Arc;

use bald_pe_driver_lto::lto;
pub mod auto_import;
pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;

pub const COMPACT_INPUT_ARENA_MIN_FILES: usize = 64;
pub const COMPACT_INPUT_ARENA_BLOCK: usize = 512 * 1024;

/// Translate a COFF object's symbol table into the format-neutral state used
/// by lazy archive extraction. A common symbol is a definition for this
/// purpose: it satisfies an unresolved reference unless a real definition is
/// already present, and must not spuriously pull an archive member.
pub fn coff_local_export_target(value: &[u8]) -> Option<&[u8]> {
    let end = value
        .iter()
        .position(|&byte| byte == b',')
        .unwrap_or(value.len());
    let spec = &value[..end];
    match spec.iter().position(|&byte| byte == b'=') {
        Some(equal) => {
            let target = &spec[equal + 1..];
            // An aliased target containing a dot is a PE forwarder string,
            // not a local definition to extract. An unaliased dotted public
            // name remains an ordinary COFF root.
            (!target.is_empty() && !target.contains(&b'.')).then_some(target)
        }
        None => (!spec.is_empty()).then_some(spec),
    }
}

struct ArchiveName<'a> {
    hash: u64,
    name: std::borrow::Cow<'a, [u8]>,
    id: usize,
}
impl bald_name_table::NameEntry<()> for ArchiveName<'_> {
    type Id = usize;
    fn name<'a>(&'a self, _: &'a ()) -> &'a [u8] {
        &self.name
    }
    fn hash(&self, _: &()) -> u64 {
        self.hash
    }
    fn id(&self) -> usize {
        self.id
    }
}

#[derive(Default)]
pub struct ArchiveNames<'a> {
    ids: hashbrown::HashTable<ArchiveName<'a>>,
}
impl<'a> ArchiveNames<'a> {
    pub fn lookup(&self, name: &[u8]) -> Option<usize> {
        bald_name_table::find(&self.ids, &(), bald_name_table::hash_slice(name), name)
    }
    pub fn intern(&mut self, name: &[u8]) -> usize {
        let hash = bald_name_table::hash_slice(name);
        bald_name_table::intern(&mut self.ids, &mut (), hash, name, |_, name, id| {
            Some(ArchiveName {
                hash,
                name: std::borrow::Cow::Owned(name.to_vec()),
                id,
            })
        })
        .expect("archive interning always supplies an ID")
    }
    pub fn intern_borrowed(&mut self, name: &'a [u8]) -> usize {
        self.intern_cow(std::borrow::Cow::Borrowed(name))
    }
    pub fn intern_owned(&mut self, name: Vec<u8>) -> usize {
        self.intern_cow(std::borrow::Cow::Owned(name))
    }
    pub fn intern_cow(&mut self, name: std::borrow::Cow<'a, [u8]>) -> usize {
        let hash = bald_name_table::hash_slice(&name);
        bald_name_table::intern(&mut self.ids, &mut (), hash, name, |_, name, id| {
            Some(ArchiveName { hash, name, id })
        })
        .expect("archive interning always supplies an ID")
    }
}

pub struct CachedArchive<'a> {
    pub members: Vec<(u64, coff_archive::Member<'a>)>,
}

#[derive(Default)]
pub struct ArchiveSymbols {
    pub defined: Vec<usize>,
    pub undefined: Vec<usize>,
    pub weak_indices: Vec<usize>,
}

impl archive_extract::SymbolIds for ArchiveSymbols {
    fn defined(&self) -> &[usize] {
        &self.defined
    }
    fn undefined(&self) -> &[usize] {
        &self.undefined
    }
}

/// Input slots are append-only during default-library discovery. Cache only
/// immutable metadata: every restart still constructs a fresh resolution graph
/// in command-line order, including weak aliases and first-definition choices.
#[derive(Default)]
pub struct ExtractionCache<'a> {
    pub names: ArchiveNames<'a>,
    pub indexed_inputs: usize,
    pub prefetched_archives: rustc_hash::FxHashSet<usize>,
    pub object_slots: Vec<usize>,
    pub bitcode_slots: Vec<usize>,
    pub definers: Vec<Option<(usize, u64)>>,
    pub archives: rustc_hash::FxHashMap<usize, CachedArchive<'a>>,
    pub summaries: rustc_hash::FxHashMap<(usize, u64), std::sync::Arc<ArchiveSymbols>>,
    pub objects: rustc_hash::FxHashMap<(usize, u64), ParsedCoff<'a>>,
    pub missing_definers: rustc_hash::FxHashSet<usize>,
    pub completed: Option<CompletedExtraction<'a>>,
}

pub struct CompletedExtraction<'a> {
    pub entry: String,
    pub eager_count: usize,
    pub objects: Vec<ParsedCoff<'a>>,
    pub imports: Vec<coff_archive::ShortImport>,
}

pub fn cached_archive_symbols<'a>(
    object: &coff::CoffObject<'a>,
    key: (usize, u64),
    names: &mut ArchiveNames<'a>,
    summaries: &mut rustc_hash::FxHashMap<(usize, u64), std::sync::Arc<ArchiveSymbols>>,
) -> std::sync::Arc<ArchiveSymbols> {
    summaries
        .entry(key)
        .or_insert_with(|| std::sync::Arc::new(coff_archive_symbols(object, names)))
        .clone()
}

pub fn coff_archive_symbols<'a>(
    o: &coff::CoffObject<'a>,
    names: &mut ArchiveNames<'a>,
) -> ArchiveSymbols {
    let mut symbols = ArchiveSymbols::default();
    for (index, s) in o.symbols.iter().enumerate() {
        if s.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
            // A weak external is an alias record, not an ordinary definition.
            // Once its member is selected, its auxiliary target becomes a
            // reachability root (LLVM-MinGW UCRT import libraries rely on
            // this to pull the underlying short-import member).
            if let Some(fallback) =
                o.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))
            {
                // Retain indices, not new name IDs: default-library restarts
                // must preserve the original interning and alias-root order.
                symbols.weak_indices.push(index);
                if o.symbols.get(fallback.index()).is_some() {
                    symbols
                        .undefined
                        .push(names.intern_borrowed(o.symbol_name_at(fallback)));
                }
            }
            continue;
        }
        if s.section_number > 0
            || s.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
            || s.common_size().is_some()
        {
            symbols.defined.push(names.intern_borrowed(
                o.symbol_name_at(bald_coff_types::SymbolId::from_usize_unchecked(index)),
            ));
        } else if s.section_number == bald_coff_types::IMAGE_SYM_UNDEFINED {
            symbols.undefined.push(names.intern_borrowed(
                o.symbol_name_at(bald_coff_types::SymbolId::from_usize_unchecked(index)),
            ));
        }
    }
    // `/INCLUDE:name` in `.drectve` is an artificial undefined reference.
    // Its main purpose is to pull registration/metadata objects that no code
    // relocation names. Directives in a newly extracted member participate in
    // the same fixpoint, so forced references can be transitive.
    symbols.undefined.extend(
        o.directive_values(b"include")
            .filter(|name| !name.is_empty())
            .map(|name| names.intern(name)),
    );
    // A local `/EXPORT:public=target` is also a reachability root. This is
    // observable when `target` lives only in a static library: link.exe/LLD
    // extract that member even though no relocation references it. Forwarded
    // exports deliberately do not create a local undefined reference.
    symbols.undefined.extend(
        o.directive_values(b"export")
            .filter_map(coff_local_export_target)
            .map(|name| names.intern(name)),
    );
    symbols
}

/// Parse eager COFF objects and lazily extract the live members of every
/// archive currently in the PE input list. Kept separate from `link_pe` so
/// `/DEFAULTLIB:` discovery can append another archive and either reuse the
/// ordered result or restart against the enlarged stable byte store.
pub fn extract_coff_inputs<'a>(
    paths: &[std::path::PathBuf],
    datas: &[&'a [u8]],
    entry: &str,
    explicit_exports: &[String],
    cache: &mut ExtractionCache<'a>,
    lto: &mut lto::Lto<'_, 'a>,
    phase: &mut dyn FnMut(&str),
) -> Result<(Vec<ParsedCoff<'a>>, Vec<coff_archive::ShortImport>)> {
    let ExtractionCache {
        names,
        indexed_inputs,
        prefetched_archives,
        object_slots,
        bitcode_slots,
        definers: ar_index,
        archives,
        summaries: cached_summaries,
        objects: cached_objects,
        missing_definers,
        completed,
    } = cache;
    // Every existing definer stays first in the append-only archive index.
    // Only a previously failed lookup can change the old traversal. Include
    // misses later satisfied by another member, not just final undefineds:
    // a new provider for an early miss can change which later member is pulled.
    let mut unchanged = !ar_index.is_empty();
    let mut imports: Vec<coff_archive::ShortImport> = Vec::new();
    // Archive symbol index: name → (data index, member header offset). First
    // definer wins. Member vectors remain in file order, so selected offsets
    // can be found without building another hash table for every member.
    // Appended default libraries cannot replace any earlier archive's first
    // definer. Extend this immutable index once; restart only reachability.
    let indexed: Vec<_> = datas[*indexed_inputs..]
        .par_iter()
        .map(|data| coff_archive::is_archive(data).then(|| coff_archive::Archive::parse(data)))
        .collect();
    for (offset, archive) in indexed.into_iter().enumerate() {
        let i = *indexed_inputs + offset;
        let d = datas[i];
        if let Some(archive) = archive {
            let ar = archive?;
            for (name, off) in ar.index {
                let id = names.intern_borrowed(name);
                if id >= ar_index.len() {
                    ar_index.resize(id + 1, None);
                }
                if ar_index[id].is_none() {
                    unchanged = unchanged && !missing_definers.contains(&id);
                    ar_index[id] = Some((i, off));
                }
            }
            archives.insert(
                i,
                CachedArchive {
                    members: ar.members,
                },
            );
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
    *indexed_inputs = datas.len();
    phase("pe-archive-index");

    if let Some(previous) = completed.take()
        && unchanged
        && previous.entry == entry
        && previous.eager_count == object_slots.len()
    {
        phase("pe-archive-reuse");
        return Ok((previous.objects, previous.imports));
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
    let mut objects: Vec<ParsedCoff> = par_collect_ok(object_slots.par_iter().map(|&i| {
        if let Some(object) = cached_objects.get(&(i, u64::MAX)) {
            return Ok(object.clone());
        }
        coff::CoffObject::parse(paths[i].display().to_string(), datas[i])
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
        return Ok((objects, imports));
    }
    // Cache compact symbol IDs once per object. Repeated reachability rounds
    // must not clone and rehash every long C++ name in the corpus.
    let mut summaries: Vec<_> = objects
        .iter()
        .zip(object_slots.iter())
        .map(|(object, &slot)| {
            cached_archive_symbols(object, (slot, u64::MAX), names, cached_summaries)
        })
        .collect();
    phase("pe-archive-names");
    // A command-line local export is the same liveness root as an embedded
    // `.drectve` export. Forwarders name another DLL and therefore pull no
    // local member.
    let export_roots: Vec<usize> = explicit_exports
        .iter()
        .filter_map(|spec| coff_local_export_target(spec.as_bytes()))
        .map(|name| names.intern(name))
        .collect();
    // `/ALTERNATENAME:from=to` is a weak fallback, not an eager reference to
    // `to`: first give `from` every chance to resolve normally. Only after the
    // ordinary archive fixpoint stalls do unresolved roots activate their
    // alternate targets. A pulled target can bring in more directives, and
    // aliases can chain, so alternate roots themselves form an outer fixpoint.
    let mut alternate_roots: rustc_hash::FxHashSet<usize> = Default::default();
    // The archive index is untrusted metadata: a corrupt index can claim that
    // a member defines a name its payload does not. Remember both the selected
    // location and the triggering claim across outer fixpoint rounds. Without
    // this, the same lying member is appended forever each time extraction is
    // restarted (the COFF fuzzer found exactly that with a mutated import).
    let mut loaded_archive_members: rustc_hash::FxHashSet<(usize, u64)> = Default::default();
    let mut archive_claims: rustc_hash::FxHashSet<usize> = Default::default();
    let mut previous_state: Option<archive_extract::IdState> = None;
    loop {
        let mut eager = bald_archive_providers::Symbols::default();
        // A selected short-import member defines both its public spelling and
        // the `__imp_` IAT spelling for subsequent fixpoint rounds.
        for import in &imports {
            eager.defined.push(names.intern(import.name.as_bytes()));
            eager
                .defined
                .push(names.intern_owned(format!("__imp_{}", import.name).into_bytes()));
        }
        eager.defined.extend(archive_claims.iter().cloned());
        // The entry is a root even if no object references it (test frameworks
        // routinely ship main in a static library).
        eager.undefined.push(names.intern(entry.as_bytes()));
        eager.undefined.push(names.intern(b"_load_config_used"));
        eager.undefined.extend(export_roots.iter().cloned());
        eager.undefined.extend(alternate_roots.iter().cloned());

        // Snapshot shared summaries so the loader can append newly selected
        // members without copying millions of IDs on every fixpoint restart.
        // Alias activation only adds roots against the same archive index.
        // Continue the completed graph instead of rebuilding every loaded
        // member's definitions and references. Default-library discovery calls
        // this function anew, so entry changes and new definers still restart.
        // A malformed index can lie about definitions; preserve the original
        // full restart and claim handling for that case.
        let previous = previous_state.take().filter(|state| state.can_extend());
        let initial = if previous.is_some() {
            Vec::new()
        } else {
            summaries.clone()
        };
        let defined = initial
            .iter()
            .flat_map(|symbols| symbols.defined.iter().copied())
            .chain(eager.defined);
        let roots = initial
            .iter()
            .flat_map(|symbols| symbols.undefined.iter().copied())
            .chain(eager.undefined);
        let state = match previous {
            Some(state) => state,
            None => archive_extract::IdState::new(names.ids.len())?,
        };
        let (_, mut live_state) = archive_extract::extend_ids_with_state(
            state,
            defined,
            roots,
            |id| {
                let member = ar_index.get(id).copied().flatten();
                if member.is_none() {
                    missing_definers.insert(id);
                }
                member
            },
            |loc, reason| {
                archive_claims.insert(*reason);
                if !loaded_archive_members.insert(loc) {
                    return Ok(Arc::new(ArchiveSymbols {
                        defined: vec![*reason],
                        ..Default::default()
                    }));
                }
                let members = &archives[&loc.0].members;
                // Once an archive is actually needed, parse independent COFF
                // payloads in parallel. Selection, symbol interning and directive
                // order remain lazy and serial. Errors in unselected members are
                // ignored here; a selected malformed member is parsed normally
                // below and reports the original diagnostic.
                if (members.len() >= 128
                    || (members.len() >= 8 && datas[loc.0].len() >= 8 * 1024 * 1024))
                    && datas[loc.0].len() <= 512 * 1024 * 1024
                    && rayon::current_num_threads() > 1
                    && prefetched_archives.insert(loc.0)
                {
                    let parsed: Vec<_> = members
                        .par_iter()
                        .filter_map(|(offset, member)| {
                            let coff_archive::Member::Coff(bytes) = member else {
                                return None;
                            };
                            let key = (loc.0, *offset);
                            if cached_objects.contains_key(&key) {
                                return None;
                            }
                            coff::CoffObject::parse(
                                format!("{}(member at {:#x})", paths[loc.0].display(), offset),
                                bytes,
                            )
                            .ok()
                            .map(|object| (key, Arc::new(object)))
                        })
                        .collect();
                    cached_objects.extend(parsed);
                }
                let member = members
                    .binary_search_by_key(&loc.1, |(offset, _)| *offset)
                    .ok()
                    .map(|index| &members[index].1);
                match member {
                    Some(coff_archive::Member::Coff(bytes)) => {
                        let object = if let Some(object) = cached_objects.get(&loc) {
                            object.clone()
                        } else {
                            let object = lto.parse(
                                format!("{}(member at {:#x})", paths[loc.0].display(), loc.1),
                                bytes,
                            )?;
                            cached_objects.insert(loc, object.clone());
                            object
                        };
                        let symbols = cached_archive_symbols(&object, loc, names, cached_summaries);
                        let selected = symbols.clone();
                        summaries.push(symbols);
                        objects.push(object);
                        Ok(selected)
                    }
                    Some(coff_archive::Member::Import(bytes)) => {
                        // Import libraries participate in the same lazy, ordered
                        // archive resolution as regular object members. Recording
                        // every short-import member up front made a later DLL win
                        // when two libraries exported the same name, even though
                        // the first archive's symbol index was selected.
                        let import = coff_archive::parse_short_import(bytes)?;
                        let public = names.intern(import.name.as_bytes());
                        let indirect =
                            names.intern_owned(format!("__imp_{}", import.name).into_bytes());
                        imports.push(import);
                        Ok(Arc::new(ArchiveSymbols {
                            defined: vec![*reason, public, indirect],
                            ..Default::default()
                        }))
                    }
                    Some(coff_archive::Member::Thin(name)) => {
                        let path = paths[loc.0]
                            .parent()
                            .unwrap_or_else(|| std::path::Path::new("."))
                            .join(name);
                        let bytes = lto.load_thin(&path).with_context(|| {
                            format!(
                                "cannot read thin archive member {} from {}",
                                path.display(),
                                paths[loc.0].display()
                            )
                        })?;
                        let object = if let Some(object) = cached_objects.get(&loc) {
                            object.clone()
                        } else {
                            let object = lto.parse(
                                format!("{}({})", paths[loc.0].display(), path.display()),
                                bytes,
                            )?;
                            cached_objects.insert(loc, object.clone());
                            object
                        };
                        let symbols = cached_archive_symbols(&object, loc, names, cached_summaries);
                        let selected = symbols.clone();
                        summaries.push(symbols);
                        objects.push(object);
                        Ok(selected)
                    }
                    Some(coff_archive::Member::Meta) | None => anyhow::bail!(
                        "{}: archive index names missing member at {:#x}",
                        paths[loc.0].display(),
                        loc.1
                    ),
                }
            },
        )?;
        // Both public and IAT spellings of a selected short import enter the
        // queue's definition set immediately, just like ordinary COFF symbols.
        // Only directive aliases can require another reachability pass.

        let alternate_names = coff::alternate_names(objects.iter().map(Arc::as_ref))?;
        if alternate_names.is_empty() {
            // Ordinary references and COFF weak fallbacks have already
            // participated in extraction; only directive aliases remain.
            break;
        }

        // Normal extraction has stalled. Activate fallbacks only for names
        // that are genuinely referenced and still undefined. A COFF weak
        // external already carries its own auxiliary fallback and takes
        // precedence over a directive alias for the same public name.
        let mut coff_weak: rustc_hash::FxHashSet<usize> = Default::default();
        for (object, symbols) in objects.iter().zip(&summaries) {
            for &index in &symbols.weak_indices {
                coff_weak.insert(names.intern(object.symbol_name(&object.symbols[index])));
            }
        }
        let mut added = false;
        for (from, to) in alternate_names {
            let from = names.intern(from);
            let to = names.intern(to);
            if live_state.referenced_undefined(from)
                && !archive_claims.contains(&from)
                && !coff_weak.contains(&from)
                && !live_state.is_defined(to)
                && !archive_claims.contains(&to)
                && alternate_roots.insert(to)
            {
                added = true;
            }
        }
        if !added {
            break;
        }
        // The old full restart supplies these claims as eager definitions.
        // Apply them before deciding whether continuation is safe: COFF weak
        // aliases can legitimately omit their index spelling from definitions.
        live_state.add_definitions(archive_claims.iter().copied())?;
        previous_state = Some(live_state);
    }
    phase("pe-archive-extract");
    Ok((objects, imports))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_llvm_lto_types::ModuleMetadata;
    use bald_pe_driver_lto::lto::summary;
    #[test]
    fn archive_names_preserve_borrows_and_owned_names_across_growth() {
        let mut names = ArchiveNames::default();
        let borrowed = b"borrowed";
        let id = names.intern_borrowed(borrowed);
        assert_eq!(names.intern(borrowed), id);
        assert_eq!(names.intern_owned(borrowed.to_vec()), id);
        for i in 0..1024 {
            let name = format!("symbol_{i}").into_bytes();
            let id = names.intern_owned(name.clone());
            assert_eq!(names.lookup(&name), Some(id));
            assert_eq!(names.intern(&name), id);
        }
        let entry = names.ids.iter().find(|entry| entry.id == id).unwrap();
        assert!(matches!(entry.name, std::borrow::Cow::Borrowed(_)));
        assert_eq!(entry.name.as_ptr(), borrowed.as_ptr());
        assert_eq!(names.ids.len(), 1025);
    }

    #[test]
    fn symbol_views_preserve_resolution_kinds_and_directives() {
        let metadata = ModuleMetadata {
            adapter_symbols_ordered: false,
            triple: b"x86_64-pc-windows-msvc".to_vec(),
            linker_options: b" /DEFAULTLIB:runtime /INCLUDE:root".to_vec(),
            symbols: vec![
                (b"ordinary_definition".to_vec(), 0x1900),
                (b"common".to_vec(), 0x1a00),
                (b"undefined".to_vec(), 0x400),
                (b"weak_definition".to_vec(), 0x1b00),
                (b"weak_undefined".to_vec(), 0x500),
                (b"internal".to_vec(), 0x900),
            ],
        };
        let (bytes, preserve) = summary(0x8664, &metadata).unwrap();
        let object = coff::CoffObject::parse("summary", &bytes).unwrap();
        let mut names = ArchiveNames::default();
        let symbols = coff_archive_symbols(&object, &mut names);
        for name in [
            b"ordinary_definition".as_slice(),
            b"common",
            b"weak_definition",
        ] {
            assert!(symbols.defined.contains(&names.lookup(name).unwrap()));
            assert!(
                preserve
                    .iter()
                    .any(|&index| metadata.symbols[index].0 == name)
            );
        }
        for name in [b"undefined".as_slice(), b"root"] {
            assert!(symbols.undefined.contains(&names.lookup(name).unwrap()));
        }
        assert!(names.lookup(b"weak_undefined").is_none());
        assert!(names.lookup(b"internal").is_none());
        assert_eq!(
            object.directive_values(b"defaultlib").next().unwrap(),
            b"runtime"
        );
    }
}
