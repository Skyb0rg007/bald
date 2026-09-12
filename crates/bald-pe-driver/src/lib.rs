//! PE/COFF linker-driver orchestration.

mod auto_import;
mod directives;
mod lto;
mod relink;
mod resources;
pub use bald_pe_write_plan::IcfMode;
pub use relink::try_relink;

use anyhow::{Context, Result};
use bald_archive_extract as archive_extract;
use bald_args_common::{Input, InputKind};
use bald_args_pe::PeArgs;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_format::is_module_definition_input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::{CompactArena, par_collect_ok};
use bald_pe_definition::{ModuleDefinition, parse_module_definition};
use bald_pe_implib::{definition_file, import_library};
use bald_pe_write_link::{
    link_with_outputs_timed, link_with_pdb_output_timed, link_with_pdb_timed,
};
use bald_pe_write_plan::{PeOptions, SUBSYSTEM_CONSOLE, SUBSYSTEM_GUI};
use rayon::prelude::*;
use std::sync::Arc;

type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;

const COMPACT_INPUT_ARENA_MIN_FILES: usize = 64;
const COMPACT_INPUT_ARENA_BLOCK: usize = 512 * 1024;

/// Translate a COFF object's symbol table into the format-neutral state used
/// by lazy archive extraction. A common symbol is a definition for this
/// purpose: it satisfies an unresolved reference unless a real definition is
/// already present, and must not spuriously pull an archive member.
fn coff_local_export_target(value: &[u8]) -> Option<&[u8]> {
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
struct ArchiveNames<'a> {
    ids: hashbrown::HashTable<ArchiveName<'a>>,
}
impl<'a> ArchiveNames<'a> {
    fn lookup(&self, name: &[u8]) -> Option<usize> {
        bald_name_table::find(&self.ids, &(), bald_name_table::hash_slice(name), name)
    }
    fn intern(&mut self, name: &[u8]) -> usize {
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
    fn intern_borrowed(&mut self, name: &'a [u8]) -> usize {
        self.intern_cow(std::borrow::Cow::Borrowed(name))
    }
    fn intern_owned(&mut self, name: Vec<u8>) -> usize {
        self.intern_cow(std::borrow::Cow::Owned(name))
    }
    fn intern_cow(&mut self, name: std::borrow::Cow<'a, [u8]>) -> usize {
        let hash = bald_name_table::hash_slice(&name);
        bald_name_table::intern(&mut self.ids, &mut (), hash, name, |_, name, id| {
            Some(ArchiveName { hash, name, id })
        })
        .expect("archive interning always supplies an ID")
    }
}

struct CachedArchive<'a> {
    members: Vec<(u64, coff_archive::Member<'a>)>,
}

#[derive(Default)]
struct ArchiveSymbols {
    defined: Vec<usize>,
    undefined: Vec<usize>,
    weak_indices: Vec<usize>,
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
struct ExtractionCache<'a> {
    names: ArchiveNames<'a>,
    indexed_inputs: usize,
    prefetched_archives: rustc_hash::FxHashSet<usize>,
    object_slots: Vec<usize>,
    bitcode_slots: Vec<usize>,
    definers: Vec<Option<(usize, u64)>>,
    archives: rustc_hash::FxHashMap<usize, CachedArchive<'a>>,
    summaries: rustc_hash::FxHashMap<(usize, u64), std::sync::Arc<ArchiveSymbols>>,
    objects: rustc_hash::FxHashMap<(usize, u64), ParsedCoff<'a>>,
    missing_definers: rustc_hash::FxHashSet<usize>,
    completed: Option<CompletedExtraction<'a>>,
}

struct CompletedExtraction<'a> {
    entry: String,
    eager_count: usize,
    objects: Vec<ParsedCoff<'a>>,
    imports: Vec<coff_archive::ShortImport>,
}

fn cached_archive_symbols<'a>(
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

fn coff_archive_symbols<'a>(
    o: &coff::CoffObject<'a>,
    names: &mut ArchiveNames<'a>,
) -> ArchiveSymbols {
    let mut symbols = ArchiveSymbols::default();
    for (index, s) in o.symbols.iter().enumerate() {
        if s.storage_class != coff::IMAGE_SYM_CLASS_EXTERNAL {
            // A weak external is an alias record, not an ordinary definition.
            // Once its member is selected, its auxiliary target becomes a
            // reachability root (LLVM-MinGW UCRT import libraries rely on
            // this to pull the underlying short-import member).
            if let Some(fallback) =
                o.weak_fallback_index(bald_coff::SymbolId::from_usize_unchecked(index))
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
            || s.section_number == coff::IMAGE_SYM_ABSOLUTE
            || s.common_size().is_some()
        {
            symbols.defined.push(names.intern_borrowed(
                o.symbol_name_at(bald_coff::SymbolId::from_usize_unchecked(index)),
            ));
        } else if s.section_number == coff::IMAGE_SYM_UNDEFINED {
            symbols.undefined.push(names.intern_borrowed(
                o.symbol_name_at(bald_coff::SymbolId::from_usize_unchecked(index)),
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
fn extract_coff_inputs<'a>(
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
        let mut eager = archive_extract::Symbols::default();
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

/// Resolve the filename syntax used by `/DEFAULTLIB:` and `/NODEFAULTLIB:`.
/// MSVC appends `.lib` when the directive has no extension. Bald's PE path is
/// normally driven by MinGW-style GNU arguments, so retain its established
/// `lib<name>.a` fallback after the Windows spelling misses.
fn find_pe_default_library(
    name: &[u8],
    dirs: &[std::path::PathBuf],
    recorder: bald_input_cache_state::CacheRecorder<'_>,
) -> Result<std::path::PathBuf> {
    let name = std::str::from_utf8(name).context("/DEFAULTLIB name is not valid UTF-8")?;
    if name.is_empty() {
        anyhow::bail!("/DEFAULTLIB has an empty library name");
    }
    let filename = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.lib")
    };
    let path = std::path::PathBuf::from(&filename);
    if path.is_absolute() {
        return Ok(path);
    }
    for dir in dirs {
        let candidate = dir.join(&path);
        if relink::exists(recorder, &candidate) {
            return Ok(candidate);
        }
    }
    if relink::exists(recorder, &path) {
        return Ok(path);
    }

    if !filename.contains(['/', '\\']) {
        let stem = std::path::Path::new(&filename)
            .file_stem()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or(&filename);
        let mingw = format!("lib{stem}.a");
        for dir in dirs {
            let candidate = dir.join(&mingw);
            if relink::exists(recorder, &candidate) {
                return Ok(candidate);
            }
        }
        if relink::exists(recorder, std::path::Path::new(&mingw)) {
            return Ok(std::path::PathBuf::from(mingw));
        }
    }
    // Preserve the Windows spelling in the eventual diagnostic.
    Ok(path)
}

/// Stage each path once while preserving every command-line occurrence. Input
/// storage is immutable for a link, so repeated objects can safely share bytes
/// without sharing mutable parser state or changing duplicate-symbol handling.
fn load_unique_inputs<'a>(
    paths: &[std::path::PathBuf],
    load: impl Fn(&std::path::Path) -> Result<&'a [u8]> + Sync,
) -> Result<Vec<&'a [u8]>> {
    let mut unique = Vec::new();
    let mut seen = rustc_hash::FxHashMap::default();
    let slots: Vec<_> = paths
        .iter()
        .map(|path| {
            *seen.entry(path).or_insert_with(|| {
                let index = unique.len();
                unique.push(path);
                index
            })
        })
        .collect();
    let loaded = par_collect_ok(unique.par_iter().map(|path| load(path)))?;
    Ok(slots.into_iter().map(|index| loaded[index]).collect())
}

#[cfg(test)]
mod input_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
    fn repeated_paths_share_one_read_but_retain_all_occurrences() {
        let paths: Vec<_> = ["a.lib", "b.obj", "a.lib", "b.obj", "a.lib"]
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect();
        let calls = [AtomicUsize::new(0), AtomicUsize::new(0)];
        let loaded = load_unique_inputs(&paths, |path| {
            let index = usize::from(path == std::path::Path::new("b.obj"));
            assert_eq!(calls[index].fetch_add(1, Ordering::Relaxed), 0);
            Ok(if index == 0 { b"archive" } else { b"object" })
        })
        .unwrap();
        assert_eq!(
            loaded,
            [
                b"archive".as_slice(),
                b"object",
                b"archive",
                b"object",
                b"archive"
            ]
        );
        assert!(calls.iter().all(|calls| calls.load(Ordering::Relaxed) == 1));
        assert!(load_unique_inputs(&paths, |_| anyhow::bail!("read failed")).is_err());
    }
}

fn pe_library_key(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase()
}

// Input paths and search directories are fixed for a link. Cache filesystem
// identity across extraction restarts, while evaluating directive order afresh.
#[derive(Default)]
struct DefaultLibraryCache {
    loaded: rustc_hash::FxHashSet<String>,
    loaded_names: rustc_hash::FxHashSet<Vec<u8>>,
    resolved: rustc_hash::FxHashMap<Vec<u8>, (std::path::PathBuf, String)>,
}
impl DefaultLibraryCache {
    fn mark_loaded(&mut self, path: &std::path::Path) {
        self.loaded.insert(pe_library_key(path));
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            self.loaded_names
                .insert(name.to_ascii_lowercase().into_bytes());
        }
    }
    fn resolve(
        &mut self,
        name: &[u8],
        dirs: &[std::path::PathBuf],
        recorder: bald_input_cache_state::CacheRecorder<'_>,
    ) -> Result<&(std::path::PathBuf, String)> {
        if !self.resolved.contains_key(name) {
            let path = find_pe_default_library(name, dirs, recorder)?;
            let key = pe_library_key(&path);
            self.resolved.insert(name.to_vec(), (path, key));
        }
        Ok(&self.resolved[name])
    }
}

/// Return the next new default library requested by the live objects. This is
/// deliberately a stream evaluation rather than a set reduction: LLD/link.exe
/// load `foo` for `/DEFAULTLIB:foo /NODEFAULTLIB:foo`, but suppress it when the
/// two directives appear in the opposite order.
fn next_pe_default_library(
    objects: &[ParsedCoff<'_>],
    cache: &mut DefaultLibraryCache,
    dirs: &[std::path::PathBuf],
    suppress_all: bool,
    recorder: bald_input_cache_state::CacheRecorder<'_>,
) -> Result<Option<(std::path::PathBuf, String)>> {
    let mut visited_names: rustc_hash::FxHashSet<Vec<u8>> = Default::default();
    let mut suppressed: rustc_hash::FxHashSet<String> = Default::default();
    for object in objects {
        for (option, value) in object.directives() {
            if option.eq_ignore_ascii_case(b"nodefaultlib")
                || option.eq_ignore_ascii_case(b"disallowlib")
            {
                let Some(name) = value.filter(|name| !name.is_empty()) else {
                    anyhow::bail!(
                        "{}: /NODEFAULTLIB is not allowed without a library name in .drectve",
                        object.name
                    );
                };
                suppressed.insert(cache.resolve(name, dirs, recorder)?.1.clone());
                continue;
            }
            if !option.eq_ignore_ascii_case(b"defaultlib") {
                continue;
            }
            let Some(name) = value.filter(|name| !name.is_empty()) else {
                anyhow::bail!("{}: /DEFAULTLIB has an empty library name", object.name);
            };
            let folded = name.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
            if suppress_all || !visited_names.insert(folded) {
                continue;
            }
            // A bare /DEFAULTLIB names an already supplied archive by its
            // filename, even when that archive lives outside every /LIBPATH.
            // Keep explicit path requests distinct.
            if !name.contains(&b'/') && !name.contains(&b'\\') {
                let mut filename = name.to_ascii_lowercase();
                if !filename.contains(&b'.') {
                    filename.extend_from_slice(b".lib");
                }
                if cache.loaded_names.contains(&filename) {
                    continue;
                }
            }
            let (path, key) = cache.resolve(name, dirs, recorder)?.clone();
            if suppressed.contains(&key) || cache.loaded.contains(&key) {
                continue;
            }
            if !path.exists() {
                anyhow::bail!(
                    "{}: cannot find default library `{}`",
                    object.name,
                    String::from_utf8_lossy(name)
                );
            }
            return Ok(Some((path, object.name.clone())));
        }
    }
    Ok(None)
}

/// Format-neutral inputs the PE backend shares with the other drivers.
pub struct LinkRequest<'view, 'arg> {
    pub worker_route: Option<bald_pool::PeRoute>,
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
    pub output: &'view std::path::Path,
    pub output_transaction: &'view bald_output_io::OutputTransaction,
    pub entry: &'view str,
    pub shared: bool,
    pub image_base: Option<u64>,
    pub allow_multiple_definition: bool,
    pub gc_sections: bool,
    pub icf: IcfMode,
    pub incremental: bool,
    pub llvm_options: &'view [String],
    pub options: &'view PeArgs,
}

/// Windows PE backend (Phase 1): parse the COFF object inputs, link them into
/// a PE32+ executable. The entry symbol comes from `-e`/`--entry`; the GNU
/// driver's default `_start` is remapped to the usual PE CRT entry.
pub fn link<'link>(
    input_context: &InputContext<'link>,
    cache_commit: bald_input_cache_state::CacheCommit<'link>,
    request: LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> bald_error::Result<()> {
    let side_outputs: Vec<_> = [
        &request.options.pdb,
        &request.options.out_implib,
        &request.options.output_def,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    bald_input_cache_state::mark_cache_stale(input_context.cache_recorder());
    let result = link_inner(input_context, request, timer).with_kind(ErrorKind::MalformedInput);
    if result.is_ok() {
        relink::record_outputs(input_context, cache_commit, &side_outputs);
    }
    timer.phase("pe-cleanup");
    result
}

fn link_inner<'link>(
    input_context: &InputContext<'link>,
    request: LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<()> {
    timer.phase("pe-init");
    let LinkRequest {
        worker_route,
        inputs,
        lib_dirs,
        output,
        output_transaction,
        entry: requested_entry,
        shared,
        image_base,
        allow_multiple_definition,
        gc_sections,
        icf,
        incremental,
        llvm_options,
        options: pe_args,
    } = request;
    let mut search_dirs = lib_dirs.to_vec();
    if !pe_args.ignore_env
        && let Some(lib) = std::env::var_os("LIB")
    {
        search_dirs.extend(std::env::split_paths(&lib));
    }
    let lib_dirs = search_dirs.as_slice();
    // A DLL (`-shared`) exports its `__declspec(dllexport)` symbols and may
    // have no entry point; an executable defaults to the CRT entry. Compute
    // this before archive extraction because an entry living in a library is
    // itself a reachability root even when no relocation names it.
    let dll = shared;
    if !dll && (pe_args.output_def.is_some() || pe_args.export_all_symbols) {
        anyhow::bail!("--output-def and --export-all-symbols require -shared/--dll");
    }
    let side_outputs: Vec<_> = [&pe_args.pdb, &pe_args.out_implib, &pe_args.output_def]
        .into_iter()
        .flatten()
        .collect();
    for (i, side) in side_outputs.iter().enumerate() {
        if side.as_path() == output {
            anyhow::bail!("PE side-output path must differ from the image output path");
        }
        if side_outputs[..i].contains(side) {
            anyhow::bail!("PE side-output paths must be distinct");
        }
    }
    let default_entry = if dll {
        "_DllMainCRTStartup"
    } else {
        "mainCRTStartup"
    };
    let mut entry = if requested_entry == "_start" {
        default_entry.to_string()
    } else {
        requested_entry.to_string()
    };

    // Resolve inputs to concrete file paths: plain object/library files, and
    // `-l<name>` searched as `<name>.lib` / `lib<name>.a` in the -L dirs.
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut resource_paths = Vec::new();
    let mut module_definition: Option<ModuleDefinition> = None;
    for input in inputs {
        match &input.kind {
            InputKind::File(p) => {
                let mut path = std::path::PathBuf::from(p.as_ref());
                // Native link commands name SDK libraries directly. As with
                // link.exe, search a bare name in /LIBPATH and LIB only after
                // checking the working directory; explicit paths stay exact.
                if path.components().count() == 1
                    && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("lib"))
                    && !relink::is_file(input_context.cache_recorder(), &path)
                    && let Some(found) = lib_dirs
                        .iter()
                        .map(|dir| dir.join(&path))
                        .find(|p| relink::is_file(input_context.cache_recorder(), p))
                {
                    path = found;
                }
                if is_module_definition_input(&pe_args.definitions, &path) {
                    if module_definition.is_some() {
                        anyhow::bail!("a PE link accepts only one module-definition (.def) file");
                    }
                    let data = mmap_input(input_context, &path).with_context(|| {
                        format!("cannot read module-definition file {}", path.display())
                    })?;
                    module_definition =
                        Some(parse_module_definition(&path.display().to_string(), data)?);
                } else if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("res"))
                {
                    resource_paths.push(path);
                } else {
                    paths.push(path);
                }
            }
            // Frameworks are a Mach-O concept; a PE link cannot use one.
            InputKind::Framework(name) => {
                anyhow::bail!("-framework {name} is a Mach-O option, but this is a PE link")
            }
            InputKind::Lib(name) => {
                let found = lib_dirs.iter().find_map(|d| {
                    for cand in [format!("{name}.lib"), format!("lib{name}.a")] {
                        let p = d.join(&cand);
                        if relink::exists(input_context.cache_recorder(), &p) {
                            return Some(p);
                        }
                    }
                    None
                });
                match found {
                    Some(p) => paths.push(p),
                    None => anyhow::bail!("cannot find -l{name}"),
                }
            }
        }
    }

    // A worker's ordinary arena starts with a 2 MiB huge-page block. Parallel
    // loading would fault one such block per worker even when each worker only
    // stages a handful of tiny object files. Seed wide PE links with compact
    // 512 KiB blocks instead; workers that genuinely need more fall back to
    // the ordinary block path without changing object lifetimes.
    let _compact_arena = (paths.len() >= COMPACT_INPUT_ARENA_MIN_FILES
        && rayon::current_num_threads() > 1)
        .then(|| {
            CompactArena::install_current_pool_with_block(
                input_context.storage(),
                COMPACT_INPUT_ARENA_BLOCK,
            )
        })
        .flatten();

    // Stage every input through the shared link-owned loader. It reads small
    // files into per-worker arenas and maps large files, so these zero-copy
    // CoffObject views remain valid for the whole link. Indexed collection
    // retains command-line order while independent opens run in parallel.
    if pe_args.pdb.is_some() {
        input_context.read_medium_windows_inputs();
    }
    timer.phase("pe-inputs");
    if input_context.cache_recorder().is_enabled() {
        for path in pe_args
            .natvis
            .iter()
            .chain(&pe_args.manifest_inputs)
            .chain(&resource_paths)
        {
            mmap_input(input_context, path)?;
        }
    }
    let mut datas = load_unique_inputs(&paths, |path| mmap_input(input_context, path))?;
    // SCons emits raw Windows resource streams with an .obj suffix. Route
    // them to resource conversion by magic before parsing COFF headers.
    let mut object_paths = Vec::with_capacity(paths.len());
    let mut object_datas = Vec::with_capacity(datas.len());
    let mut seen_archives = rustc_hash::FxHashSet::default();
    for (path, data) in paths.into_iter().zip(datas) {
        if coff::is_resource(data) {
            resource_paths.push(path);
        } else {
            // Every archive uses the first definer in command-line order.
            // Repeated views of the same input cannot introduce a new member.
            // Keep ordinary objects: repeating one must still diagnose duplicate
            // definitions (or honor the caller's multiple-definition policy).
            if coff_archive::is_archive(data)
                && !seen_archives.insert((data.as_ptr() as usize, data.len()))
            {
                continue;
            }
            object_paths.push(path);
            object_datas.push(data);
        }
    }
    paths = object_paths;
    datas = object_datas;
    let mut lto = lto::Lto::new(
        input_context,
        pe_args.lto_library.clone(),
        pe_args.lto_cache.clone(),
        llvm_options,
        pe_args.lto_worker.clone(),
    );
    let mut command_directives = pe_args.directives.clone();
    if let Some(definition) = &module_definition {
        command_directives.extend(definition.directives.iter().cloned());
    }
    if !pe_args.delay_load.is_empty() {
        command_directives.push("/include:__delayLoadHelper2".into());
    }
    let directive_data = if command_directives.is_empty() {
        None
    } else {
        let machine = pe_args.machine.or_else(|| {
            datas
                .iter()
                .filter(|data| coff::is_coff(data))
                .map(|data| {
                    let at = if coff::is_bigobj(data) { 6 } else { 0 };
                    u16::from_le_bytes([data[at], data[at + 1]])
                })
                .find(|machine| *machine != coff::IMAGE_FILE_MACHINE_UNKNOWN)
        });
        let machine = if let Some(machine) = machine {
            machine
        } else if let Some((data, path)) = datas
            .iter()
            .zip(&paths)
            .find(|(data, _)| bald_llvm_lto::is_bitcode(data))
        {
            lto.parse(path.display().to_string(), data)?.header.machine
        } else {
            coff::IMAGE_FILE_MACHINE_AMD64
        };
        Some(directives::object(machine, &command_directives)?)
    };
    if let Some(data) = directive_data {
        paths.insert(0, "<command line>".into());
        datas.insert(0, input_context.storage().retain(data).as_slice());
    }
    timer.phase("pe-load");
    let mut explicit_exports = pe_args.exports.clone();
    if let Some(definition) = &module_definition {
        explicit_exports.extend(definition.exports.iter().cloned());
    }
    // Default-library discovery can revisit extraction. Thin members are real
    // inputs: stage each path once and retain the same bytes for every round.
    let mut extraction_cache = ExtractionCache::default();
    let mut generated_slots: Vec<usize> = Vec::new();
    let mut auto_imports = auto_import::Aliases::default();
    let mut default_libraries = DefaultLibraryCache::default();
    for (path, data) in paths.iter().zip(&datas) {
        if coff_archive::is_archive(data) {
            default_libraries.mark_loaded(path);
        }
    }
    let mut eager_entry_definitions = None;
    let (objects, imports) = loop {
        let (objects, imports) = extract_coff_inputs(
            &paths,
            &datas,
            &entry,
            &explicit_exports,
            &mut extraction_cache,
            &mut lto,
            &mut |name| timer.phase(name),
        )?;
        if !dll && requested_entry == "_start" {
            // Infer the CRT startup from application definitions, including
            // lazy archive symbols. Do this before discovering more CRT
            // libraries: pulling mainCRTStartup for a wmain application
            // otherwise creates an unresolved reference to main.
            let gui = pe_args.subsystem.as_deref().is_some_and(|s| {
                s.eq_ignore_ascii_case("windows") || s.eq_ignore_ascii_case("gui")
            });
            let (narrow, wide, narrow_startup, wide_startup): (&[u8], &[u8], &str, &str) = if gui {
                (
                    b"WinMain",
                    b"wWinMain",
                    "WinMainCRTStartup",
                    "wWinMainCRTStartup",
                )
            } else {
                (b"main", b"wmain", "mainCRTStartup", "wmainCRTStartup")
            };
            // Eager definitions never change during default-library discovery.
            // Cache these two probes instead of rescanning every extracted CRT
            // object on each restart; lazy definitions use the archive index.
            let defined = eager_entry_definitions.get_or_insert_with(|| {
                [narrow, wide].map(|name| {
                    extraction_cache.object_slots.iter().any(|&slot| {
                        let object = &extraction_cache.objects[&(slot, u64::MAX)];
                        object.symbols.iter().any(|symbol| {
                            symbol.storage_class == coff::IMAGE_SYM_CLASS_EXTERNAL
                                && symbol.section_number > 0
                                && object.symbol_name(symbol) == name
                        })
                    })
                })
            });
            let has = |index: usize, name: &[u8]| {
                defined[index]
                    || extraction_cache.names.lookup(name).is_some_and(|id| {
                        extraction_cache
                            .definers
                            .get(id)
                            .is_some_and(Option::is_some)
                    })
            };
            let inferred = if !has(0, narrow) && has(1, wide) {
                wide_startup
            } else {
                narrow_startup
            };
            if entry != inferred {
                entry = inferred.to_owned();
                // Rebuild liveness so the previously guessed CRT member does
                // not survive solely because it was the old entry root.
                continue;
            }
        }
        let Some((path, source)) = next_pe_default_library(
            &objects,
            &mut default_libraries,
            lib_dirs,
            pe_args.no_default_libraries,
            input_context.cache_recorder(),
        )?
        else {
            if pe_args.auto_import
                && let Some(directives) =
                    auto_imports.discover(&objects, &imports, &extraction_cache)?
            {
                let machine = objects
                    .first()
                    .map(|o| o.header.machine)
                    .or(pe_args.machine)
                    .unwrap_or(coff::IMAGE_FILE_MACHINE_AMD64);
                let bytes = directives::object(machine, &directives)?;
                paths.push("<auto-import>".into());
                datas.push(input_context.storage().retain(bytes).as_slice());
                extraction_cache = ExtractionCache::default();
                eager_entry_definitions = None;
                continue;
            }
            if let Some(generated) = lto.compile(
                &objects,
                if pe_args.export_all_symbols {
                    &pe_args.excluded_libraries
                } else {
                    &[]
                },
            )? {
                // A new extraction round can change the number of generated
                // objects as full or ThinLTO archive members become needed.
                let empty = directives::object(objects[0].header.machine, &[])?;
                let empty = input_context.storage().retain(empty).as_slice();
                for &slot in &generated_slots {
                    datas[slot] = empty;
                }
                for (i, object) in generated.into_iter().enumerate() {
                    if let Some(&slot) = generated_slots.get(i) {
                        datas[slot] = object;
                    } else {
                        generated_slots.push(datas.len());
                        paths.push(format!("<lto:{i}>").into());
                        datas.push(object);
                    }
                }
                // Replace every selected IR view with an empty symbol table;
                // definitions now belong to the generated object. Resolve any
                // runtime calls introduced by code generation on the next pass.
                extraction_cache = ExtractionCache::default();
                eager_entry_definitions = None;
                timer.phase("pe-lto");
                continue;
            }
            break (objects, imports);
        };
        // Retain the exact ordered result while appending the requested input.
        // Extraction reuses it only if the new index cannot change any prior
        // lookup; otherwise it rebuilds, including primary/fallback selection.
        extraction_cache.completed = Some(CompletedExtraction {
            entry: entry.clone(),
            eager_count: extraction_cache.object_slots.len(),
            objects,
            imports,
        });
        let data = mmap_input(input_context, &path).with_context(|| {
            format!(
                "cannot read default library {} requested by {source}",
                path.display()
            )
        })?;
        // A default-library path can also contain an eager COFF object.
        // Remember it after loading so discovery does not append it forever.
        default_libraries.mark_loaded(&path);
        paths.push(path);
        datas.push(data);
    };

    drop(extraction_cache);
    let thin_paths = lto.into_thin_paths();
    // Each live input is selected once. Releasing the metadata cache leaves
    // sole ownership in graph order, so no COFF headers/symbols need copying.
    let objects: Vec<_> = objects
        .into_iter()
        .map(|object| {
            Arc::into_inner(object).expect("live COFF input has unique ownership after extraction")
        })
        .collect();

    timer.phase("pe-parse");
    let post_workers = worker_route.map(|route| {
        let bytes = objects.iter().fold(0u64, |total, object| {
            total.saturating_add(object.data.len() as u64)
        });
        route.finish_workers(bytes)
    });
    let finish = move || {
        let mut objects = objects;
        directives::validate(&objects)?;
        let dll_name = module_definition
            .as_ref()
            .and_then(|definition| definition.name.clone())
            .or_else(|| {
                output
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "a.dll".to_string());
        let subsystem = match pe_args.subsystem.as_deref() {
            Some(s) if s.eq_ignore_ascii_case("windows") || s.eq_ignore_ascii_case("gui") => {
                SUBSYSTEM_GUI
            }
            _ => SUBSYSTEM_CONSOLE,
        };
        // Target machine comes from the objects (x86-64 or ARM64).
        let machine = objects
            .iter()
            .map(|o| o.header.machine)
            .find(|&machine| machine != 0)
            .or(pe_args.machine)
            .unwrap_or(coff::IMAGE_FILE_MACHINE_AMD64);
        if let Some(expected) = pe_args.machine {
            anyhow::ensure!(
                machine == expected,
                "input machine {machine:#x} does not match /MACHINE {expected:#x}"
            );
        }
        let resource_data = resources::build(
            &resource_paths,
            &objects,
            pe_args,
            machine,
            dll,
            input_context.cache_recorder(),
        )?;
        timer.phase("pe-resources");
        if let Some(data) = &resource_data {
            anyhow::ensure!(
                !objects.iter().any(|object| object
                    .sections
                    .iter()
                    .enumerate()
                    .any(|(si, _)| object.section_name_at(si).starts_with(b".rsrc"))),
                "cannot merge precompiled COFF resources with .res inputs"
            );
            objects.push(coff::CoffObject::parse("<resources>", data)?);
        }
        // lld-link parses ordinary PE header options before `/DEF`, then applies
        // each nonzero definition-file field independently. Thus a definition
        // reserve can replace `--stack` while an omitted commit keeps the command
        // line's commit, and VERSION 0.5 changes only the minor component.
        let mut image_base = image_base;
        let mut stack_reserve = pe_args.stack_reserve;
        let mut stack_commit = pe_args.stack_commit;
        let mut heap_reserve = pe_args.heap_reserve;
        let mut heap_commit = pe_args.heap_commit;
        let mut image_version = pe_args.image_version;
        if let Some(definition) = &module_definition {
            if let Some(value) = definition.image_base.filter(|&value| value != 0) {
                image_base = Some(value);
            }
            if let Some((reserve, commit)) = definition.stack {
                if reserve != 0 {
                    stack_reserve = reserve;
                }
                if let Some(commit) = commit.filter(|&value| value != 0) {
                    stack_commit = commit;
                }
            }
            if let Some((reserve, commit)) = definition.heap {
                if reserve != 0 {
                    heap_reserve = reserve;
                }
                if let Some(commit) = commit.filter(|&value| value != 0) {
                    heap_commit = commit;
                }
            }
            if let Some((major, minor)) = definition.image_version {
                if major != 0 {
                    image_version.0 = major;
                }
                if minor != 0 {
                    image_version.1 = minor;
                }
            }
        }
        let mut opts = PeOptions {
            auto_import: pe_args.auto_import,
            runtime_pseudo_reloc: pe_args.runtime_pseudo_reloc,
            auto_import_symbols: auto_imports.names,
            incremental,
            incremental_record: input_context.cache_read().is_enabled() && !pe_args.auto_import,
            incremental_inputs: (incremental && input_context.cache_read().is_enabled()).then(
                || {
                    paths
                        .iter()
                        .chain(thin_paths.iter())
                        .map(|path| path.display().to_string())
                        .collect()
                },
            ),
            entry,
            dll,
            dll_name,
            subsystem,
            machine,
            file_alignment: pe_args.file_alignment,
            section_alignment: pe_args.section_alignment,
            stack_reserve,
            stack_commit,
            heap_reserve,
            heap_commit,
            os_version: pe_args.os_version,
            image_version,
            subsystem_version: pe_args.subsystem_version,
            type_server_dir: output.parent().map(std::path::Path::to_path_buf),
            pdb_path: pe_args.pdb.as_ref().map(|path| {
                pe_args.pdb_alt_path.as_ref().map_or_else(
                    || path.to_string_lossy().into_owned(),
                    |pattern| {
                        pattern
                            .replace(
                                "%_PDB%",
                                &path.file_name().unwrap_or_default().to_string_lossy(),
                            )
                            .replace(
                                "%_pdb%",
                                &path.file_name().unwrap_or_default().to_string_lossy(),
                            )
                            .replace(
                                "%_EXT%",
                                &output.extension().unwrap_or_default().to_string_lossy(),
                            )
                    },
                )
            }),
            pdb_page_size: pe_args.pdb_page_size,
            pdb_source_path: pe_args
                .pdb_source_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            natvis: pe_args
                .natvis
                .iter()
                .map(|path| {
                    Ok((
                        path.to_string_lossy().into_owned(),
                        std::fs::read(path)
                            .with_context(|| format!("cannot read Natvis {}", path.display()))?,
                    ))
                })
                .collect::<Result<_>>()?,
            timestamp: pe_args.timestamp,
            cet_compat: pe_args.cet_compat,
            fixed: pe_args.fixed,
            dynamic_base: pe_args.dynamic_base.unwrap_or(!pe_args.fixed),
            nx_compat: pe_args.nx_compat,
            call_graph_profile_sort: pe_args.call_graph_profile_sort,
            call_graph_order: pe_args.call_graph_order.clone(),
            guard_cf: pe_args.guard_cf,
            guard_longjmp: pe_args.guard_longjmp,
            guard_ehcont: pe_args.guard_ehcont,
            delay_load: pe_args.delay_load.clone(),
            export_all_symbols: pe_args.export_all_symbols,
            excluded_symbols: pe_args.excluded_symbols.clone(),
            excluded_libraries: pe_args.excluded_libraries.clone(),
            exports: explicit_exports,
            large_address_aware: pe_args.large_address_aware,
            allow_multiple_definition,
            gc_sections,
            icf,
            ..Default::default()
        };
        if let Some(image_base) = image_base {
            opts.image_base = image_base;
        }
        // Conventional suffixes guarantee distinct final path components even on
        // case-insensitive Windows filesystems and through aliased parent paths.
        // Unusual names and alternate data streams retain serialized output.
        let conventional = |path: &std::path::Path, extensions: &[&str]| {
            path.file_name()
                .is_some_and(|name| !name.to_string_lossy().contains(':'))
                && path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    extensions
                        .iter()
                        .any(|allowed| e.eq_ignore_ascii_case(allowed))
                })
        };
        // Overlap wins on moderate images, but Chromium-sized images regressed
        // in native full-process trials. Keep their established late-write path.
        const MAX_PARALLEL_IMAGE_BYTES: usize = 256 * 1024 * 1024;
        let overlap_image = cfg!(windows)
            && rayon::current_num_threads() > 1
            && conventional(output, &["exe", "dll"])
            && pe_args
                .pdb
                .as_ref()
                .is_some_and(|path| conventional(path, &["pdb"]));
        let write_image = |image: &[u8]| {
            bald_output_io::write_fresh_file(
                output,
                image,
                output_transaction,
                bald_output_io::OutputMode::Regular,
            )
        };
        if input_context.cache_recorder().is_enabled() {
            for object in &objects {
                for section in &object.sections {
                    if bald_coff::is_codeview_type_section(object.section_name(section)) {
                        for path in bald_pe_pdb::type_server_search_paths(
                            object.section_data(section),
                            &object.name,
                            opts.type_server_dir.as_deref(),
                        )? {
                            if relink::is_file(input_context.cache_recorder(), &path) {
                                mmap_input(input_context, &path)?;
                                break;
                            }
                        }
                    }
                }
            }
        }
        let linked = if let Some(path) = &pe_args.pdb {
            let mut write_pdb = |size, populate: &mut dyn FnMut(&mut [u8]) -> Result<()>| {
                bald_output_io::write_pdb_artifact(path, size, output_transaction, populate)
                    .with_context(|| format!("cannot create PDB file {}", path.display()))
            };
            if overlap_image {
                link_with_outputs_timed(
                    &objects,
                    &imports,
                    &opts,
                    timer,
                    &mut write_pdb,
                    &write_image,
                    MAX_PARALLEL_IMAGE_BYTES,
                )?
            } else {
                link_with_pdb_output_timed(&objects, &imports, &opts, timer, &mut write_pdb)?
            }
        } else {
            link_with_pdb_timed(&objects, &imports, &opts, timer)?
        };
        timer.phase("pe-link");
        if let Some(path) = &pe_args.output_def {
            bald_output_io::write_artifact(
                path,
                &definition_file(&opts.dll_name, &linked.exports),
                output_transaction,
            )
            .with_context(|| format!("cannot create definition file {}", path.display()))?;
        }
        // CMake supplies /IMPLIB for executables too. Like link.exe/lld-link,
        // leave that path untouched when the executable has no exports.
        if let Some(path) = &pe_args.out_implib
            && (dll || !linked.exports.is_empty())
        {
            bald_output_io::write_artifact(
                path,
                &import_library(opts.machine, &opts.dll_name, &linked.exports)?,
                output_transaction,
            )
            .with_context(|| format!("cannot create import library {}", path.display()))?;
        }
        if !overlap_image || linked.image.len() > MAX_PARALLEL_IMAGE_BYTES {
            bald_output_io::write_file(
                output,
                &linked.image,
                output_transaction,
                bald_output_io::OutputMode::Regular,
            )?;
        }
        if let Some(bytes) = &linked.incremental {
            relink::save_patch(input_context, bytes);
        }
        timer.phase("pe-write");
        Ok(())
    };
    if let Some(workers) = post_workers.filter(|&workers| workers != rayon::current_num_threads()) {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?;
        bald_pool::install_one_shot(pool, finish)
    } else {
        finish()
    }
}
