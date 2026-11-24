use bald_archive_extract as archive_extract;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_UNDEFINED, SymbolId};
use rayon::prelude::*;
use std::borrow::Cow;
use std::sync::Arc;

pub mod auto_import;
pub mod names;
use names::ArchiveNames;

pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;

#[derive(Clone, Copy)]
pub struct ExportRoots<'a> {
    pub requests: &'a [bald_pe_export_request::ExportRequest],
    pub i386: bool,
    /// The lld-link driver, rather than a GNU-style (MinGW) one.
    pub msvc: bool,
    pub gnu: bool,
    pub auto_import: bool,
    /// lld-link's MinGW mode: `@N` alone decorates no name.
    pub mingw: bool,
    pub fixup: bool,
}

pub const COMPACT_INPUT_ARENA_MIN_FILES: usize = 64;
pub const COMPACT_INPUT_ARENA_BLOCK: usize = 512 * 1024;

/// The local symbol an `/EXPORT:` specification roots, or `None` for a
/// forwarder.
pub fn coff_local_export_target(value: &[u8]) -> Option<&[u8]> {
    match memchr::memchr2(b',', b'=', value) {
        Some(equal) if value[equal] == b'=' => {
            let rest = &value[equal + 1..];
            // A dot before the first comma makes a forwarder. Search both
            // at once instead of scanning the target again for its dot.
            match memchr::memchr2(b',', b'.', rest) {
                Some(at) if rest[at] == b'.' => None,
                Some(end) => (end != 0).then_some(&rest[..end]),
                None => (!rest.is_empty()).then_some(rest),
            }
        }
        Some(end) => (end != 0).then_some(&value[..end]),
        None => (!value.is_empty()).then_some(value),
    }
}

/// A structured DEF request's byte-exact native root, excluding forwarders.
pub fn explicit_local_export_target(request: &bald_pe_export_request::ExportRequest) -> Option<&[u8]> {
    (!request.forwarder).then_some(request.target.as_slice())
}

pub struct CachedArchive<'a> {
    pub members: Vec<(u64, coff_archive::Member<'a>)>,
    /// Stored member names, parallel to `members`.
    pub names: Vec<std::borrow::Cow<'a, str>>,
    /// A `/START-LIB` object: one member, at offset 0, named by its path.
    pub lazy_object: bool,
    /// The symbol index in first-linker-member order, and whether a sorted
    /// second linker member orders lld-link's walk by name instead.
    pub index: Vec<(&'a [u8], u64)>,
    pub sorted_index: bool,
}

impl<'a> CachedArchive<'a> {
    /// The member at `offset`.
    pub fn member(&self, offset: u64) -> Option<&coff_archive::Member<'a>> {
        let index = self.members.binary_search_by_key(&offset, |(at, _)| *at).ok()?;
        Some(&self.members[index].1)
    }
    /// A thin archive's member at `offset`: its file, beside `archive`, and
    /// the object name a link gives it.
    pub fn thin_member(&self, archive: &std::path::Path, offset: u64) -> Option<(std::path::PathBuf, String)> {
        let coff_archive::Member::Thin(name) = self.member(offset)? else {
            return None;
        };
        let path = archive.parent().unwrap_or_else(|| std::path::Path::new(".")).join(name);
        let object = format!("{}({})", bald_input_file_name::of_path(archive), bald_coff_archive::path_identity(&path));
        Some((path, object))
    }
}

impl CachedArchive<'_> {
    /// The name of the object member at header `offset`: `archive(member)`,
    /// which stays the same when the archive is rebuilt around it.
    pub fn object_name(&self, archive: &std::path::Path, offset: u64) -> String {
        if self.lazy_object {
            return bald_input_name::stable_input_name(&bald_input_file_name::of_path(archive)).into_owned();
        }
        let name = self
            .members
            .binary_search_by_key(&offset, |(offset, _)| *offset)
            .ok()
            .and_then(|index| self.names.get(index))
            .filter(|name| !name.is_empty());
        match name {
            Some(name) => format!("{}({name})", bald_input_file_name::of_path(archive)),
            None => format!("{}(member at {offset:#x})", bald_input_file_name::of_path(archive)),
        }
    }
}

#[derive(Clone, Default)]
pub struct ArchiveSymbols {
    pub defined: Vec<usize>,
    pub undefined: Vec<usize>,
    pub weak_indices: Vec<usize>,
    /// IDs of the `weak_indices` names, interned when first needed so
    /// default-library restarts keep the original interning order.
    pub weak_ids: std::sync::OnceLock<Vec<usize>>,
    /// Whether the object has `/ALTERNATENAME` directives.
    pub alternate_names: bool,
    /// Deferred LLD export directives, separate from ordinary references.
    pub exports: bool,
}

impl archive_extract::SymbolIds for ArchiveSymbols {
    fn additional_defined(&self) -> &[usize] {
        self.weak_ids.get().map_or(&[], Vec::as_slice)
    }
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
    pub archive_origins: rustc_hash::FxHashMap<std::path::PathBuf, u32>,
    pub scan_groups: rustc_hash::FxHashMap<usize, u32>,
    /// Parallel to GNU explicit exports: each DEF request's input slot.
    pub gnu_export_slots: Vec<usize>,
    /// GNU scan events indexed by object load order, retained across LTO.
    pub gnu_member_events: Vec<u64>,
    /// Validated identical native COFF bytes; distinct files retain their identities.
    pub same_bytes: rustc_hash::FxHashMap<usize, usize>,
    pub eager_imports: Vec<coff_archive::ShortImport>,
    /// LLD optional roots run after export and alternate-name closure.
    pub optional_roots: Vec<Vec<u8>>,
    /// GNU: names a script assigns (not PROVIDE), defined before any archive
    /// member is chosen, as ld's open_input_bfds folds the assignments.
    pub script_defined: Vec<Vec<u8>>,
    /// Optional requests activated while undefined are GC roots after selection.
    pub optional_gc_roots: std::collections::BTreeSet<Vec<u8>>,
    /// Committed before codegen: later generated definitions cannot unload them.
    pub retained_native_members: Vec<((usize, u64), ParsedCoff<'a>)>,
    pub names: ArchiveNames<'a>,
    pub indexed_inputs: usize,
    pub object_slots: Vec<usize>,
    pub bitcode_slots: Vec<usize>,
    pub definers: Vec<Option<(usize, u64)>>,
    /// Parallel to `definers`: the name's position in its definer's `index`.
    pub definer_ranks: Vec<u32>,
    pub archives: rustc_hash::FxHashMap<usize, CachedArchive<'a>>,
    pub symbols: SymbolCache<'a>,
    pub objects: rustc_hash::FxHashMap<(usize, u64), ParsedCoff<'a>>,
    pub missing_definers: rustc_hash::FxHashSet<usize>,
    /// A later library can introduce a decorated spelling not yet indexed.
    pub pending_export_mangles: bool,
    /// Optional directive targets demanded by the current extraction frontier.
    pub active_alias_targets: rustc_hash::FxHashSet<usize>,
    pub completed: Option<CompletedExtraction<'a>>,
    /// `--wrap`: each archive member's bytes with its references renamed,
    /// or `None` to keep them.
    pub rewrite_member: Option<&'a MemberRewrite<'a>>,
}

impl<'a> ExtractionCache<'a> {
    /// Restart resolution after adding synthetic inputs or replacing codegen.
    /// Retain input policy and members committed by codegen; rebuild indexes.
    pub fn reset(&mut self) {
        *self = Self {
            archive_origins: self.archive_origins.clone(),
            scan_groups: self.scan_groups.clone(),
            gnu_export_slots: self.gnu_export_slots.clone(),
            gnu_member_events: std::mem::take(&mut self.gnu_member_events),
            same_bytes: self.same_bytes.clone(),
            eager_imports: self.eager_imports.clone(),
            optional_roots: self.optional_roots.clone(),
            script_defined: self.script_defined.clone(),
            optional_gc_roots: std::mem::take(&mut self.optional_gc_roots),
            retained_native_members: std::mem::take(&mut self.retained_native_members),
            rewrite_member: self.rewrite_member,
            ..Self::default()
        };
    }
    pub fn reset_after_lto(
        &mut self,
        objects: &[ParsedCoff<'a>],
        imports: &[coff_archive::ShortImport],
        native: impl Fn(&[u8]) -> bool,
    ) {
        // Optional includes have already run against the selected IR symbols.
        // Codegen can satisfy their ordinary callers itself, so an archive's
        // original IR member need not be extracted again. Do not let replay
        // of the optional include pull a competing member in that restart.
        // Keep unresolved requests for default libraries discovered later.
        if !self.optional_roots.is_empty() {
            let mut pending: rustc_hash::FxHashSet<&[u8]> = self.optional_roots.iter().map(Vec::as_slice).collect();
            for object in objects.iter().filter(|object| !native(object.data)) {
                for symbol in &object.symbols {
                    if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != IMAGE_SYM_UNDEFINED || symbol.value != 0)
                    {
                        pending.remove(object.symbol_name(symbol));
                    }
                }
                if pending.is_empty() {
                    break;
                }
            }
            let unresolved: Vec<_> =
                self.optional_roots.iter().filter(|name| pending.contains(name.as_slice())).cloned().collect();
            self.optional_roots = unresolved;
        }
        // This join runs only after successful codegen. Speculative parses
        // never match an Arc in the extractor's actual ordered result.
        let selected: rustc_hash::FxHashSet<_> =
            objects.iter().filter(|o| native(o.data)).map(|o| Arc::as_ptr(o) as usize).collect();
        let locations: rustc_hash::FxHashMap<_, _> = self
            .objects
            .iter()
            .filter(|(loc, o)| loc.1 != u64::MAX && selected.contains(&(Arc::as_ptr(o) as usize)))
            .map(|(loc, o)| (Arc::as_ptr(o) as usize, *loc))
            .collect();
        self.retained_native_members = objects
            .iter()
            .filter_map(|o| locations.get(&(Arc::as_ptr(o) as usize)).map(|loc| (*loc, self.objects[loc].clone())))
            .collect();
        self.eager_imports = imports.to_vec();
        self.reset();
    }
}

pub type MemberRewrite<'a> = dyn Fn(&'a [u8]) -> Option<&'a [u8]> + Sync + 'a;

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
    cache: &mut SymbolCache<'a>,
    gnu: bool,
) -> Arc<ArchiveSymbols> {
    if let Some(symbols) = cache.summaries.get(&key) {
        return symbols.clone();
    }
    let symbols = match cache.planned.remove(&key) {
        // Names the plan already found keep their IDs; intern the rest in
        // order, exactly as planning at selection time would.
        Some(planned) => {
            let ids = (planned.plan.names.iter().zip(planned.hashes))
                .zip(planned.known)
                .map(|((name, hash), known)| known.unwrap_or_else(|| names.intern_hashed(name.clone(), hash)))
                .collect();
            planned.plan.into_symbols(ids)
        }
        None => {
            let plan = SymbolPlan::new(object, gnu);
            let ids = plan.names.iter().map(|name| names.intern_cow(name.clone())).collect();
            plan.into_symbols(ids)
        }
    };
    let symbols = Arc::new(symbols);
    cache.summaries.insert(key, symbols.clone());
    symbols
}

/// `cached_archive_symbols` for each object in order, interning every
/// uncached object's names in one parallel batch with the same IDs.
pub fn cached_archive_symbols_all<'a>(
    objects: &[(&coff::CoffObject<'a>, (usize, u64))],
    names: &mut ArchiveNames<'a>,
    cache: &mut SymbolCache<'a>,
    gnu: bool,
) -> Vec<Arc<ArchiveSymbols>> {
    let plans: Vec<Option<SymbolPlan<'a>>> = objects
        .par_iter()
        .map(|&(object, key)| {
            (!cache.summaries.contains_key(&key) && !cache.planned.contains_key(&key))
                .then(|| SymbolPlan::new(object, gnu))
        })
        .collect();
    let batch = plans.iter().flatten().flat_map(|plan| plan.names.iter().cloned()).collect();
    let mut ids = names.intern_all(batch).into_iter();
    for (plan, &(_, key)) in plans.into_iter().zip(objects) {
        if let Some(plan) = plan {
            let ids = ids.by_ref().take(plan.names.len()).collect();
            let symbols = Arc::new(plan.into_symbols(ids));
            cache.summaries.insert(key, symbols);
        }
    }
    objects.iter().map(|&(object, key)| cached_archive_symbols(object, key, names, cache, gnu)).collect()
}

/// Per-object symbol summaries, plus plans made ahead of selection.
#[derive(Default)]
pub struct SymbolCache<'a> {
    pub(crate) summaries: rustc_hash::FxHashMap<(usize, u64), Arc<ArchiveSymbols>>,
    pub planned: rustc_hash::FxHashMap<(usize, u64), PlannedSymbols<'a>>,
}

/// A member's plan with the IDs its names already had when it was made.
/// Names cannot lose IDs, so these stay valid when the member is selected.
pub struct PlannedSymbols<'a> {
    plan: SymbolPlan<'a>,
    hashes: Vec<u64>,
    known: Vec<Option<usize>>,
}
impl<'a> PlannedSymbols<'a> {
    pub fn new(object: &coff::CoffObject<'a>, names: &ArchiveNames<'a>, gnu: bool) -> Self {
        let plan = SymbolPlan::new(object, gnu);
        let hashes: Vec<u64> = plan.names.iter().map(|n| ArchiveNames::hash(n)).collect();
        let known = (plan.names.iter().zip(&hashes)).map(|(name, &hash)| names.lookup_hashed(name, hash)).collect();
        Self { plan, hashes, known }
    }
    /// Referenced names that already have IDs; only those can have definers.
    pub fn known_references(&self) -> impl Iterator<Item = usize> + '_ {
        (self.known.iter().zip(&self.plan.defined)).filter_map(|(&known, &defined)| known.filter(|_| !defined))
    }
}

/// The names a COFF object contributes to lazy archive extraction, in
/// interning order, collected without the shared name table.
struct SymbolPlan<'a> {
    names: Vec<Cow<'a, [u8]>>,
    defined: Vec<bool>,
    weak_indices: Vec<usize>,
    alternate_names: bool,
    exports: bool,
}

impl<'a> SymbolPlan<'a> {
    /// Translate a COFF object's symbol table into the format-neutral state
    /// used by lazy archive extraction. A common symbol is a definition for
    /// this purpose: it satisfies an unresolved reference unless a real
    /// definition is already present, and must not spuriously pull an archive
    /// member.
    fn new(o: &coff::CoffObject<'a>, gnu: bool) -> Self {
        let mut plan = Self {
            names: Vec::new(),
            defined: Vec::new(),
            weak_indices: Vec::new(),
            alternate_names: o.directive_values(b"alternatename").next().is_some(),
            exports: !gnu && o.export_directives(false).next().is_some(),
        };
        let mut push = |name: Cow<'a, [u8]>, defined: bool| {
            plan.names.push(name);
            plan.defined.push(defined);
        };
        for (index, s) in o.symbols.iter().enumerate() {
            let id = SymbolId::from_usize_unchecked(index);
            if s.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                // A weak external is an alias record, not an ordinary
                // definition. Once its member is selected, its auxiliary
                // target becomes a reachability root (LLVM-MinGW UCRT import
                // libraries rely on this to pull the underlying short-import
                // member).
                if let Some(fallback) = o.weak_fallback_index(id) {
                    // Retain indices, not new name IDs: default-library
                    // restarts must preserve the original interning and
                    // alias-root order.
                    plan.weak_indices.push(index);
                    if o.symbols.get(fallback.index()).is_some() {
                        push(Cow::Borrowed(o.symbol_name_at(fallback)), false);
                    }
                }
                continue;
            }
            if s.section_number > 0 || s.section_number == IMAGE_SYM_ABSOLUTE || s.common_size().is_some() {
                push(Cow::Borrowed(o.symbol_name_at(id)), true);
            } else if s.section_number == IMAGE_SYM_UNDEFINED {
                push(Cow::Borrowed(o.symbol_name_at(id)), false);
            }
        }
        // `/INCLUDE:name` in `.drectve` is an artificial undefined reference.
        // Its main purpose is to pull registration/metadata objects that no
        // code relocation names. Directives in a newly extracted member
        // participate in the same fixpoint, so forced references can be
        // transitive.
        for name in o.directive_values(b"include").filter(|name| !name.is_empty()) {
            push(Cow::Owned(name.to_vec()), false);
        }
        if !gnu {
            for name in o.directive_values(b"entry").filter(|name| !name.is_empty()) {
                let name = if o.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 && !name.starts_with(b"?") {
                    [b"_".as_slice(), name].concat()
                } else {
                    name.to_vec()
                };
                push(Cow::Owned(name), false);
            }
        }
        // A local `/EXPORT:public=target` is also a reachability root. This
        // is observable when `target` lives only in a static library:
        // link.exe/LLD extract that member even though no relocation
        // references it. Forwarded exports deliberately do not create a local
        // undefined reference.
        // GNU processes .drectve exports after archive extraction.
        if gnu {
            for name in o.export_directives(true).filter_map(coff_local_export_target) {
                push(Cow::Owned(name.to_vec()), false);
            }
        }
        plan
    }

    fn into_symbols(self, ids: Vec<usize>) -> ArchiveSymbols {
        let mut symbols = ArchiveSymbols {
            weak_indices: self.weak_indices,
            alternate_names: self.alternate_names,
            exports: self.exports,
            ..Default::default()
        };
        for (id, defined) in ids.into_iter().zip(self.defined) {
            if defined {
                symbols.defined.push(id);
            } else {
                symbols.undefined.push(id);
            }
        }
        symbols
    }
}

#[cfg(test)]
fn coff_archive_symbols<'a>(o: &coff::CoffObject<'a>, names: &mut ArchiveNames<'a>) -> ArchiveSymbols {
    cached_archive_symbols(o, (0, 0), names, &mut SymbolCache::default(), false).as_ref().clone()
}
#[cfg(test)]
mod tests {
    use super::*;
    use bald_llvm_lto_types::ModuleMetadata;
    use bald_pe_driver_lto::lto::{summary, summary_for_linker};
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
        let entry = names.shards.iter().flat_map(|shard| shard.iter()).find(|entry| entry.id == id).unwrap();
        assert!(matches!(entry.name, std::borrow::Cow::Borrowed(_)));
        assert_eq!(entry.name.as_ptr(), borrowed.as_ptr());
        assert_eq!(names.symbol_count(), 1025);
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
        let bytes = summary(0x8664, &metadata).unwrap();
        let lld_bytes = summary_for_linker(0x8664, &metadata, true).unwrap();
        let object = coff::CoffObject::parse("summary", &bytes).unwrap();
        let mut names = ArchiveNames::default();
        let symbols = coff_archive_symbols(&object, &mut names);
        for name in [b"ordinary_definition".as_slice(), b"common", b"weak_definition"] {
            assert!(symbols.defined.contains(&names.lookup(name).unwrap()));
        }
        for name in [b"undefined".as_slice(), b"root"] {
            assert!(symbols.undefined.contains(&names.lookup(name).unwrap()));
        }
        assert!(names.lookup(b"weak_undefined").is_none(), "GNU weak IR references do not demand archive extraction");
        assert!(names.lookup(b"internal").is_none());
        assert_eq!(object.directive_values(b"defaultlib").next().unwrap(), b"runtime");
        let object = coff::CoffObject::parse("lld-summary", &lld_bytes).unwrap();
        let symbols = coff_archive_symbols(&object, &mut names);
        assert!(
            symbols.undefined.contains(&names.lookup(b"weak_undefined").unwrap()),
            "LLD weak IR references pull archives"
        );
    }

    #[test]
    fn directive_exports_wait_while_include_remains_ordinary_demand() {
        let metadata = ModuleMetadata {
            adapter_symbols_ordered: false,
            triple: b"x86_64-pc-windows-msvc".to_vec(),
            linker_options: b" /EXPORT:visible=late /INCLUDE:root".to_vec(),
            symbols: Vec::new(),
        };
        let bytes = summary(0x8664, &metadata).unwrap();
        let object = coff::CoffObject::parse("directives.obj", &bytes).unwrap();
        let mut names = ArchiveNames::default();
        let symbols = coff_archive_symbols(&object, &mut names);
        assert!(symbols.exports);
        assert_eq!(symbols.undefined, [names.lookup(b"root").unwrap()]);
        assert!(names.lookup(b"late").is_none(), "an export is not ordinary archive demand");
    }

    #[test]
    fn codegen_restart_does_not_replay_optional_includes_satisfied_by_selected_ir() {
        let metadata = ModuleMetadata {
            adapter_symbols_ordered: false,
            triple: b"x86_64-pc-windows-msvc".to_vec(),
            linker_options: Vec::new(),
            symbols: vec![
                (b"plugin_name".to_vec(), 0x1900),
                (b"weak_plugin".to_vec(), 0x1b00),
                (b"common_plugin".to_vec(), 0x1a00),
                (b"future_plugin".to_vec(), 0x400),
            ],
        };
        let bytes = summary(0x8664, &metadata).unwrap();
        let object = Arc::new(coff::CoffObject::parse("selected-bitcode.obj", &bytes).unwrap());
        let mut cache = ExtractionCache {
            optional_roots: ["plugin_name", "weak_plugin", "common_plugin", "future_plugin", "absent_plugin"]
                .into_iter()
                .map(|name| name.as_bytes().to_vec())
                .collect(),
            ..Default::default()
        };
        cache.reset_after_lto(&[object], &[], |_| false);
        assert_eq!(cache.optional_roots, [b"future_plugin".to_vec(), b"absent_plugin".to_vec()]);
        cache.reset();
        assert_eq!(cache.optional_roots, [b"future_plugin".to_vec(), b"absent_plugin".to_vec()]);
    }
}
