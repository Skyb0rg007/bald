//! Mach-O path resolution, input loading, LTO, and archive extraction.

use anyhow::{Context, Result};
use bald_archive_extract as archive_extract;
use bald_args_common::{Input, InputKind};
use bald_args_macho::MachoArgs;
use bald_input_archive as archive;
use bald_input_load::{InputContext, mmap_input, mmap_input_meta};
use bald_input_storage::par_collect_ok;
use bald_macho as macho;
use bald_macho_fat::{fat_slice, is_fat};
use bald_macho_input as macho_input;
use bald_macho_names::{NameId, NameTable, diagnostic_symbol};
use rayon::prelude::*;
use std::hash::{Hash, Hasher};

/// Reuse a name's hash across the extraction table, sets and worklist while
/// retaining byte equality, including on hash collisions.
#[derive(Clone, Copy, Eq)]
struct ArchiveName<'a> {
    bytes: &'a [u8],
    hash: u64,
}

impl<'a> ArchiveName<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            hash: bald_name_table::hash_bytes(bytes),
        }
    }
}

impl PartialEq for ArchiveName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Hash for ArchiveName<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

use bald_macho_driver_paths::{default_lto_library, find_framework, find_lib};

/// Pull the archive members a link actually needs, and only those.
///
/// Classic lazy extraction: seed the wanted set with the undefined externals
/// of the explicitly-listed objects, pull any member that defines one of them,
/// and repeat with that member's own undefined externals until nothing new is
/// wanted. Because it iterates to a fixpoint rather than making one ordered
/// pass, members that reference each other in either direction resolve without
/// the caller having to order the archives (GNU's `--start-group`).
///
/// A member is only consulted for symbols still undefined after the real
/// objects, so an archive that happens to also define something a dylib
/// exports does not get dragged in by that alone.
fn macho_archive_symbols<'a>(
    o: &'a macho_input::MachoObject<'_>,
) -> bald_archive_providers::Symbols<ArchiveName<'a>> {
    let mut symbols = bald_archive_providers::Symbols::default();
    for s in &o.symbols {
        if s.is_stab() || !s.is_ext() {
            continue;
        }
        if s.is_defined_sect() || s.is_common() {
            let (bytes, hash) = o.sym_name_hashed(s);
            symbols.defined.push(ArchiveName { bytes, hash });
        } else if s.is_undef() {
            let (bytes, hash) = o.sym_name_hashed(s);
            symbols.undefined.push(ArchiveName { bytes, hash });
        }
    }
    symbols
}

fn extract_archive_members<'link>(
    objects: &mut Vec<macho_input::MachoObject<'link>>,
    members: Vec<ArchiveMember<'link>>,
    why_load: bool,
    demangle: bool,
    link_roots: &[&[u8]],
) -> Result<Vec<ArchiveMember<'link>>> {
    if members.is_empty() {
        return Ok(members);
    }
    let pulled = {
        // Every name below is a view into an input mapping retained for the
        // link. Archive selection only needs the views for this scope, so do
        // not allocate an owned byte vector for every symbol table entry.
        // symbol -> index of the first member defining it. A common symbol
        // counts: it satisfies a reference just as a section definition does.
        let mut defines: rustc_hash::FxHashMap<ArchiveName<'_>, usize> = Default::default();
        for (i, m) in members.iter().enumerate() {
            m.for_each_definition(|name| {
                defines.entry(name).or_insert(i);
            });
        }

        let mut eager = bald_archive_providers::Symbols::default();
        eager
            .undefined
            .extend(link_roots.iter().copied().map(ArchiveName::new));
        for o in objects.iter() {
            let symbols = macho_archive_symbols(o);
            eager.defined.extend(symbols.defined);
            eager.undefined.extend(symbols.undefined);
        }

        let defined = eager.defined.into_iter().collect();
        archive_extract::extract(defined, eager.undefined, &defines, |i, reason| {
            if why_load {
                println!(
                    "'{}' caused load of {}",
                    diagnostic_symbol(reason.bytes, demangle),
                    members[i].name()
                );
            }
            Ok(members[i].symbols())
        })?
    };
    // Materialize selected members in parallel, retaining archive order.
    let mut selected = Vec::new();
    let mut remaining = Vec::new();
    for (i, member) in members.into_iter().enumerate() {
        if pulled.contains(&i) {
            selected.push(member);
        } else {
            remaining.push(member);
        }
    }
    if selected
        .iter()
        .all(|member| matches!(member, ArchiveMember::Parsed(_)))
    {
        for member in selected {
            objects.push(member.materialize()?);
        }
    } else {
        objects.extend(par_collect_ok(
            selected.into_par_iter().map(ArchiveMember::materialize),
        )?);
    }
    Ok(remaining)
}

enum ArchiveMember<'link> {
    Lazy {
        name: String,
        data: &'link [u8],
        symbols: bald_macho_input::archive::ArchiveSymbols<'link>,
    },
    Parsed(macho_input::MachoObject<'link>),
}

impl<'link> ArchiveMember<'link> {
    fn scan(name: String, data: &'link [u8]) -> Result<Self> {
        match bald_macho_input::archive::scan_archive_symbols(&name, data)
            .map_err(bald_error::Error::into_anyhow)?
        {
            Some(symbols) => Ok(Self::Lazy {
                name,
                data,
                symbols,
            }),
            None => Ok(Self::Parsed(
                macho_input::parse_bytes(name, data).map_err(bald_error::Error::into_anyhow)?,
            )),
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Lazy { name, .. } => name,
            Self::Parsed(object) => &object.name,
        }
    }

    fn symbols(&self) -> bald_archive_providers::Symbols<ArchiveName<'_>> {
        match self {
            Self::Lazy { symbols, .. } => bald_archive_providers::Symbols {
                defined: symbols
                    .defined
                    .iter()
                    .copied()
                    .map(ArchiveName::new)
                    .collect(),
                undefined: symbols
                    .undefined
                    .iter()
                    .copied()
                    .map(ArchiveName::new)
                    .collect(),
            },
            Self::Parsed(object) => macho_archive_symbols(object),
        }
    }

    fn for_each_definition<'a>(&'a self, mut visit: impl FnMut(ArchiveName<'a>)) {
        match self {
            Self::Lazy { symbols, .. } => symbols
                .defined
                .iter()
                .for_each(|name| visit(ArchiveName::new(name))),
            Self::Parsed(object) => {
                for symbol in &object.symbols {
                    if !symbol.is_stab()
                        && symbol.is_ext()
                        && (symbol.is_defined_sect() || symbol.is_common())
                    {
                        let (bytes, hash) = object.sym_name_hashed(symbol);
                        visit(ArchiveName { bytes, hash });
                    }
                }
            }
        }
    }

    fn linker_options(&self) -> &[Vec<String>] {
        match self {
            Self::Lazy { .. } => &[],
            Self::Parsed(object) => &object.linker_options,
        }
    }

    fn materialize(self) -> Result<macho_input::MachoObject<'link>> {
        match self {
            Self::Lazy { name, data, .. } => {
                macho_input::parse_bytes(name, data).map_err(bald_error::Error::into_anyhow)
            }
            Self::Parsed(object) => Ok(object),
        }
    }
}

pub struct LoadRequest<'view, 'arg> {
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
    pub entry: &'view str,
    pub shared: bool,
    pub relocatable: bool,
    pub init: Option<&'view str>,
    pub trace: bool,
    pub why_load: bool,
    pub llvm_options: &'view [String],
    pub options: &'view MachoArgs,
}

#[derive(Clone, Copy)]
pub enum DylibKind {
    Binary,
    Tbd,
}

pub struct LoadedInputs<'link> {
    pub paths: Vec<std::path::PathBuf>,
    pub duplicate_archives: Vec<std::path::PathBuf>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylib_paths: Vec<(std::path::PathBuf, DylibKind, bool, &'link [u8])>,
    pub target_cputype: i32,
    pub explicit_dylibs: usize,
    pub lto_objects: Vec<(std::path::PathBuf, &'link [u8])>,
}
enum LoadedInput<'link> {
    Object(macho_input::MachoObject<'link>),
    Dylib(std::path::PathBuf, DylibKind, bool, &'link [u8]),
    Archive(Vec<ArchiveMember<'link>>),
    WholeArchive(Vec<macho_input::MachoObject<'link>>),
    ObjcArchive(
        Vec<macho_input::MachoObject<'link>>,
        Vec<macho_input::MachoObject<'link>>,
    ),
    Bitcode(&'link [u8]),
    ArchiveBitcode(
        Vec<macho_input::MachoObject<'link>>,
        Vec<(String, &'link [u8])>,
        bool,
    ),
}

#[derive(Default)]
struct LoadedState<'link> {
    objects: Vec<macho_input::MachoObject<'link>>,
    dylibs: Vec<(std::path::PathBuf, DylibKind, bool, &'link [u8])>,
    archive_members: Vec<ArchiveMember<'link>>,
    bitcode: Vec<bald_llvm_lto::native::NativeInput<'link>>,
    lto_objects: Vec<(std::path::PathBuf, &'link [u8])>,
    bitcode_members: Vec<(String, bald_llvm_lto::native::NativeInput<'link>)>,
}

pub fn load<'link>(
    input_context: &InputContext<'link>,
    request: LoadRequest<'_, '_>,
    phase: &mut dyn FnMut(&str),
) -> Result<LoadedInputs<'link>> {
    let paths = resolve_input_paths(input_context, &request)?;
    let target_cputype = macho_target_cputype(request.options.arch.as_deref(), &paths);
    let loaded = load_resolved_inputs(
        input_context,
        &paths,
        target_cputype,
        request.options.objc_load,
    )?;
    let mut duplicate_archives = Vec::new();
    if request.options.warn_duplicate_libraries {
        let mut seen = rustc_hash::FxHashSet::default();
        let mut warned = rustc_hash::FxHashSet::default();
        for ((path, _, _), input) in paths.iter().zip(&loaded) {
            if matches!(
                input,
                LoadedInput::Object(_) | LoadedInput::Bitcode(_) | LoadedInput::Dylib(..)
            ) {
                continue;
            }
            let identity = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            if !seen.insert(identity.clone()) && warned.insert(identity) {
                duplicate_archives.push(path.clone());
            }
        }
    }
    let mut state = partition_loaded_inputs(loaded);
    let explicit_dylibs = state.dylibs.len();

    add_autolinked_dylibs(input_context, &mut state, &request)?;
    phase("parse");
    let entry_root = (!(request.shared || request.options.bundle || request.relocatable))
        .then(|| format!("_{}", request.entry));
    let roots = archive_link_roots(
        entry_root.as_deref(),
        request.entry,
        request.init,
        &request.options.aliases,
    );
    run_lto(input_context, &mut state, &request, &roots, phase)?;
    extract_archive_members(
        &mut state.objects,
        state.archive_members,
        request.why_load,
        request.options.demangle,
        &roots,
    )?;
    phase("extract");

    if request.trace {
        trace_loaded_inputs(&state.objects, &state.dylibs);
    }

    Ok(LoadedInputs {
        paths: paths.into_iter().map(|(path, _, _)| path).collect(),
        duplicate_archives,
        objects: state.objects,
        dylib_paths: state.dylibs,
        target_cputype,
        explicit_dylibs,
        lto_objects: state.lto_objects,
    })
}

fn resolve_input_paths(
    input_context: &InputContext<'_>,
    request: &LoadRequest<'_, '_>,
) -> Result<Vec<(std::path::PathBuf, bool, bool)>> {
    let mut paths = Vec::with_capacity(request.inputs.len());
    for input in request.inputs {
        let path = match &input.kind {
            InputKind::File(path) => std::path::PathBuf::from(path.as_ref()),
            InputKind::Lib(name) => find_lib(
                input_context,
                name,
                request.lib_dirs,
                &request.options.syslibroot,
            )
            .ok_or_else(|| anyhow::anyhow!("library -l{name} not found"))?,
            InputKind::Framework(name) => find_framework(
                input_context,
                name,
                &request.options.framework_dirs,
                &request.options.syslibroot,
            )
            .ok_or_else(|| anyhow::anyhow!("framework {name} not found"))?,
        };
        paths.push((path, input.whole_archive, input.weak));
    }
    Ok(paths)
}

fn load_resolved_inputs<'link>(
    input_context: &InputContext<'link>,
    paths: &[(std::path::PathBuf, bool, bool)],
    target_cputype: i32,
    objc_load: bool,
) -> Result<Vec<LoadedInput<'link>>> {
    // Collection remains ordered: first definition wins and section layout
    // follows command-line order even though parsing happens in parallel.
    par_collect_ok(paths.par_iter().map(|(path, whole, weak)| {
        load_resolved_input(
            input_context,
            path,
            *whole,
            *weak,
            target_cputype,
            objc_load,
        )
    }))
}

fn load_resolved_input<'link>(
    input_context: &InputContext<'link>,
    path: &std::path::Path,
    whole_archive: bool,
    weak: bool,
    target_cputype: i32,
    objc_load: bool,
) -> Result<LoadedInput<'link>> {
    let data = mmap_input_meta(input_context, path)?.0;
    let data = if is_fat(data) {
        fat_slice(&path.display().to_string(), data, target_cputype)?
    } else {
        data
    };

    if bald_llvm_lto::is_bitcode(data) {
        return Ok(LoadedInput::Bitcode(data));
    }
    if bald_macho_dylib::is_tbd(data) {
        return Ok(LoadedInput::Dylib(
            path.to_path_buf(),
            DylibKind::Tbd,
            weak,
            data,
        ));
    }
    if bald_macho_read::filetype(data) == macho::MH_DYLIB {
        return Ok(LoadedInput::Dylib(
            path.to_path_buf(),
            DylibKind::Binary,
            weak,
            data,
        ));
    }
    if data.starts_with(bald_ar::ARCHIVE_MAGIC) || data.starts_with(bald_ar::THIN_MAGIC) {
        return load_archive(input_context, path, data, whole_archive, objc_load);
    }

    Ok(LoadedInput::Object(
        macho_input::parse_bytes(path.display().to_string(), data)
            .map_err(bald_error::Error::into_anyhow)?,
    ))
}

fn load_archive<'link>(
    input_context: &InputContext<'link>,
    path: &std::path::Path,
    data: &'link [u8],
    whole_archive: bool,
    objc_load: bool,
) -> Result<LoadedInput<'link>> {
    let thin = data.starts_with(bald_ar::THIN_MAGIC);
    let name = input_context
        .storage()
        .retain(path.display().to_string())
        .as_str();
    let members = archive::parse_archive(input_context, name, data, thin)?;
    let (bitcode, macho): (Vec<_>, Vec<_>) = members
        .into_iter()
        .partition(|member| bald_llvm_lto::is_bitcode(member.data));
    let bitcode: Vec<(String, &'link [u8])> = bitcode
        .into_iter()
        .map(|member| (member.name.to_string(), member.data))
        .collect();
    if bitcode.is_empty()
        && !whole_archive
        && !objc_load
        && bald_performance_policy::macho::PRODUCTION.lazy_archive_symbols(macho.len())
    {
        return Ok(LoadedInput::Archive(par_collect_ok(
            macho
                .into_par_iter()
                .map(|member| ArchiveMember::scan(member.name.to_string(), member.data)),
        )?));
    }
    let parsed = par_collect_ok(macho.into_par_iter().map(|member| {
        macho_input::parse_bytes(member.name.to_string(), member.data)
            .map_err(bald_error::Error::into_anyhow)
    }))?;

    if !bitcode.is_empty() {
        return Ok(LoadedInput::ArchiveBitcode(parsed, bitcode, whole_archive));
    }
    if whole_archive {
        return Ok(LoadedInput::WholeArchive(parsed));
    }
    if objc_load {
        let (objc, rest) = parsed.into_iter().partition(|object| {
            object.sections.iter().any(|section| {
                section.sectname.starts_with("__objc_") || section.sectname == "__cfstring"
            })
        });
        return Ok(LoadedInput::ObjcArchive(objc, rest));
    }
    Ok(LoadedInput::Archive(
        parsed.into_iter().map(ArchiveMember::Parsed).collect(),
    ))
}

fn partition_loaded_inputs<'link>(loaded: Vec<LoadedInput<'link>>) -> LoadedState<'link> {
    let mut state = LoadedState {
        objects: Vec::with_capacity(loaded.len()),
        ..LoadedState::default()
    };
    for input in loaded {
        match input {
            LoadedInput::Object(object) => state.objects.push(object),
            LoadedInput::Dylib(path, kind, weak, data) => {
                state.dylibs.push((path, kind, weak, data));
            }
            LoadedInput::Bitcode(data) => state
                .bitcode
                .push(bald_llvm_lto::native::NativeInput::new(data)),
            LoadedInput::ArchiveBitcode(members, bitcode, whole) => {
                state
                    .archive_members
                    .extend(members.into_iter().map(ArchiveMember::Parsed));
                if whole {
                    state.bitcode.extend(
                        bitcode
                            .into_iter()
                            .map(|(_, data)| bald_llvm_lto::native::NativeInput::new(data)),
                    );
                } else {
                    state.bitcode_members.extend(
                        bitcode.into_iter().map(|(name, data)| {
                            (name, bald_llvm_lto::native::NativeInput::new(data))
                        }),
                    );
                }
            }
            LoadedInput::Archive(members) => state.archive_members.extend(members),
            LoadedInput::WholeArchive(members) => state.objects.extend(members),
            LoadedInput::ObjcArchive(objc, rest) => {
                state.objects.extend(objc);
                state
                    .archive_members
                    .extend(rest.into_iter().map(ArchiveMember::Parsed));
            }
        }
    }
    state
}

fn add_autolinked_dylibs<'link>(
    input_context: &InputContext<'link>,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
) -> Result<()> {
    let mut seen: rustc_hash::FxHashSet<String> = state
        .dylibs
        .iter()
        .map(|(path, _, _, _)| path.display().to_string())
        .collect();
    let wanted: Vec<Vec<String>> = state
        .objects
        .iter()
        .map(|object| object.linker_options.as_slice())
        .chain(
            state
                .archive_members
                .iter()
                .map(ArchiveMember::linker_options),
        )
        .flat_map(|options| options.iter().cloned())
        .collect();

    for option in wanted {
        let resolved = match option.split_first() {
            Some((flag, rest)) if flag == "-framework" => rest.first().and_then(|name| {
                find_framework(
                    input_context,
                    name,
                    &request.options.framework_dirs,
                    &request.options.syslibroot,
                )
            }),
            Some((flag, _)) if flag.starts_with("-l") => find_lib(
                input_context,
                &flag[2..],
                request.lib_dirs,
                &request.options.syslibroot,
            ),
            _ => None,
        };
        let Some(path) = resolved else {
            continue;
        };
        if !seen.insert(path.display().to_string()) {
            continue;
        }
        let data = mmap_input(input_context, &path)?;
        let kind = if bald_macho_dylib::is_tbd(data) {
            DylibKind::Tbd
        } else {
            DylibKind::Binary
        };
        state.dylibs.push((path, kind, false, data));
    }
    Ok(())
}

fn run_lto<'link>(
    input_context: &InputContext<'link>,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
    roots: &[&[u8]],
    phase: &mut dyn FnMut(&str),
) -> Result<()> {
    if state.bitcode.is_empty() && state.bitcode_members.is_empty() {
        return Ok(());
    }
    let library = request
        .options
        .lto_library
        .clone()
        .or_else(default_lto_library)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "this link has LLVM bitcode inputs but no LTO library; pass -lto_library"
            )
        })?;
    mmap_input(input_context, &library)?;
    let lto = bald_llvm_lto::Session::open_with_options(&library, request.llvm_options)?;
    mmap_input(input_context, lto.runtime().image())?;

    loop {
        select_bitcode_archive_members(state, roots, &lto)?;
        let native_count = state.objects.len();
        if state.bitcode.is_empty() {
            state.archive_members = extract_archive_members(
                &mut state.objects,
                std::mem::take(&mut state.archive_members),
                request.why_load,
                request.options.demangle,
                roots,
            )?;
            if state.objects.len() == native_count {
                return Ok(());
            }
            continue;
        }
        let bitcode_count = state.bitcode.len();
        let options = bald_llvm_lto_types::CompileOptions {
            threads: rayon::current_num_threads(),
            cache_dir: request.options.lto_cache.as_deref(),
            backend: request.llvm_options,
        };
        let bitcode: Vec<_> = state.bitcode.iter().collect();
        let mut compilation = lto.native_link(&bitcode, options);
        let worker = compilation.adapter(request.options.lto_adapter.as_deref(), |path| {
            bald_input_load::record_file_probe(input_context, path)
        })?;
        let objects = {
            let mut native = std::collections::BTreeSet::new();
            for object in &state.objects {
                for symbol in &object.symbols {
                    if !symbol.is_stab()
                        && symbol.is_ext()
                        && (!symbol.is_undef() || symbol.is_common())
                    {
                        native.insert(std::str::from_utf8(object.sym_name(symbol))?.to_owned());
                    }
                }
            }
            let preserve = lto_preserve_set(state, request, roots, &lto)?;
            let visible = preserve
                .iter()
                .map(|name| Ok(std::str::from_utf8(name)?.to_owned()))
                .collect::<Result<Vec<_>>>()?;
            let visible_names: rustc_hash::FxHashSet<_> =
                visible.iter().map(String::as_bytes).collect();
            let mut interposable = Vec::new();
            for module in &state.bitcode {
                for (name, flags) in &module.metadata(&lto)?.symbols {
                    if (request.options.flat_namespace || matches!(flags & 0x700, 0x200 | 0x300))
                        && !matches!(flags & 0x3800, 0x800 | 0x1000)
                        && visible_names.contains(name.as_slice())
                    {
                        interposable.push(std::str::from_utf8(name)?.to_owned());
                    }
                }
            }
            compilation.compile_adapter(
                &worker,
                bald_llvm_lto_types::NativeSymbols {
                    definitions: &native.into_iter().collect::<Vec<_>>(),
                    visible: &visible,
                    interposable: &interposable,
                },
                true,
            )?
        };
        let multiple = objects.len() > 1;
        for (i, object) in objects.into_iter().enumerate() {
            let generated = input_context.storage().retain(object).as_slice();
            let path = request.options.object_path_lto.as_ref().map(|path| {
                if multiple || path.is_dir() {
                    path.join(format!("{i}.o"))
                } else {
                    path.clone()
                }
            });
            let name = path
                .as_ref()
                .map_or_else(|| format!("<lto:{i}>"), |p| p.display().to_string());
            if let Some(path) = path {
                state.lto_objects.push((path, generated));
            }
            state.objects.push(
                macho_input::parse_bytes(name, generated)
                    .map_err(bald_error::Error::into_anyhow)?,
            );
        }
        let generated_end = state.objects.len();
        state.archive_members = extract_archive_members(
            &mut state.objects,
            std::mem::take(&mut state.archive_members),
            request.why_load,
            request.options.demangle,
            roots,
        )?;
        select_bitcode_archive_members(state, roots, &lto)?;
        if state.objects.len() == generated_end && state.bitcode.len() == bitcode_count {
            break;
        }
        // Newly selected native references/definitions must participate in
        // optimization. Keep those inputs, replace only the generated objects.
        state.objects.drain(native_count..generated_end);
        state.lto_objects.clear();
    }
    phase("lto");
    Ok(())
}

fn select_bitcode_archive_members(
    state: &mut LoadedState<'_>,
    roots: &[&[u8]],
    lto: &bald_llvm_lto::Session,
) -> Result<()> {
    if state.bitcode_members.is_empty() {
        return Ok(());
    }
    let mut names = NameTable::default();
    let mut live =
        bald_archive_providers::SymbolState::from_definitions(rustc_hash::FxHashSet::default());
    for object in &state.objects {
        for symbol in &object.symbols {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let name = intern_lto_name(&mut names, object.sym_name(symbol))?;
            if !symbol.is_undef() || symbol.is_common() {
                live.define(name);
            } else {
                live.reference(name);
            }
        }
    }
    for root in roots {
        live.reference(intern_lto_name(&mut names, root)?);
    }
    for module in &state.bitcode {
        let mut capacity_exceeded = false;
        module.visit_symbols(lto, |kind, name| {
            if let Some(name) = names.try_intern(name) {
                match kind {
                    bald_llvm_lto::ModuleSymbolKind::Defined => live.define(name),
                    bald_llvm_lto::ModuleSymbolKind::Undefined => {
                        live.reference(name);
                    }
                }
            } else {
                capacity_exceeded = true;
            }
        })?;
        if capacity_exceeded {
            anyhow::bail!("Mach-O LTO symbol-name count exceeds u32");
        }
    }

    let symbols: Vec<LtoModuleSymbols> = state
        .bitcode_members
        .iter()
        .map(|(_, module)| intern_lto_module_symbols(&mut names, lto, module))
        .collect::<Result<_>>()?;
    let mut selected = vec![false; state.bitcode_members.len()];
    loop {
        let mut progress = false;
        for (index, symbols) in symbols.iter().enumerate() {
            if selected[index]
                || !symbols
                    .defined
                    .iter()
                    .any(|name| live.references().contains(name) && !live.is_defined(name))
            {
                continue;
            }
            selected[index] = true;
            progress = true;
            live.add_definitions(symbols.defined.iter().copied());
            for &name in &symbols.undefined {
                live.reference(name);
            }
        }
        if !progress {
            break;
        }
    }
    for ((name, input), selected) in std::mem::take(&mut state.bitcode_members)
        .into_iter()
        .zip(selected)
    {
        if selected {
            state.bitcode.push(input);
        } else {
            state.bitcode_members.push((name, input));
        }
    }
    Ok(())
}

struct LtoPreserveSet {
    names: NameTable,
    ids: Vec<NameId>,
}

impl LtoPreserveSet {
    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.ids.iter().map(|&id| self.names.get(id))
    }
}

#[derive(Default)]
struct LtoModuleSymbols {
    defined: Vec<NameId>,
    undefined: Vec<NameId>,
}

fn intern_lto_module_symbols(
    names: &mut NameTable,
    lto: &bald_llvm_lto::Session,
    module: &bald_llvm_lto::native::NativeInput<'_>,
) -> Result<LtoModuleSymbols> {
    let mut symbols = LtoModuleSymbols::default();
    let mut capacity_exceeded = false;
    module.visit_symbols(lto, |kind, name| {
        let Some(name) = names.try_intern(name) else {
            capacity_exceeded = true;
            return;
        };
        match kind {
            bald_llvm_lto::ModuleSymbolKind::Defined => symbols.defined.push(name),
            bald_llvm_lto::ModuleSymbolKind::Undefined => symbols.undefined.push(name),
        }
    })?;
    if capacity_exceeded {
        anyhow::bail!("Mach-O LTO symbol-name count exceeds u32");
    }
    Ok(symbols)
}

#[inline]
fn intern_lto_name(names: &mut NameTable, name: &[u8]) -> Result<NameId> {
    names
        .try_intern(name)
        .context("Mach-O LTO symbol-name count exceeds u32")
}

fn lto_preserve_set(
    state: &LoadedState<'_>,
    request: &LoadRequest<'_, '_>,
    roots: &[&[u8]],
    lto: &bald_llvm_lto::Session,
) -> Result<LtoPreserveSet> {
    let mut names = NameTable::default();
    let mut preserve = Vec::new();
    for object in &state.objects {
        for symbol in &object.symbols {
            if !symbol.is_stab() && symbol.is_ext() && symbol.is_undef() {
                preserve.push(intern_lto_name(&mut names, object.sym_name(symbol))?);
            }
        }
    }
    for &root in roots {
        preserve.push(intern_lto_name(&mut names, root)?);
    }
    for module in &state.bitcode {
        for (name, flags) in &module.metadata(lto)?.symbols {
            if matches!(flags & 0x700, 0x400 | 0x500) {
                continue;
            }
            let exported = request
                .options
                .exported_symbols
                .as_ref()
                .map_or(request.shared || request.options.bundle, |patterns| {
                    bald_macho_core::matches_symbol_pattern(name, patterns)
                })
                && !request
                    .options
                    .unexported_symbols
                    .as_ref()
                    .is_some_and(|patterns| {
                        bald_macho_core::matches_symbol_pattern(name, patterns)
                    });
            if request.relocatable || (exported && !matches!(flags & 0x3800, 0x800 | 0x1000)) {
                preserve.push(intern_lto_name(&mut names, name)?);
            }
        }
    }
    preserve.sort_unstable_by(|&left, &right| names.get(left).cmp(names.get(right)));
    preserve.dedup();
    Ok(LtoPreserveSet {
        names,
        ids: preserve,
    })
}

fn archive_link_roots<'a>(
    prefixed_entry: Option<&'a str>,
    entry: &'a str,
    init: Option<&'a str>,
    aliases: &'a [(String, String)],
) -> Vec<&'a [u8]> {
    let mut roots = Vec::new();
    if let Some(prefixed_entry) = prefixed_entry {
        roots.extend([
            prefixed_entry.as_bytes(),
            b"_main".as_slice(),
            entry.as_bytes(),
            b"main".as_slice(),
        ]);
    }
    roots.extend(init.map(str::as_bytes));
    roots.extend(aliases.iter().map(|(real, _)| real.as_bytes()));
    roots
}

fn trace_loaded_inputs(
    objects: &[macho_input::MachoObject<'_>],
    dylibs: &[(std::path::PathBuf, DylibKind, bool, &[u8])],
) {
    for object in objects {
        println!("{}", object.name);
    }
    for (path, _, _, _) in dylibs {
        println!("{}", path.display());
    }
}

use bald_macho_driver_paths::macho_target_cputype;

#[cfg(test)]
mod archive_hash_tests {
    use super::*;

    #[test]
    fn colliding_names_keep_distinct_members_and_extraction_order() {
        let names = [b"first".as_slice(), b"second", b"unused"];
        // Deliberately force collisions; equality must still compare bytes.
        let cached = names.map(|bytes| ArchiveName { bytes, hash: 7 });
        let run = |keys: [ArchiveName<'_>; 3]| {
            let mut defines = rustc_hash::FxHashMap::default();
            for (i, key) in keys.into_iter().enumerate() {
                defines.entry(key).or_insert(i);
            }
            defines.entry(keys[0]).or_insert(2);
            let mut order = Vec::new();
            let pulled =
                archive_extract::extract(Default::default(), [keys[0]], &defines, |i, reason| {
                    order.push((i, reason.bytes.to_vec()));
                    Ok(bald_archive_providers::Symbols {
                        defined: vec![keys[i]],
                        undefined: vec![keys[1 - i]],
                    })
                })
                .unwrap();
            assert_eq!(pulled.len(), 2);
            assert!(!pulled.contains(&2));
            order
        };
        let expected = vec![(0, b"first".to_vec()), (1, b"second".to_vec())];
        assert_eq!(run(cached), expected);
        assert_eq!(run(names.map(ArchiveName::new)), expected);
    }
}
