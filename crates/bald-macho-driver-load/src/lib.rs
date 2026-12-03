use anyhow::{Context, Result};
use bald_args_common::InputKind;
use bald_input_load::{InputContext, mmap_input_meta};
use bald_input_storage::par_collect_ok;
use bald_llvm_lto::native::NativeInput;
use bald_macho_core::Arch;
use bald_macho_driver_archive::{extract_archive_members_cached, load_archive};
use bald_macho_driver_lto::run_lto;
use bald_macho_driver_paths::{Search, find_framework, find_lib, macho_target_cputype};
use bald_macho_fat::is_fat;
use bald_macho_input as macho_input;
use bald_macho_load_types::{ArchiveMember, DylibKind, LoadRequest, LoadedInput, LoadedInputs, LoadedState};
use bald_macho_types as macho;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::{Path, PathBuf};

pub fn load<'link>(
    input_context: &InputContext<'link>,
    request: LoadRequest<'_, '_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    phase: &mut dyn FnMut(&str),
) -> Result<LoadedInputs<'link>> {
    if !request.options.explicit_platform_version {
        anyhow::bail!("must specify -platform_version");
    }
    if request.options.dependency_info.is_some() {
        request.options.dependency_misses.lock().unwrap().clear();
    }
    let paths = resolve_input_paths(input_context, &request)?;
    let target = macho_target_cputype(request.options.arch, &paths);
    let target_cputype = target.0;
    let loader = request
        .options
        .bundle_loader
        .as_ref()
        .map(|path| {
            let data = bald_input_load::mmap_input(input_context, path)
                .with_context(|| format!("cannot read -bundle_loader {}", path.display()))?;
            bald_macho_dylib::parse_loader_bytes(&path.display().to_string(), data, target.0, target.1)
                .map_err(bald_error_core::Error::into_anyhow)
        })
        .transpose()?;
    let (loader_exports, loader_weak_exports) =
        loader.map_or_else(|| (Vec::new(), Vec::new()), |loader| (loader.exports, loader.weak_exports));
    let loader_names: FxHashSet<_> = loader_exports.iter().map(Vec::as_slice).collect();
    let flags = (request.options.objc_load, request.options.arch_errors_fatal);
    let mut loaded = load_resolved_inputs(input_context, &paths, target, flags, diagnostics)?;
    let mut duplicate_archives = Vec::new();
    if request.options.warn_duplicate_libraries {
        let mut seen = FxHashSet::default();
        let mut warned = FxHashSet::default();
        for ((path, _, _, _), input) in paths.iter().zip(&loaded) {
            if matches!(input, LoadedInput::Object(_) | LoadedInput::Bitcode(..) | LoadedInput::Dylib(..)) {
                continue;
            }
            let identity = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            if !seen.insert(identity.clone()) && warned.insert(identity) {
                duplicate_archives.push(path.clone());
            }
        }
    }
    if static_output(&request) {
        loaded.retain(|input| keep_static_input(input, diagnostics));
    }
    let preceding = dylibs_preceding_members(&loaded);
    let mut state = partition_loaded_inputs(loaded);
    let explicit_members = state.archive_members.len();
    state.hidden_archives = hidden_archives(input_context, &request)?;
    let explicit_dylibs = state.dylibs.len();
    let mut foreign_objects = Vec::new();
    let arch = request.options.arch;
    drop_foreign_objects(&mut state.objects, arch, target_cputype, &mut foreign_objects);

    let mut missing_autolinks =
        add_autolinked_libraries(input_context, &mut state, &request, &paths, target, diagnostics)?;
    phase("parse");
    let entries = if request.shared || request.options.bundle || request.relocatable {
        Vec::new()
    } else {
        bald_macho_core::entry_candidates(request.entry, request.options.static_executable)
    };
    let mut roots = archive_link_roots(&entries, request.init, &request.options.aliases);
    roots.extend(request.undefined.iter().map(|name| name.as_bytes()));
    roots.extend(
        request
            .options
            .exported_symbols
            .iter()
            .flatten()
            .filter(|name| !name.bytes().any(|byte| b"*?[".contains(&byte)))
            .map(|name| name.as_bytes()),
    );
    let native_only = state.bitcode.is_empty() && state.bitcode_members.is_empty();
    run_lto(
        input_context,
        &mut state,
        &request,
        &roots,
        phase,
        &mut |state, extra_roots| {
            if state.dylibs.is_empty() && loader_names.is_empty() {
                return Ok(FxHashMap::default());
            }
            let preceding = vec![state.dylibs.len(); state.archive_members.len().max(1)];
            let first_subtype = state.objects.first().map(|object| object.cpusubtype);
            let (parsed, inputs) = parse_preceding_dylibs(
                input_context,
                (&state.dylibs, &state.archive_members, first_subtype),
                &request,
                (&preceding, target_cputype),
                Some(extra_roots),
            )?;
            let mut exporters: FxHashMap<_, _> = first_exporters(&parsed, inputs)
                .into_iter()
                .filter_map(|(name, dylib)| {
                    state
                        .input_order
                        .as_ref()?
                        .get(&(state.dylibs[dylib].3.as_ptr() as usize))
                        .map(|&(position, _)| (name.to_vec(), position + 1))
                })
                .collect();
            // Rank zero is reserved for the loader, which precedes all inputs.
            exporters.extend(loader_names.iter().map(|name| (name.to_vec(), 0)));
            Ok(exporters)
        },
        &mut |state| {
            let before = (
                state.objects.len(),
                state.dylibs.len(),
                state.archive_members.len(),
                state.bitcode.len(),
                state.bitcode_members.len(),
            );
            missing_autolinks.extend(add_autolinked_libraries(
                input_context,
                state,
                &request,
                &paths,
                target,
                diagnostics,
            )?);
            Ok(before
                != (
                    state.objects.len(),
                    state.dylibs.len(),
                    state.archive_members.len(),
                    state.bitcode.len(),
                    state.bitcode_members.len(),
                ))
        },
    )?;
    // LTO owns the joint native/IR closure. Native-only links use the cached
    // native extractor, retaining read positions for interleaved inputs.
    if native_only {
        let preceding = if state.archive_members.len() > explicit_members && !state.dylibs.is_empty() {
            // Auto-linked archives are registered after all command-line
            // libraries, including dylibs that follow the requesting object.
            let mut preceding = preceding.unwrap_or_else(|| vec![0; explicit_members]);
            preceding.resize(state.archive_members.len(), state.dylibs.len());
            Some(preceding)
        } else {
            preceding
        };
        // The exporters are mapped beside the start of extraction, which
        // asks about them only once every member's definitions are numbered.
        let parsed = std::sync::OnceLock::new();
        let first = std::sync::OnceLock::new();
        let first_subtype = state.objects.first().map(|object| object.cpusubtype);
        let (dylibs, objects) = (&state.dylibs, &mut state.objects);
        let prepare = || -> Result<()> {
            let Some(preceding) = &preceding else { return Ok(()) };
            let (dylibs, inputs) = parse_preceding_dylibs(
                input_context,
                (dylibs, &[], first_subtype),
                &request,
                (preceding, target_cputype),
                None,
            )?;
            let _ = first.set(first_exporters(parsed.get_or_init(|| dylibs), inputs));
            Ok(())
        };
        // A member is not loaded for a name a dylib before its archive exports.
        let shadowed = |member: usize, name: &[u8]| {
            let before = preceding.as_ref().and_then(|p| p.get(member)).copied();
            loader_names.contains(name)
                || (first.get().and_then(|first: &FxHashMap<&[u8], usize>| first.get(name)))
                    .is_some_and(|&dylib| before.is_some_and(|n| dylib < n))
        };
        extract_archive_members_cached(
            input_context.cache_read(),
            objects,
            state.archive_members,
            request.why_load,
            request.options.demangle,
            &roots,
            (
                (preceding.is_some() || !loader_names.is_empty())
                    .then_some(bald_macho_driver_archive::Shadow { prepare: &prepare, shadowed: &shadowed }),
                state.input_order.as_deref(),
            ),
        )?;
    }
    phase("extract");
    drop_foreign_objects(&mut state.objects, arch, target_cputype, &mut foreign_objects);

    if state.objects.is_empty() && Arch::from_cputype(target_cputype).is_some() {
        state.objects.push(macho_input::MachoObject::empty(target_cputype));
    }
    // Personality checks walk every `__eh_frame`, so they run in parallel;
    // the ordered pass below still reports the first failure in its place.
    let personality_failure = (state.objects.par_iter())
        .position_first(|object| bald_macho_eh_prune::validate_personalities(object).is_err());
    for (index, object) in state.objects.iter().enumerate() {
        if request.options.platform_variant.is_none_or(|variant| u32::from(object.platform) != variant.0) {
            object.validate_platform(request.options.platform_version.0)?;
        }
        let target = request
            .options
            .platform_variant
            .filter(|variant| u32::from(object.platform) == variant.0)
            .unwrap_or(request.options.platform_version);
        let minimum = object.minimum_os(target.0)?;
        if minimum > target.1 {
            let version = |value: u32| format!("{}.{}.{}", value >> 16, value >> 8 & 255, value & 255);
            diagnostics.warn(format_args!(
                "{} has version {}, which is newer than target minimum of {}",
                object.name,
                version(minimum),
                version(target.1)
            ));
        }
        if personality_failure == Some(index) {
            bald_macho_eh_prune::validate_personalities(object)?;
        }
    }
    // -arch_errors_fatal: what ld64 would skip is an error instead.
    if request.options.arch_errors_fatal
        && let Some(error) = foreign_objects.first()
    {
        let kind = bald_error_core::ErrorKind::InvalidInput;
        return Err(bald_error::message(kind, error.clone()).into_anyhow());
    }
    if request.trace {
        trace_loaded_inputs(&state.objects, &state.dylibs);
    }

    attach_copy_hashes(input_context, &mut state.objects);
    let mut lto_strong_references: Vec<_> = state.lto_strong_references.into_iter().collect();
    lto_strong_references.sort_unstable();
    Ok(LoadedInputs {
        loader_exports,
        loader_weak_exports,
        lto_hidden_definitions: state.lto_hidden_definitions,
        lto_facts: state.lto_facts,
        lto_references: state.lto_references,
        paths: paths.into_iter().map(|(path, _, _, _)| path).collect(),
        duplicate_archives,
        hidden_archives: state.hidden_archives,
        objects: state.objects,
        dylib_paths: state.dylibs,
        target_cputype,
        target_subtype: target.1,
        explicit_dylibs,
        lto_objects: state.lto_objects,
        lto_strong_references,
        lto_emitted: state.lto_emitted,
        missing_autolinks,
        foreign_objects,
    })
}

/// For each archive member, how many dylibs precede its archive on the
/// command line; None when no dylib precedes any archive, the usual case.
/// ld64 searches libraries in command-line order, so a dylib before an
/// archive keeps the archive's members from defining what the dylib does.
fn dylibs_preceding_members(loaded: &[LoadedInput<'_>]) -> Option<Vec<usize>> {
    let members = |input: &LoadedInput<'_>| match input {
        LoadedInput::Archive(members) => members.len(),
        LoadedInput::ObjcArchive(_, members) | LoadedInput::ArchiveBitcode { members, .. } => members.len(),
        LoadedInput::Object(_) | LoadedInput::Dylib(..) | LoadedInput::WholeArchive(_) | LoadedInput::Bitcode(..) => 0,
    };
    let first_dylib = (loaded.iter()).position(|input| matches!(input, LoadedInput::Dylib(..)))?;
    if !loaded[first_dylib..].iter().any(|input| members(input) != 0) {
        return None;
    }
    let mut dylibs = 0;
    let mut preceding = Vec::new();
    for input in loaded {
        dylibs += usize::from(matches!(input, LoadedInput::Dylib(..)));
        preceding.extend(std::iter::repeat_n(dylibs, members(input)));
    }
    Some(preceding)
}

/// A loaded dylib input: its path, kind, whether it is weak, and its bytes.
type LoadedDylib<'link> = (PathBuf, DylibKind, bool, &'link [u8]);

/// The dylibs preceding some archive, parsed, and how many of them are
/// inputs rather than libraries they re-export.
fn parse_preceding_dylibs<'link>(
    input_context: &InputContext<'link>,
    // The loaded dylibs, the archive members, and the first object's
    // subtype: the parts of the load state the map reads, so that it can
    // be built while extraction holds the objects.
    (dylibs, archive_members, first_subtype): (&[LoadedDylib<'link>], &[ArchiveMember<'link>], Option<i32>),
    request: &LoadRequest<'_, '_>,
    (preceding, target_cputype): (&[usize], i32),
    // The LTO roots, whose map keeps only the names members define or
    // these roots name. Native extraction asks only about names that
    // members a dylib precedes define, so it maps every export instead of
    // first collecting all of those names.
    extra_roots: Option<&[&[u8]]>,
) -> Result<(bald_macho_driver_dylibs::ParsedDylibs, usize)> {
    let inputs = &dylibs[..preceding.iter().copied().max().unwrap_or(0)];
    let needed = extra_roots.map(|extra_roots| {
        (archive_members.iter().zip(preceding))
            .filter(|&(_, &dylibs)| dylibs != 0)
            .flat_map(|(member, _)| member.defined_names())
            .chain(extra_roots.iter().copied())
    });
    let options = request.options;
    let parsed = bald_macho_driver_dylibs::parse_exports(
        bald_macho_driver_dylibs::DylibRequest {
            input_context,
            record_paths: false,
            missing: request.options.dependency_info.as_ref().map(|_| &request.options.dependency_misses),
            overrides: &options.dylib_files,
            inputs,
            objects: &[],
            target_cputype,
            target_subtype: macho_target_cputype(options.arch, &[]).1.or(first_subtype),
            platform: options.platform_version.0,
            min_os: options.platform_version.1,
            export_patterns: &[],
            library_paths: request.lib_dirs,
            framework_paths: &options.framework_dirs,
            no_default_search: options.no_default_search,
            syslibroot: &options.syslibroot,
            executable: None,
            runtime_paths: &[],
            flat_namespace: options.flat_namespace,
            reexports: request.reexports,
            app_extension_safe: options.app_extension_safe,
            implicit_dylibs: !options.no_implicit_dylibs && !options.flat_namespace,
            roots: &[],
        },
        needed,
    )?;
    Ok((parsed, inputs.len()))
}

/// The first of the parsed dylibs that exports each name, by its
/// command-line position. Names borrow from the parse, so mapping a large
/// umbrella such as libSystem copies none of its exports.
fn first_exporters(parsed: &bald_macho_driver_dylibs::ParsedDylibs, inputs: usize) -> FxHashMap<&[u8], usize> {
    let exports = parsed.dylibs.iter().map(|dylib| dylib.exports.len()).sum();
    let mut first = FxHashMap::with_capacity_and_hasher(exports, Default::default());
    for (index, dylib) in parsed.dylibs.iter().enumerate() {
        let position =
            parsed.early_reexports.as_deref().and_then(|parents| parents.get(&index)).copied().unwrap_or_else(|| {
                index.checked_sub(inputs).map_or(index, |implicit| parsed.implicit_parents[implicit])
            });
        let weak: FxHashSet<_> = dylib.weak_exports.iter().collect();
        for name in &dylib.exports {
            if weak.contains(name) {
                continue;
            }
            let entry = first.entry(name.as_slice()).or_insert(position);
            *entry = (*entry).min(position);
        }
    }
    first
}

/// Leave out objects built for another architecture than an explicit
/// `-arch`, as ld64 and ld64.lld skip them, warning; `dropped` collects the
/// warnings. Their definitions are missing, so references to them are
/// reported undefined.
fn drop_foreign_objects(
    objects: &mut Vec<macho_input::MachoObject<'_>>,
    arch: Option<bald_args_macho::TargetArch>,
    target_cputype: i32,
    dropped: &mut Vec<String>,
) {
    let Some(arch) = arch.filter(|_| Arch::from_cputype(target_cputype).is_some()) else {
        return;
    };
    objects.retain(|object| {
        if object.cputype == target_cputype {
            return true;
        }
        let found = match Arch::from_cputype(object.cputype) {
            Some(Arch::Arm64) => "arm64".to_string(),
            Some(Arch::X86_64) => "x86_64".to_string(),
            None => format!("cputype {}", object.cputype),
        };
        dropped.push(format!(
            "{} has architecture {found} which is incompatible with target architecture {arch}",
            object.name
        ));
        false
    });
}

fn search<'a>(request: &'a LoadRequest<'_, '_>) -> Search<'a> {
    Search {
        missing: request.options.dependency_info.as_ref().map(|_| &request.options.dependency_misses),
        syslibroot: &request.options.syslibroot,
        dylibs_first: request.options.search_dylibs_first,
        no_defaults: request.options.no_default_search,
        print: request.options.print_dylib_search,
    }
}

/// Resolve only `-hidden-l` inputs when applying visibility to a patch.
pub fn hidden_archives(context: &InputContext<'_>, request: &LoadRequest<'_, '_>) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(request.options.hidden_inputs.len());
    if request.options.hidden_inputs.is_empty() {
        return Ok(paths);
    }
    let mut seen = FxHashSet::default();
    for (index, input) in request.inputs.iter().enumerate() {
        let resolved = resolve_input_paths(context, &LoadRequest { inputs: std::slice::from_ref(input), ..*request })?;
        for (path, _, _, _) in resolved {
            if seen.insert(path.clone()) && request.options.hidden_inputs.contains(&index) {
                paths.push(path);
            }
        }
    }
    Ok(paths)
}

fn resolve_input_paths(
    input_context: &InputContext<'_>,
    request: &LoadRequest<'_, '_>,
) -> Result<Vec<(PathBuf, bool, bool, bool)>> {
    let mut paths = Vec::with_capacity(request.inputs.len());
    for input in request.inputs {
        let path = match &input.kind {
            InputKind::File(path) => PathBuf::from(path.as_ref()),
            InputKind::NativeFile(path) => path.clone(),
            InputKind::ScriptFile(file) => file.path.clone(),
            InputKind::Lib(name) => find_lib(input_context, name, request.lib_dirs, &search(request))
                .ok_or_else(|| anyhow::anyhow!("library -l{name} not found"))?,
            InputKind::Framework(name) => {
                find_framework(input_context, name, &request.options.framework_dirs, &search(request))
                    .ok_or_else(|| anyhow::anyhow!("framework {name} not found"))?
            }
        };
        // Preserve every argument position until dylib planning merges repeated
        // install names and their options. Removing a repeated framework here
        // shifts the indices of later needed/reexport/upward arguments.
        let whole = input.whole_archive || request.options.all_load;
        paths.push((path, whole, input.weak, input.lazy));
    }
    Ok(paths)
}

fn load_resolved_inputs<'link>(
    input_context: &InputContext<'link>,
    paths: &[(PathBuf, bool, bool, bool)],
    target: (i32, Option<i32>),
    (objc_load, arch_errors_fatal): (bool, bool),
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<Vec<LoadedInput<'link>>> {
    // Collection remains ordered: first definition wins and section layout
    // follows command-line order even though parsing happens in parallel.
    input_context.order_dependency_paths(paths.iter().map(|(path, _, _, _)| path.as_path()));
    let mut loaded = par_collect_ok(paths.par_iter().map(|(path, whole, weak, _)| {
        load_resolved_input(input_context, path, (*whole, *weak), target, (objc_load, arch_errors_fatal), diagnostics)
    }))?;
    // --start-lib contributes lazy providers without loading the object body.
    for (index, input) in loaded.iter_mut().enumerate() {
        if !paths[index].3 {
            continue;
        }
        let value = std::mem::replace(input, LoadedInput::Archive(Vec::new()));
        *input = match value {
            LoadedInput::Object(object) => LoadedInput::Archive(vec![ArchiveMember::Parsed(object)]),
            LoadedInput::Bitcode(name, data) => LoadedInput::ArchiveBitcode {
                source_order: vec![data.as_ptr() as usize],
                forced: Vec::new(),
                members: Vec::new(),
                bitcode: vec![(name, None, data)],
                whole: false,
            },
            other @ (LoadedInput::Dylib(..)
            | LoadedInput::Archive(_)
            | LoadedInput::WholeArchive(_)
            | LoadedInput::ObjcArchive(..)
            | LoadedInput::ArchiveBitcode { .. }) => other,
        };
    }
    // A repeated archive denotes the same member inventory. In particular,
    // -ObjC and force-load must not inject its strong definitions twice.
    // Ordinary lazy archives retain their existing ordered resolution route.
    if objc_load || paths.iter().any(|(_, whole, _, _)| *whole) {
        let mut seen = FxHashMap::default();
        for index in 0..loaded.len() {
            if matches!(loaded[index], LoadedInput::Object(_) | LoadedInput::Bitcode(..) | LoadedInput::Dylib(..)) {
                continue;
            }
            // LLD keys repeated archives by their resolved spelling: a
            // distinct symlink path remains a distinct input occurrence.
            let identity = &paths[index].0;
            if let Some(&previous) = seen.get(identity) {
                let duplicate = std::mem::replace(&mut loaded[index], LoadedInput::Archive(Vec::new()));
                // A later force_load upgrades the first occurrence in place,
                // retaining its precedence relative to intervening dylibs.
                if paths[index].1 {
                    loaded[previous] = duplicate;
                }
            } else {
                seen.insert(identity, index);
            }
        }
    }
    Ok(loaded)
}

fn load_resolved_input<'link>(
    input_context: &InputContext<'link>,
    path: &Path,
    (whole_archive, weak): (bool, bool),
    (target_cputype, target_subtype): (i32, Option<i32>),
    (objc_load, arch_errors_fatal): (bool, bool),
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<LoadedInput<'link>> {
    let data = mmap_input_meta(input_context, path)?.0;
    let name = bald_input_file_name::of_path(path);
    // ld64 and ld64.lld skip, warning, an input with no code for the target
    // (unless -arch_errors_fatal); its definitions are then missing.
    let skip = |message: String| -> Result<LoadedInput<'link>> {
        if arch_errors_fatal {
            return Err(bald_error::message(bald_error_core::ErrorKind::InvalidInput, message).into_anyhow());
        }
        diagnostics.warn(format_args!("{message}"));
        Ok(LoadedInput::Archive(Vec::new()))
    };
    let data = if is_fat(data) {
        match bald_macho_fat::select_slice(&name, data, target_cputype, target_subtype)? {
            Ok(slice) => slice,
            Err(message) => return skip(message),
        }
    } else {
        data
    };
    if data.starts_with(&0xfeed_faceu32.to_le_bytes()) {
        let found = data.get(4..8).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
        let found = if found == 7 { "i386".to_owned() } else { format!("cputype {found}") };
        let target = bald_macho_fat::cputype_name(target_cputype);
        return skip(format!(
            "{name} has architecture {found} which is incompatible with target architecture {target}"
        ));
    }

    if bald_llvm_lto::is_bitcode(data) {
        return Ok(LoadedInput::Bitcode(bald_input_file_name::of_path(path).into_owned(), data));
    }
    if bald_macho_dylib::is_tbd(data) {
        return Ok(LoadedInput::Dylib(path.to_path_buf(), DylibKind::Tbd, weak, data));
    }
    if matches!(bald_macho_read::filetype(data), macho::MH_DYLIB | macho::MH_DYLIB_STUB) {
        // ld64.lld leaves out a thin dylib for another architecture silently.
        if data.get(4..8).is_some_and(|b| i32::from_le_bytes(b.try_into().unwrap()) != target_cputype)
            && !arch_errors_fatal
        {
            return Ok(LoadedInput::Archive(Vec::new()));
        }
        return Ok(LoadedInput::Dylib(path.to_path_buf(), DylibKind::Binary, weak, data));
    }
    if data.starts_with(bald_ar::ARCHIVE_MAGIC) || data.starts_with(bald_ar::THIN_MAGIC) {
        return load_archive(input_context, path, data, whole_archive, objc_load, diagnostics);
    }

    Ok(LoadedInput::Object(
        macho_input::parse_bytes(bald_input_file_name::of_path(path).into_owned(), data)
            .map_err(bald_error_core::Error::into_anyhow)?,
    ))
}

fn partition_loaded_inputs<'link>(loaded: Vec<LoadedInput<'link>>) -> LoadedState<'link> {
    // Keep the existing fast path when eager objects precede all lazy archives.
    // Interleaved inputs need read-time selection, not a union of eager symbols.
    let mut lazy_seen = false;
    let interleaved = loaded.iter().any(|input| {
        let eager = match input {
            LoadedInput::Object(_) => true,
            LoadedInput::WholeArchive(objects) | LoadedInput::ObjcArchive(objects, _) => !objects.is_empty(),
            LoadedInput::Dylib(..) | LoadedInput::Archive(_) | LoadedInput::Bitcode(..) | LoadedInput::ArchiveBitcode { .. } => false,
        };
        let needed = lazy_seen && eager;
        lazy_seen |= matches!(input, LoadedInput::Archive(members) | LoadedInput::ObjcArchive(_, members) if !members.is_empty());
        needed
    });
    let mut state = LoadedState {
        input_order: (interleaved
            || loaded
                .iter()
                .any(|input| matches!(input, LoadedInput::Bitcode(..) | LoadedInput::ArchiveBitcode { .. })))
        .then(Default::default),
        objects: Vec::with_capacity(loaded.len()),
        ..LoadedState::default()
    };
    for input in loaded {
        add_loaded_input(&mut state, input);
    }
    state
}

fn add_loaded_input<'link>(state: &mut LoadedState<'link>, input: LoadedInput<'link>) {
    let position = state.next_input;
    state.next_input += 1;
    if state.input_order.is_none() && matches!(input, LoadedInput::Bitcode(..) | LoadedInput::ArchiveBitcode { .. }) {
        state.input_order = Some(Box::new(
            state
                .objects
                .iter()
                .enumerate()
                .map(|(index, object)| (object.data.as_ptr() as usize, (0, index)))
                .collect(),
        ));
    }
    if let Some(order) = &mut state.input_order {
        let mut note = |data: &[u8]| {
            let address = data.as_ptr() as usize;
            order.entry(address).or_insert((position, address));
        };
        let member_data = |member: &ArchiveMember<'link>| match member {
            ArchiveMember::Lazy { data, .. } => *data,
            ArchiveMember::Parsed(object) => object.data,
        };
        match &input {
            LoadedInput::Object(object) => note(object.data),
            LoadedInput::Bitcode(_, data) => note(data),
            LoadedInput::ArchiveBitcode { source_order, .. } => {
                for (index, &address) in source_order.iter().enumerate() {
                    order.entry(address).or_insert((position, index));
                }
            }
            LoadedInput::Archive(members) => {
                for member in members {
                    note(member_data(member));
                }
            }
            LoadedInput::WholeArchive(objects) => {
                for object in objects {
                    note(object.data);
                }
            }
            LoadedInput::ObjcArchive(objects, members) => {
                for (index, data) in objects.iter().map(|o| o.data).chain(members.iter().map(member_data)).enumerate() {
                    let address = data.as_ptr() as usize;
                    order.entry(address).or_insert((position, index));
                }
            }
            LoadedInput::Dylib(_, _, _, data) => note(data),
        }
    }
    match input {
        LoadedInput::Object(object) => state.objects.push(object),
        LoadedInput::Dylib(path, kind, weak, data) => {
            state.dylibs.push((path, kind, weak, data));
        }
        LoadedInput::Bitcode(name, data) => state.bitcode.push(NativeInput::named(data, name)),
        LoadedInput::ArchiveBitcode { forced, members, bitcode, whole, .. } => {
            state.objects.extend(forced);
            state.archive_members.extend(members);
            if whole {
                state.bitcode.extend(
                    bitcode
                        .into_iter()
                        .map(|(name, identifier, data)| NativeInput::named(data, name).with_identifier(identifier)),
                );
            } else {
                state.bitcode_members.extend(bitcode.into_iter().map(|(name, identifier, data)| {
                    (name.clone(), NativeInput::named(data, name).with_identifier(identifier))
                }));
            }
        }
        LoadedInput::Archive(members) => state.archive_members.extend(members),
        LoadedInput::WholeArchive(members) => state.objects.extend(members),
        LoadedInput::ObjcArchive(objc, rest) => {
            state.objects.extend(objc);
            state.archive_members.extend(rest);
        }
    }
}

/// Libraries named by inputs' `LC_LINKER_OPTION`s, as ld64 loads them:
/// dylibs, and static archives such as Swift's compatibility libraries,
/// whose members then join archive selection. An archive's members can
/// name further libraries.
fn add_autolinked_libraries<'link>(
    input_context: &InputContext<'link>,
    state: &mut LoadedState<'link>,
    request: &LoadRequest<'_, '_>,
    paths: &[(PathBuf, bool, bool, bool)],
    target: (i32, Option<i32>),
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<Vec<String>> {
    // Every command-line input, archives too: as in ld64, a library already
    // loaded is not loaded again, which for one loaded whole (as
    // `-force_load_swift_libs` loads `-lswift*`) would define it all twice.
    let mut seen = std::mem::take(&mut state.autolink_seen);
    if seen.is_empty() {
        seen.extend(paths.iter().map(|(path, _, _, _)| path.clone()));
    }
    let options = |objects: &[macho_input::MachoObject<'link>], members: &[ArchiveMember<'link>]| {
        objects
            .iter()
            .map(|object| object.linker_options.as_slice())
            .chain(members.iter().map(ArchiveMember::linker_options))
            .flat_map(|options| options.iter().cloned())
            .collect::<Vec<Vec<String>>>()
    };
    let mut wanted = options(&state.objects, &state.archive_members);
    wanted.extend(std::mem::take(&mut state.extra_linker_options));
    let skip = |name: &str| (request.options.ignore_auto_link_options.iter()).any(|n| n == name);
    let mut missing = Vec::new();
    let old_dylibs = state.dylibs.len();
    let first_dylib = *state.autolink_first.get_or_insert(old_dylibs);
    let mut dylib_options = std::mem::take(&mut state.autolink_options);
    while !wanted.is_empty() && !request.options.ignore_auto_link {
        let (objects, members) = (state.objects.len(), state.archive_members.len());
        for option in std::mem::take(&mut wanted) {
            // `-framework Name` or `-lname`; --ignore-auto-link-option names
            // either by its bare name, as lld matches it.
            let (name, framework) = match option.split_first() {
                Some((flag, rest)) if flag == "-framework" => match rest.first() {
                    Some(name) => (name.as_str(), true),
                    None => continue,
                },
                Some((flag, _)) if flag.starts_with("-l") => (&flag[2..], false),
                _ => continue,
            };
            if skip(name) {
                continue;
            }
            let resolved = if framework {
                let dirs = &request.options.framework_dirs;
                find_framework(input_context, name, dirs, &search(request))
            } else {
                find_lib(input_context, name, request.lib_dirs, &search(request))
            };
            let Some(path) = resolved else {
                let spelled = if framework { "framework" } else { "library" };
                missing.push(format!("auto-linked {spelled} not found for {}", option.join(" ")));
                continue;
            };
            if !seen.insert(path.clone()) {
                continue;
            }
            // -force_load_swift_libs: lld loads `-lswift*` archives whole.
            let whole = !framework && request.options.force_load_swift_libs && name.starts_with("swift");
            let fatal = request.options.arch_errors_fatal;
            let loaded =
                load_resolved_input(input_context, &path, (whole, false), target, (false, fatal), diagnostics)?;
            if static_output(request) && !keep_static_input(&loaded, diagnostics) {
                continue;
            }
            if matches!(&loaded, LoadedInput::Dylib(..)) {
                dylib_options.insert(path, (!framework, name.to_owned()));
            }
            add_loaded_input(state, loaded);
        }
        wanted = options(&state.objects[objects..], &state.archive_members[members..]);
    }
    // LLD sorts the original option names, frameworks before libraries;
    // the directory chosen by library search cannot change binding order.
    if state.dylibs.len() != old_dylibs {
        state.dylibs[first_dylib..].sort_by(|a, b| dylib_options[&a.0].cmp(&dylib_options[&b.0]));
    }
    state.autolink_options = dylib_options;
    state.autolink_seen = seen;
    Ok(missing)
}

fn archive_link_roots<'a>(
    entries: &'a [String],
    init: Option<&'a str>,
    aliases: &'a [(String, String)],
) -> Vec<&'a [u8]> {
    let mut roots: Vec<&[u8]> = entries.iter().map(|entry| entry.as_bytes()).collect();
    roots.extend(init.map(str::as_bytes));
    roots.extend(aliases.iter().map(|(real, _)| real.as_bytes()));
    roots
}

fn trace_loaded_inputs(objects: &[macho_input::MachoObject<'_>], dylibs: &[(PathBuf, DylibKind, bool, &[u8])]) {
    for object in objects {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(&bald_input_file_name::restore(object.name.as_bytes()));
        let _ = writeln!(stdout);
    }
    for (path, _, _, _) in dylibs {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(path.as_os_str().as_encoded_bytes());
        let _ = writeln!(stdout);
    }
}

/// Only ordinary native data copies participate; other writers keep eager hashes.
pub fn enable_copy_hashes(context: &InputContext<'_>, ordinary: bool) {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) && ordinary {
        context.cache_recorder().enable_copy_hash();
    }
}
fn attach_copy_hashes<'link>(context: &InputContext<'link>, objects: &mut [macho_input::MachoObject<'link>]) {
    let Some(slot) = context.cache_recorder().copy_hashes() else {
        return;
    };
    let plans = slot.get_or_init(|| {
        context.cache_read().with_recorded_inputs(|notes| {
            bald_input_copy_hash::Plans::new(notes.iter().filter_map(|note| note.content_hash.plan()))
        })
    });
    if plans.is_empty() {
        return;
    }
    for object in objects {
        object.copy_hashes = Some(plans);
    }
}

/// Report the completed route only when the caller explicitly requested stats.
pub fn report_copy_hashes(context: &InputContext<'_>, stats: bool) {
    if !stats {
        return;
    }
    let bytes = context
        .cache_recorder()
        .copy_hashes()
        .and_then(|slot| slot.get())
        .map_or(0, bald_input_copy_hash::Plans::copied_bytes);
    if bytes != 0 {
        eprintln!("bald: input-copy-hash: {bytes} data bytes hashed alongside signing");
    }
}

/// Only a full image emission needs a predecessor signature view.
pub fn attach_signature_reuse(context: &InputContext<'_>, objects: &mut [macho_input::MachoObject<'_>]) {
    let reuse = bald_macho_sign_reuse::Reuse::open(context.cache_read()).map(std::sync::Arc::new);
    for object in objects {
        object.signature_reuse = reuse.clone();
    }
}

fn static_output(request: &LoadRequest<'_, '_>) -> bool {
    request.options.static_executable && !request.shared && !request.options.bundle && !request.relocatable
}
fn keep_static_input(input: &LoadedInput<'_>, diagnostics: &bald_args_diagnostics::Diagnostics) -> bool {
    if let LoadedInput::Dylib(path, _, _, _) = input {
        diagnostics.warn(format_args!("ignoring unexpected dylib {} in static executable", path.display()));
        false
    } else {
        true
    }
}
