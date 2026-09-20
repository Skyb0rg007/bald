//! PE/COFF linker-driver orchestration.

use bald_pe_driver_extract::auto_import;
mod directives;
use bald_pe_driver_lto::lto;
use bald_pe_driver_relink::LinkRequest;
use bald_pe_driver_relink::relink;
use bald_pe_resources::resources;

use anyhow::{Context, Result};
use bald_args_common::InputKind;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_format::is_module_definition_input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::CompactArena;
use bald_pe_definition::{ModuleDefinition, parse_module_definition};
use bald_pe_implib::{definition_file, import_library};
use bald_pe_write_link::{
    link_with_outputs_timed, link_with_pdb_output_timed, link_with_pdb_timed,
};
use bald_pe_write_plan::{PeOptions, SUBSYSTEM_CONSOLE, SUBSYSTEM_GUI};
use std::sync::Arc;

use bald_pe_driver_extract::*;

use bald_pe_driver_paths::*;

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
        pe_args.lto_adapter.clone(),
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
                    let at = if bald_coff_archive::is_bigobj(data) {
                        6
                    } else {
                        0
                    };
                    u16::from_le_bytes([data[at], data[at + 1]])
                })
                .find(|machine| *machine != bald_coff_types::IMAGE_FILE_MACHINE_UNKNOWN)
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
            bald_coff_types::IMAGE_FILE_MACHINE_AMD64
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
                            symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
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
                    .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
                let bytes = directives::object(machine, &directives)?;
                paths.push("<auto-import>".into());
                datas.push(input_context.storage().retain(bytes).as_slice());
                extraction_cache = ExtractionCache::default();
                eager_entry_definitions = None;
                continue;
            }
            if let Some(generated) = lto.compile(
                &objects,
                bald_pe_driver_lto::roots::Roots {
                    entry: &entry,
                    exports: &explicit_exports,
                    export_all: pe_args.export_all_symbols,
                    filter: bald_pe_write_plan::export_filter::AutoExportFilter {
                        symbols: &pe_args.excluded_symbols,
                        libraries: &pe_args.excluded_libraries,
                    },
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
    let mut comdats = lto.take_comdats();
    let thin_paths = lto.into_thin_paths();
    // Each live input is selected once. Releasing the metadata cache leaves
    // sole ownership in graph order, so no COFF headers/symbols need copying.
    let objects: Vec<_> = objects
        .into_iter()
        .map(|object| {
            let mut object = Arc::into_inner(object)
                .expect("live COFF input has unique ownership after extraction");
            if let Some(selected) = comdats
                .native
                .get_mut(&(object.data.as_ptr() as usize))
                .and_then(|rows| rows.pop_front())
            {
                object.selected_comdats = selected;
            }
            object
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
            .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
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
            collect_export_metadata: pe_args.out_implib.is_some() || pe_args.output_def.is_some(),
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
        // Windows application links and Linux COFF benchmarks support bounded
        // overlap. Chromium-sized images regressed in native trials, so keep
        // their established late-write path.
        const MAX_PARALLEL_IMAGE_BYTES: usize = 256 * 1024 * 1024;
        let overlap_image = cfg!(any(windows, target_os = "linux"))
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
                    if bald_coff_types::is_codeview_type_section(object.section_name(section)) {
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
