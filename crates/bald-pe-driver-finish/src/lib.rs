use bald_pe_driver_directives as directives;
use bald_pe_driver_relink::relink;
use bald_pe_driver_types::LinkRequest;
use bald_pe_resources::resources;

use anyhow::{Context, Result, ensure};
use bald_coff as coff;
use bald_input_load::{InputContext, mmap_input};
use bald_pe_implib::{definition_file, lld_link_definition_file, lld_link_import_library};
use bald_pe_write_link::{
    link_with_outputs_timed, link_with_pdb_output_timed, link_with_pdb_timed,
};
use bald_pe_write_plan::{PeOptions, SUBSYSTEM_CONSOLE};

use bald_pe_driver_types::{LoadedInputs, subsystem_id};
mod lld_options;

/// Apply a definition file's nonzero reserve and commit sizes.
fn override_sizes(sizes: Option<(u64, Option<u64>)>, reserve: &mut u64, commit: &mut u64) {
    let Some((new_reserve, new_commit)) = sizes else {
        return;
    };
    if new_reserve != 0 {
        *reserve = new_reserve;
    }
    if let Some(new_commit) = new_commit.filter(|&value| value != 0) {
        *commit = new_commit;
    }
}

/// The most loose objects an incremental link records in detail.
const MAX_DETAILED_LOOSE_OBJECTS: usize = 4096;

pub fn finish<'link>(
    input_context: &InputContext<'link>,
    request: LinkRequest<'_, '_>,
    loaded: LoadedInputs<'link>,
    timer: &mut bald_timing::Timer,
) -> Result<()> {
    // `/MAP` is link.exe's format; `/LLDMAP` and GNU `-Map` are lld's.
    let map_files = request.map_files();
    let msvc_map_file = request.options.map.as_deref();
    let (msvc_map_files, lld_map_files): (Vec<&std::path::Path>, Vec<_>) = map_files
        .iter()
        .partition(|path| Some(**path) == msvc_map_file);
    let LinkRequest {
        output,
        output_name: name,
        output_transaction,
        entry: requested_entry,
        shared: dll,
        mut image_base,
        allow_multiple_definition,
        gc_sections,
        icf,
        incremental,
        options: pe_args,
        diagnostics,
        strip_debug,
        strip_all,
        inputs,
        gnu_build_id,
        discard_locals,
        retain_symbols,
        omagic,
        ..
    } = request;
    let LoadedInputs {
        mut objects,
        imports,
        entry,
        paths,
        datas,
        thin_paths: _,
        resource_paths,
        module_definition,
        explicit_exports,
        auto_import_names,
        subsystem: inferred_subsystem,
        settings,
        warnings: load_warnings,
        lto_emitted: _,
    } = loaded;
    directives::validate(&objects)?;
    let mut excluded_symbols = pe_args.excluded_symbols.clone();
    directives::excluded_symbols(&objects, &mut excluded_symbols);
    // The import library's DLL name: a `LIBRARY` or `NAME`'s, or the
    // output's. lld-link's export directory names the output regardless.
    let output_name = name.file_name().map(|name| name.to_string_lossy());
    let output_name = output_name.map_or_else(|| "a.dll".to_string(), |name| name.into_owned());
    let import_name = module_definition
        .as_ref()
        .and_then(|definition| definition.image_name(!pe_args.lld_link, dll))
        .unwrap_or_else(|| output_name.clone());
    let dll_name = if pe_args.lld_link {
        output_name
    } else {
        import_name.clone()
    };
    // lld-link: `.drectve` /SUBSYSTEM replaces the command line's.
    let subsystem = match settings.subsystem(pe_args.subsystem.as_deref()) {
        Some(name) => subsystem_id(name).unwrap_or(SUBSYSTEM_CONSOLE),
        // lld-link infers it from main, wmain, WinMain or wWinMain.
        None if pe_args.lld_link => inferred_subsystem.context("subsystem must be defined")?,
        None => SUBSYSTEM_CONSOLE,
    };
    // GNU ld keeps DWARF unless stripping; lld-link with /DEBUG.
    if if pe_args.lld_link {
        pe_args.debug_dwarf
    } else {
        !strip_debug && !strip_all
    } {
        for object in &mut objects {
            object.keep_dwarf();
        }
    }
    lld_options::discard_sections(&mut objects, &pe_args.discard_sections);
    if !pe_args.lld_link {
        for object in &mut objects {
            let machine = object.header.machine;
            for section in &mut object.sections {
                let ch = section.characteristics;
                section.characteristics =
                    bald_coff_types::gnu_default_alignment(ch, machine).unwrap_or(ch);
            }
        }
    }
    // Target machine comes from the objects (x86-64 or ARM64).
    let machine = objects
        .iter()
        .map(|o| o.header.machine)
        .find(|&machine| machine != 0)
        .or(pe_args.machine)
        .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
    let i386 = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    // GNU ld's own naming, where these change nothing, is all Bald has:
    // i386 C names with a leading underscore, other machines' without.
    if let Some(underscore) = pe_args.leading_underscore
        && underscore != i386
    {
        return Err(bald_error::unsupported(format!(
            "--{}leading-underscore is not supported: Bald names {} C symbols {} a leading underscore",
            if underscore { "" } else { "no-" },
            if i386 { "i386" } else { "this machine's" },
            if i386 { "with" } else { "without" },
        )));
    }
    if let Some(expected) = pe_args.machine {
        ensure!(
            machine == expected,
            "input machine {machine:#x} does not match /MACHINE {expected:#x}"
        );
    }
    let mut warnings = load_warnings;
    let resource_data = resources::build(
        &resource_paths,
        &mut objects,
        pe_args,
        machine,
        dll,
        input_context.cache_recorder(),
        &mut warnings,
    )?;
    let function_pad_min = lld_options::function_padding(&mut objects, pe_args, machine)?;
    timer.phase("pe-resources");
    if let Some(data) = &resource_data {
        objects.push(coff::CoffObject::parse("<resources>", data)?);
    }
    // Spare initializer-table entries a patch may give a new static
    // initializer: null entries, which the CRT's table walk skips. Patches
    // know no 32-bit image (see below).
    let spare_data = (incremental
        && !i386
        && objects.iter().any(|object| {
            (0..object.sections.len()).any(|si| object.section_name_at(si).starts_with(b".CRT$XC"))
        }))
    .then(|| spare_initializers(machine));
    if let Some(data) = &spare_data {
        objects.push(coff::CoffObject::parse("<incremental>", data)?);
    }
    // lld-link parses ordinary PE header options before `/DEF`, then applies
    // each nonzero definition-file field independently. Thus a definition
    // reserve can replace `--stack` while an omitted commit keeps the command
    // line's commit, and VERSION 0.5 changes only the minor component.
    let mut header = bald_pe_gnu_defaults::header(pe_args, machine, &objects, strip_all);
    // `.drectve` /SUBSYSTEM and /STACK replace the command line's; a
    // subsystem version sets the OS version too.
    if let Some(version) = settings.subsystem_version {
        header.subsystem_version = version;
        header.os_version = version;
    }
    let mut stack_reserve = settings.stack_reserve.unwrap_or(header.stack_reserve);
    let mut stack_commit = settings.stack_commit.unwrap_or(pe_args.stack_commit);
    let release = pe_args.release || settings.release;
    let mut heap_reserve = pe_args.heap_reserve;
    let mut heap_commit = pe_args.heap_commit;
    let mut image_version = header.image_version;
    if let Some(definition) = &module_definition {
        if let Some(value) = definition.image_base.filter(|&value| value != 0) {
            image_base = Some(value);
        }
        override_sizes(definition.stack, &mut stack_reserve, &mut stack_commit);
        override_sizes(definition.heap, &mut heap_reserve, &mut heap_commit);
        if let Some((major, minor)) = definition.image_version {
            if major != 0 {
                image_version.0 = major;
            }
            if minor != 0 {
                image_version.1 = minor;
            }
        }
    }
    // What patches record of the archives is worked out alongside the link,
    // which receives it when it records its state.
    let (archive_sender, archive_receiver) = (incremental
        && input_context.cache_read().is_enabled())
    .then(std::sync::mpsc::channel)
    .unzip();
    // A patch would leave the checksum, hashed timestamp, function order and
    // hot-patch padding stale: these links are always full.
    // Patching knows x64 and ARM64 images only: a 32-bit link is full.
    let incremental = incremental
        && !i386
        && !release
        && !pe_args.repro
        && pe_args.order.is_empty()
        && function_pad_min == 0;
    // A MinGW link auto-imports where a reference needed it.
    let auto_import = pe_args.auto_import || !auto_import_names.is_empty();
    let mut opts = PeOptions {
        auto_import,
        ignore_local_imports: pe_args.ignore_local_imports,
        runtime_pseudo_reloc: pe_args.runtime_pseudo_reloc,
        auto_import_symbols: auto_import_names,
        incremental,
        incremental_record: input_context.cache_read().is_enabled() && !auto_import,
        // Loose objects, and the archive members recent patches found
        // changed, get growth slots and patch records.
        incremental_inputs: incremental.then(|| {
            let loose: rustc_hash::FxHashSet<_> = paths
                .iter()
                .map(|path| {
                    bald_input_name::stable_input_name(&path.display().to_string()).into_owned()
                })
                .collect();
            let hot = relink::hot_objects(input_context);
            // Every loose object recorded in detail, with growth slots, costs
            // tens of KiB of state and image each: Chromium links 20,000.
            // Past a few thousand only the objects recent patches changed
            // are; the rest are recorded where they lie, which a first edit
            // rebuilds from.
            let loose_hot = loose.len() <= MAX_DETAILED_LOOSE_OBJECTS;
            objects
                .iter()
                .filter(|object| {
                    (loose_hot && loose.contains(&object.name)) || hot.contains(&object.name)
                })
                .map(|object| object.name.clone())
                .collect()
        }),
        incremental_archives: archive_receiver.map(std::sync::Mutex::new),
        incremental_reserve_scales: if incremental {
            relink::reserve_scales(input_context)
        } else {
            Vec::new()
        },
        entry,
        entry_fallback: (!pe_args.lld_link).then_some(requested_entry != "_start"),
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
        os_version: header.os_version,
        image_version,
        subsystem_version: header.subsystem_version,
        type_server_dir: output.parent().map(std::path::Path::to_path_buf),
        pdb_path: pe_args.pdb.as_ref().map(|path| {
            lld_options::pdb_record_path(
                path,
                pe_args.pdb_alt_path.as_deref(),
                output,
                pe_args.lld_link,
            )
        }),
        pdb_page_size: pe_args.pdb_page_size,
        pdb_environment: pe_args.pdb.as_ref().map(|pdb| {
            lld_options::pdb_environment(pdb, pe_args.pdb_source_path.as_deref(), inputs)
        }),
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
        ex_dll_characteristics: pe_args.ex_dll_characteristics,
        // GNU ld's --disable-reloc-section leaves a DLL's relocations.
        fixed: pe_args.fixed && (pe_args.lld_link || !dll),
        dynamic_base: pe_args.dynamic_base.unwrap_or(!pe_args.fixed),
        nx_compat: pe_args.nx_compat,
        // A 32-bit image has no 64-bit address space to randomize in.
        high_entropy_va: pe_args.high_entropy_va && !i386,
        file_characteristics: lld_options::file_characteristics(pe_args) | header.characteristics,
        dll_characteristics: lld_options::dll_characteristics(pe_args, dll),
        checksum: release,
        repro: pe_args.repro,
        function_pad_min,
        dependent_load_flags: pe_args.dependent_load_flags,
        force_unresolved: pe_args.force_unresolved,
        force_multiple: pe_args.force_multiple,
        duplicate_weak: (pe_args.lld_link
            && !pe_args.allow_duplicate_weak.unwrap_or(pe_args.lld_mingw))
        .then_some(pe_args.force_multiple),
        order: pe_args.order.clone(),
        separate_debug_directory: pe_args.no_dbg_dir_merge,
        // GNU ld's `--build-id` writes the record lld-link's /BUILD-ID does.
        build_id: pe_args.build_id || (!pe_args.lld_link && gnu_build_id.is_some()),
        build_id_guid: gnu_build_id.flatten().filter(|_| !pe_args.lld_link),
        gnu_debug_directory: !pe_args.lld_link,
        debug_record: pe_args.lld_link && pe_args.debug_directory,
        require_entry: pe_args.lld_link && !pe_args.no_entry,
        call_graph_profile_sort: pe_args.call_graph_profile_sort,
        call_graph_order: pe_args.call_graph_order.clone(),
        guard_cf: pe_args.guard_cf,
        // lld-link's: on for x86 unless MinGW (GNU ld writes no table).
        safe_seh: i386 && pe_args.lld_link && pe_args.safe_seh.unwrap_or(!pe_args.lld_mingw),
        gnu_symbols: !pe_args.lld_link,
        // GNU ld's unless `-s`; lld-link's with /DEBUG:DWARF or SYMTAB.
        coff_symbols: if pe_args.lld_link {
            pe_args.debug_symtab
        } else {
            !strip_all
        },
        // lld-link's unless some /DEBUG value is DWARF.
        warn_long_section_names: pe_args.lld_link && !pe_args.debug_dwarf_given,
        short_section_names: pe_args.short_section_names,
        dos_stub: pe_args.stub.as_deref().map(dos_stub).transpose()?,
        // As lld-link: a file that cannot be read is skipped, with a warning.
        print_symbol_order: pe_args.print_symbol_order.clone(),
        pdb_streams: (pe_args.pdb_streams.iter())
            .filter_map(|(name, path)| match std::fs::read(path) {
                Ok(bytes) => Some((name.clone(), bytes)),
                Err(_) => {
                    warnings.push(format!("Cannot open input file: {}", path.display()));
                    None
                }
            })
            .collect(),
        section_layout: match &pe_args.section_layout {
            Some(path) => section_layout(path, &mut warnings)?,
            None => Vec::new(),
        },
        discard_local_symbols: !pe_args.lld_link && discard_locals,
        retain_symbols: retain_symbols
            .filter(|_| !pe_args.lld_link)
            .map(<[_]>::to_vec),
        writable_text: !pe_args.lld_link && omagic,
        no_seh: i386 && pe_args.no_seh,
        guard_longjmp: pe_args.guard_longjmp,
        guard_ehcont: pe_args.guard_ehcont,
        delay_load: pe_args.delay_load.clone(),
        collect_export_metadata: pe_args.out_implib.is_some() || pe_args.output_def.is_some(),
        base_file: pe_args.base_file.is_some(),
        export_all_symbols: pe_args.export_all_symbols,
        auto_export_all: dll
            && (!pe_args.lld_link || pe_args.lld_mingw)
            && !pe_args.exclude_all_symbols,
        stdcall: bald_pe_write_types::StdcallExports {
            msvc: pe_args.lld_link,
            ..pe_args.stdcall
        },
        excluded_symbols,
        excluded_libraries: pe_args.excluded_libraries.clone(),
        excluded_modules: pe_args.excluded_modules.clone(),
        exports: explicit_exports,
        large_address_aware: pe_args.large_address_aware.unwrap_or(!i386),
        allow_multiple_definition,
        // An incremental link keeps what /OPT:REF would drop, so a later
        // edit may call anything its linked members define and patch.
        // (link.exe instead gives up /INCREMENTAL for /OPT:REF.)
        gc_sections: gc_sections && !incremental,
        icf,
        map_names: (!map_files.is_empty()).then(|| bald_pe_map::display_names(&objects, &paths)),
        pdb_names: pe_args.pdb.is_some().then(|| {
            let base = pe_args
                .pdb_source_path
                .as_ref()
                .map(|path| path.to_string_lossy());
            bald_pe_map::pdb_names(&objects, &paths, base.as_deref())
        }),
        map_demangle: pe_args.demangle,
        lld_map: !lld_map_files.is_empty(),
        msvc_map: !msvc_map_files.is_empty(),
        map_exports: pe_args.map_exports,
        ..Default::default()
    };
    if let Some(image_base) = image_base {
        ensure!(
            !i386 || image_base <= u64::from(u32::MAX),
            "image base {image_base:#x} does not fit a 32-bit image"
        );
        opts.image_base = image_base;
    } else if dll && pe_args.auto_image_base && !pe_args.lld_link {
        opts.image_base = auto_image_base(&name.to_string_lossy(), i386);
    } else if dll {
        // The DLL defaults of lld-link and GNU ld; EXEs keep 0x140000000,
        // or 0x400000 for i386.
        opts.image_base = if i386 { 0x1000_0000 } else { 0x1_8000_0000 };
    } else if i386 {
        opts.image_base = 0x40_0000;
    }
    for name in lld_options::missing_order_symbols(&objects, &pe_args.order) {
        warnings.push(format!("/order: missing symbol: {name} [LNK4037]"));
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
            bald_output_io::OutputMode::Executable,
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
                        if bald_input_probe::is_file(input_context.cache_recorder(), &path) {
                            mmap_input(input_context, &path)?;
                            break;
                        }
                    }
                }
            }
        }
    }
    relink::forget_state(input_context);
    let linked = std::thread::scope(|scope| -> Result<_> {
        if let Some(sender) = archive_sender {
            let (paths, datas, delay_load) = (&paths, &datas, &pe_args.delay_load);
            scope.spawn(move || {
                let _ = sender.send(bald_pe_incr_archive::record(paths, datas, delay_load));
            });
        }
        Ok(if let Some(path) = &pe_args.pdb {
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
        })
    })?;
    timer.phase("pe-link");
    let warnings: Vec<String> = warnings
        .into_iter()
        .chain(linked.warnings.clone())
        .collect();
    for warning in &warnings {
        diagnostics.warn(format_args!("{warning}"));
    }
    if let Some(cache) = input_context.cache_read().cache_path() {
        bald_pe_relink_warnings::save(cache, &warnings);
    }
    if let Some(path) = &pe_args.full_path_rsp {
        bald_output_io::write_artifact(
            path,
            &lld_options::full_path_rsp(&paths),
            output_transaction,
        )
        .with_context(|| format!("cannot create {}", path.display()))?;
    }
    if let Some(path) = bald_pe_driver_types::manifest_path(pe_args, name) {
        let manifest = resources::default_manifest(&objects, pe_args)?;
        bald_output_io::write_artifact(&path, manifest.as_bytes(), output_transaction)
            .with_context(|| format!("cannot create manifest {}", path.display()))?;
    }
    for (map, paths) in [
        (&linked.map, lld_map_files),
        (&linked.msvc_map, msvc_map_files),
    ] {
        for path in paths.iter().filter(|_| map.is_some()) {
            bald_output_io::write_artifact(path, map.as_deref().unwrap(), output_transaction)
                .with_context(|| format!("cannot create map file {}", path.display()))?;
        }
    }
    if let (Some(path), Some(rvas)) = (&pe_args.base_file, &linked.base_relocations) {
        let bytes: Vec<u8> = rvas.iter().flat_map(|rva| rva.to_le_bytes()).collect();
        bald_output_io::write_artifact(path, &bytes, output_transaction)
            .with_context(|| format!("cannot create base file {}", path.display()))?;
    }
    if let Some(path) = &pe_args.output_def {
        bald_output_io::write_artifact(
            path,
            &if pe_args.lld_output_def {
                lld_link_definition_file(&linked.exports)
            } else {
                definition_file(dll.then_some(opts.dll_name.as_str()), &linked.exports)
            },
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
            &if pe_args.lld_link {
                let mingw = pe_args.stdcall.mingw;
                lld_link_import_library(opts.machine, &import_name, &linked.exports, mingw)?
            } else {
                let modules = implib_modules(&objects, &pe_args.excluded_modules);
                let extras = bald_pe_implib::GnuExtras { objects: &modules };
                bald_pe_implib::gnu_import_library(
                    opts.machine,
                    &opts.dll_name,
                    &linked.exports,
                    extras,
                )?
            },
            output_transaction,
        )
        .with_context(|| format!("cannot create import library {}", path.display()))?;
    }
    if !overlap_image || linked.image.len() > MAX_PARALLEL_IMAGE_BYTES {
        bald_output_io::write_file(
            output,
            &linked.image,
            output_transaction,
            bald_output_io::OutputMode::Executable,
        )?;
    }
    // The image is final: where the cache needs its digest, hash it here.
    if let Some(digests) = bald_input_cache_state::output_digests(input_context.cache_read()) {
        digests.note_written(output, &[&linked.image]);
    }
    if let Some(bytes) = &linked.incremental_state
        && let Err(why) = relink::save_state(input_context, bytes, linked.incremental_uses.as_ref())
    {
        diagnostics.warn(format_args!("{why}"));
    }
    if let Some(bytes) = &linked.incremental {
        relink::save_patch(input_context, bytes);
        // Once committed, keep the outputs for a relink after rustc deletes them.
        if let Some(cache) = input_context.cache_read().cache_path() {
            let (output, pdb, cache) = (
                output.to_path_buf(),
                pe_args.pdb.clone(),
                cache.to_path_buf(),
            );
            input_context.defer(move |_| relink::retain_outputs(&output, pdb.as_deref(), &cache));
        }
    }
    timer.phase("pe-write");
    Ok(())
}

/// A COFF object of one section, `.CRT$XCV` (after the C++ initializers'
/// `.CRT$XCU`, before the table's end), of 32 null entries.
fn spare_initializers(machine: u16) -> Vec<u8> {
    const ENTRIES: u32 = 32;
    let raw = ENTRIES * 8;
    let mut out = Vec::new();
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(60 + raw).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(b".CRT$XCV");
    for value in [0, 0, raw, 60, 0, 0] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    // Initialized read-only data, 8-byte aligned.
    out.extend_from_slice(&0x4040_0040u32.to_le_bytes());
    out.resize(out.len() + raw as usize, 0);
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}

/// GNU ld's `--enable-auto-image-base` for a 64-bit DLL: a hash of the
/// output name as the command line gave it, in 64 KiB steps above
/// 0x1c0000000, so DLLs built alike rarely ask for the same base.
fn auto_image_base(output: &str, i386: bool) -> u64 {
    let mut hash: u64 = 0;
    let mut len: u64 = 0;
    for &c in output.as_bytes() {
        let c = u64::from(c);
        hash = hash.wrapping_add(c + (c << 17));
        hash ^= hash >> 2;
        len += 1;
    }
    hash = hash.wrapping_add(len + (len << 17));
    hash ^= hash >> 2;
    // GNU ld's pe.em and pep.em: the 32-bit range is smaller.
    if i386 {
        0x6150_0000 + ((hash << 16) & 0x0ffc_0000)
    } else {
        0x1_c000_0000 + ((hash << 16) & 0x1_ffff_0000)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn auto_image_base_matches_gnu_ld() {
        // Bases x86_64-w64-mingw32-ld 2.42 gave these output names.
        assert_eq!(super::auto_image_base("nd-ld.dll", false), 0x3_8404_0000);
        assert_eq!(
            super::auto_image_base("/tmp/mingw/sub-name.dll", false),
            0x3_b4a6_0000
        );
    }
}

/// lld-link's `/STUB:file`, which must be a DOS program of 64 bytes or
/// more, as link.exe requires.
fn dos_stub(path: &std::path::Path) -> Result<Vec<u8>> {
    let stub = std::fs::read(path).with_context(|| format!("could not open {}", path.display()))?;
    ensure!(
        stub.len() >= 64,
        "/stub: stub must be greater than or equal to 64 bytes: {}",
        path.display()
    );
    ensure!(
        stub.starts_with(b"MZ"),
        "/stub: invalid DOS signature: {}",
        path.display()
    );
    Ok(stub)
}

/// The objects `--exclude-modules-for-implib` names, with their defined
/// external names, which the import library carries whole, as GNU ld does.
fn implib_modules<'a>(
    objects: &[coff::CoffObject<'a>],
    modules: &[String],
) -> Vec<(String, &'a [u8], Vec<Vec<u8>>)> {
    let filter = bald_pe_write_plan::export_filter::AutoExportFilter {
        modules,
        ..Default::default()
    };
    (objects.iter())
        .filter(|object| !modules.is_empty() && filter.module(&object.name))
        .map(|object| {
            let member = (object.name.strip_suffix(')'))
                .and_then(|inner| inner.rsplit_once('(').map(|(_, member)| member))
                .unwrap_or(&object.name);
            let defined = (object.symbols.iter())
                .filter(|symbol| {
                    symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number != 0
                })
                .map(|symbol| object.symbol_name(symbol).to_vec())
                .collect();
            (member.to_owned(), object.data, defined)
        })
        .collect()
}

/// lld-link's `/SECTIONLAYOUT:file`: a section name per line (the first
/// word; blank lines skipped), each once, with lld-link's warning for a
/// repeated one.
fn section_layout(path: &std::path::Path, warnings: &mut Vec<String>) -> Result<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not open {}", path.display()))?;
    let mut names: Vec<Vec<u8>> = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let name = line.split(' ').next().unwrap_or(line).as_bytes().to_vec();
        if names.contains(&name) {
            warnings.push(format!(
                "duplicate section '{}' in section layout file, ignoring",
                String::from_utf8_lossy(&name)
            ));
            continue;
        }
        names.push(name);
    }
    Ok(names)
}
