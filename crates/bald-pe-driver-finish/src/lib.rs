use anyhow::{Context, Result, ensure};
use bald_coff as coff;
use bald_input_file_name::of_path as native_name;
use bald_input_load::{InputContext, mmap_input};
use bald_pe_driver_directives as directives;
use bald_pe_driver_types::LoadedInputs;
use bald_pe_driver_types::{GnuBuildId, LinkRequest};
use bald_pe_implib::{driver_definition_file, lld_link_import_library};
use bald_pe_incr_files as relink_files;
use bald_pe_resources::resources;
use bald_pe_write_link::{link_with_outputs_timed, link_with_pdb_output_timed, link_with_pdb_timed};
use bald_pe_write_plan::{PeOptions, SUBSYSTEM_CONSOLE};
use bstr::BString;
use rayon::iter::{IntoParallelRefMutIterator as _, ParallelIterator as _};
mod lld_options;
use bald_pe_definition_types::override_sizes;
const MAX_DETAILED_LOOSE_OBJECTS: usize = 4096;
pub fn finish<'link>(
    input_context: &InputContext<'link>,
    request: LinkRequest<'_, '_>,
    loaded: LoadedInputs<'link>,
    timer: &mut bald_timing::Timer,
) -> Result<()> {
    let map_files = request.map_files();
    let msvc_map_file = request.options.map.as_deref();
    let (msvc_map_files, lld_map_files): (Vec<&std::path::Path>, Vec<_>) =
        map_files.iter().partition(|path| Some(**path) == msvc_map_file);
    let LinkRequest {
        output,
        output_name: name,
        output_transaction,
        entry: requested_entry,
        shared: dll,
        mut image_base,
        allow_multiple_definition,
        noinhibit_exec,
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
        stats,
        ld_lld,
        ..
    } = request;
    // Refuse a map that would replace an input before the image is written:
    // reusing the previous output's file consumes it. Maps are small and
    // rare, unlike the PDB, whose early check would rescan every input.
    for map in &map_files {
        output_transaction.check_artifact(map)?;
    }
    let command_dll = dll;
    let dll = dll
        || !pe_args.lld_link
            && !ld_lld
            && loaded.module_definition.as_ref().is_some_and(|definition| definition.library);
    let default_implib = (pe_args.lld_link && !pe_args.lld_mingw && !dll)
        .then(|| output.with_extension("lib"))
        .filter(|path| path != output && !pe_args.no_implib && pe_args.out_implib.is_none());
    let out_implib = pe_args.out_implib.as_ref().or(default_implib.as_ref());
    let LoadedInputs {
        mut objects,
        imports,
        entry,
        paths,
        response_paths,
        datas,
        thin_paths: _,
        resource_paths,
        type_server_inputs,
        module_definition,
        explicit_exports,
        auto_import_names,
        auto_import_linear,
        runtime_relocator_known,
        auto_export_exclusions,
        subsystem: inferred_subsystem,
        settings,
        warnings: load_warnings,
        lto_emitted: _,
        implicit_assignments,
    } = loaded;
    ensure!(
        !ld_lld || module_definition.as_ref().is_none_or(|definition| definition.excluded_symbols.is_empty()),
        "unknown module-definition directive EXCLUDE_SYMBOLS"
    );
    directives::validate(&objects, !pe_args.lld_link && !ld_lld, pe_args.native_msvc, diagnostics)?;
    let mut excluded_symbols = pe_args.excluded_symbols.clone();
    directives::excluded_symbols(&objects, &mut excluded_symbols);
    if !pe_args.lld_link
        && !ld_lld
        && let Some(definition) = &module_definition
    {
        excluded_symbols
            .extend(definition.excluded_symbols.iter().map(|name| bald_input_file_name::encode(name).into_owned()));
    }
    if pe_args.lld_link || ld_lld {
        objects.par_iter_mut().for_each(|object| {
            for section in 0..object.sections.len() {
                if object.sections[section].characteristics & bald_coff_types::IMAGE_SCN_LNK_INFO != 0 {
                    object.discard_section(section);
                }
            }
        });
    }
    let output_name =
        name.file_name().map_or_else(|| BString::from("a.dll"), |name| BString::from(name.as_encoded_bytes()));
    let definition_name =
        module_definition.as_ref().and_then(|definition| definition.image_name(!pe_args.lld_link && !ld_lld, dll));
    let import_name = definition_name.clone().unwrap_or_else(|| output_name.clone());
    let dll_name = if pe_args.lld_link || ld_lld { output_name } else { import_name.clone() };
    let subsystem = match settings.subsystem(pe_args.subsystem) {
        Some(subsystem) => subsystem.0,
        // lld-link infers it from main, wmain, WinMain or wWinMain.
        None if pe_args.lld_link => inferred_subsystem.context("subsystem must be defined")?,
        None if ld_lld && dll => bald_pe_write_plan::SUBSYSTEM_GUI,
        None => SUBSYSTEM_CONSOLE,
    };
    // GNU ld keeps DWARF unless stripping; lld-link with /DEBUG.
    if if pe_args.lld_link { pe_args.debug_dwarf } else { !strip_debug && !strip_all } {
        for object in &mut objects {
            object.keep_dwarf();
        }
    }
    if !pe_args.lld_link && !ld_lld {
        for object in &mut objects {
            let machine = object.header.machine;
            for section in &mut object.sections {
                let ch = section.characteristics;
                section.characteristics = bald_coff_types::gnu_default_alignment(ch, machine).unwrap_or(ch);
            }
        }
    }
    let machine = objects
        .iter()
        .map(|o| o.header.machine)
        .find(|&machine| machine != 0)
        .or(pe_args.machine)
        .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
    let i386 = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    if !pe_args.lld_link && !ld_lld {
        ensure!(!i386 || pe_args.gnu_emulation_options & 1 == 0, "unrecognized option: --high-entropy-va");
        ensure!(i386 || pe_args.gnu_emulation_options & 2 == 0, "unrecognized option: --large-address-aware");
    }

    if (pe_args.lld_link || ld_lld) && !request.wrap.is_empty() {
        for bytes in bald_pe_command_symbols::import_wrap::objects(
            &objects,
            imports.iter().map(|import| import.name.as_slice()),
            request.wrap,
            machine,
        )? {
            let bytes = input_context.storage().retain(bytes);
            objects.push(coff::CoffObject::parse("<wrap import>", bytes)?);
        }
    }
    if (pe_args.lld_link || ld_lld) && !auto_import_names.is_empty() {
        let aliases = bald_pe_driver_extract::auto_import::refptr_aliases(&mut objects, &auto_import_names);
        if !aliases.is_empty() {
            let bytes = bald_pe_driver_extract::auto_import::object(machine, &aliases)?;
            let bytes = input_context.storage().retain(bytes);
            objects.push(coff::CoffObject::parse("<auto-import refptr>", bytes)?);
        }
    }
    if pe_args.support_old_code
        && !matches!(
            machine,
            bald_coff_types::IMAGE_FILE_MACHINE_AMD64
                | bald_coff_types::IMAGE_FILE_MACHINE_I386
                | bald_coff_types::IMAGE_FILE_MACHINE_ARM64
        )
    {
        return Err(bald_error::unsupported(
            "--support-old-code requires ARM/Thumb interworking support for this target",
        ));
    }
    // GNU ld's own naming, where these change nothing, is all Bald has:
    // i386 C names with a leading underscore, other machines' without.
    if let Some(underscore) = pe_args.leading_underscore
        && underscore != i386
        && machine != bald_coff_types::IMAGE_FILE_MACHINE_AMD64
    {
        return Err(bald_error::unsupported(format!(
            "--{}leading-underscore is not supported: Bald names {} C symbols {} a leading underscore",
            if underscore { "" } else { "no-" },
            if i386 { "i386" } else { "this machine's" },
            if i386 { "with" } else { "without" },
        )));
    }
    if let Some(expected) = pe_args.machine {
        ensure!(machine == expected, "input machine {machine:#x} does not match /MACHINE {expected:#x}");
    }
    let mut warnings = load_warnings;
    bald_pe_option_warnings::collect(&objects, pe_args, ld_lld, &mut warnings);
    let resource_data = resources::build(
        &resource_paths,
        &mut objects,
        pe_args,
        machine,
        (dll, ld_lld),
        input_context.cache_recorder(),
        &mut warnings,
    )?;
    let function_pad_min = lld_options::function_padding(&mut objects, pe_args, machine)?;
    timer.phase("pe-resources");
    // The objects outlive this function (see `defer_incremental_record`), and so do their bytes.
    let resource_data = resource_data.map(|data| input_context.storage().retain(data));
    if let Some(data) = resource_data {
        objects.push(coff::CoffObject::parse(bald_coff_types::SyntheticObject::Resources.name(), data)?);
    }
    // Spare initializer-table entries a patch may give a new static
    // initializer: null entries, which the CRT's table walk skips.
    let spare_data = (incremental
        && objects
            .iter()
            .any(|object| (0..object.sections.len()).any(|si| object.section_name_at(si).starts_with(b".CRT$XC"))))
    .then(|| input_context.storage().retain(spare_initializers(machine)));
    if let Some(data) = spare_data {
        objects.push(coff::CoffObject::parse(bald_coff_types::SyntheticObject::Incremental.name(), data)?);
    }
    // lld-link parses ordinary PE header options before `/DEF`, then applies
    // each nonzero definition-file field independently. Thus a definition
    // reserve can replace `--stack` while an omitted commit keeps the command
    // line's commit, and VERSION 0.5 changes only the minor component.
    let mut header = bald_pe_gnu_defaults::header(pe_args, machine, &objects, strip_all, ld_lld);
    // `.drectve` /SUBSYSTEM and /STACK replace the command line's; a
    // subsystem version sets the OS version too.
    if let Some(version) = settings.subsystem_version {
        header.subsystem_version = version;
        header.os_version = version;
    }
    let mut stack_reserve = settings.stack_reserve.unwrap_or(header.stack_reserve);
    let mut stack_commit = settings.stack_commit.unwrap_or(pe_args.stack_commit);
    // BFD writes a checksum for every GNU-personality image.
    let release = pe_args.release || settings.release || (!pe_args.lld_link && !ld_lld);
    let mut heap_reserve = pe_args.heap_reserve;
    let mut heap_commit = pe_args.heap_commit;
    let mut image_version = header.image_version;
    if let Some(definition) = &module_definition {
        if let Some(value) = definition.image_base.filter(|&value| value != 0) {
            image_base = Some(value);
        }
        // GNU ld: the command line's sizes win, and VERSION sets nothing.
        // A `/DEF:` file keeps lld-link's precedence.
        let gnu = !pe_args.lld_link && !ld_lld && pe_args.definitions.is_empty();
        let unset = |bit: u8| !gnu || pe_args.gnu_explicit & bit == 0;
        if unset(bald_args_pe::explicit::STACK_RESERVE) {
            override_sizes(definition.stack, &mut stack_reserve, &mut stack_commit, gnu);
        }
        if unset(bald_args_pe::explicit::HEAP_RESERVE) {
            override_sizes(definition.heap, &mut heap_reserve, &mut heap_commit, gnu);
        }
        if let Some((major, minor)) = definition.image_version.filter(|_| !gnu) {
            if major != 0 {
                image_version.0 = major;
            }
            if minor != 0 {
                image_version.1 = minor;
            }
        }
    }
    if !pe_args.lld_link && !ld_lld {
        directives::override_gnu_sizes(
            &settings,
            i386,
            (&mut stack_reserve, &mut stack_commit),
            (&mut heap_reserve, &mut heap_commit),
        );
    }
    // What patches record of the archives is worked out alongside the link,
    // which receives it when it records its state.
    let (archive_sender, archive_receiver) =
        (incremental && input_context.cache_read().is_enabled()).then(std::sync::mpsc::channel).unzip();
    // A patch would leave the checksum, hashed timestamp, function order and
    // hot-patch padding stale: these links are always full.
    let incremental = incremental
        && !(pe_args.release || settings.release)
        && !pe_args.repro
        && pe_args.order.is_empty()
        && function_pad_min == 0;
    // A MinGW link auto-imports where a reference needed it.
    let auto_import = pe_args.auto_import || !auto_import_names.is_empty();
    let mut opts = PeOptions {
        script_sections: bald_pe_driver_types::with_implicit_assignments(request.script_sections, implicit_assignments),
        section_starts: request.section_starts.to_vec(),
        command_absolute_values: bald_pe_command_symbols::absolute::wide_values(request.defsyms),
        replan: bald_relink_reuse::Session::open_derived(input_context.cache_read(), bald_relink_reuse::ReuseStore::Pe),
        auto_import,
        ignore_local_imports: pe_args.ignore_local_imports(),
        runtime_pseudo_reloc: pe_args.runtime_pseudo_reloc,
        runtime_relocator_known,
        auto_import_symbols: auto_import_names,
        incremental,
        incremental_record: input_context.cache_read().is_enabled(),
        incremental_generation: input_context.cache_recorder().next_generation(),
        // Loose objects, and the archive members recent patches found
        // changed, get growth slots and patch records.
        incremental_inputs: incremental.then(|| {
            let loose: rustc_hash::FxHashSet<_> =
                paths.iter().map(|path| bald_input_name::stable_input_name(&native_name(path)).into_owned()).collect();
            let hot = relink_files::hot_objects(input_context);
            // Every loose object recorded in detail costs tens of KiB of state and
            // image; past a few thousand only those recent patches changed are, and
            // the rest are recorded where they lie, which a first edit rebuilds from.
            let loose_hot = loose.len() <= MAX_DETAILED_LOOSE_OBJECTS;
            objects
                .iter()
                .filter(|object| (loose_hot && loose.contains(&object.name)) || hot.contains(&object.name))
                .map(|object| object.name.clone())
                .collect()
        }),
        incremental_archives: archive_receiver.map(std::sync::Mutex::new),
        incremental_reserve_scales: if incremental { relink_files::reserve_scales(input_context) } else { Vec::new() },
        entry,
        gnu_dll_only: pe_args.gnu_dll_only,
        entry_fallback: (!pe_args.lld_link && !ld_lld).then_some(request.entry_explicit || requested_entry != "_start"),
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
        type_server_inputs,
        pdb_path: pe_args.pdb.as_ref().map(|path| {
            bald_pe_write_types::pdb::pdb_record_path(
                path,
                pe_args.pdb_alt_path.as_deref(),
                output,
                pe_args.lld_link || ld_lld,
            )
        }),
        pdb_page_size: pe_args.pdb_page_size,
        pdb_environment: pe_args
            .pdb
            .as_ref()
            .map(|pdb| lld_options::pdb_environment(pdb, pe_args.pdb_source_path.as_deref(), inputs)),
        pdb_source_path: pe_args.pdb_source_path.as_ref().map(|path| native_name(path).into_owned()),
        // lld-link reads Natvis files only into a PDB, skipping with a
        // warning one that cannot be read.
        natvis: (pe_args.natvis.iter())
            .filter(|_| pe_args.pdb.is_some())
            .filter_map(|path| match std::fs::read(path) {
                Ok(bytes) => Some((native_name(path).into_owned(), bytes)),
                Err(_) => {
                    warnings.push(format!("Cannot open input file: {}", path.display()).into());
                    None
                }
            })
            .collect(),
        timestamp: pe_args.timestamp,
        cet_compat: pe_args.cet_compat,
        ex_dll_characteristics: pe_args.ex_dll_characteristics,
        // GNU ld's --disable-reloc-section leaves a DLL's relocations.
        fixed: pe_args.fixed && (pe_args.lld_link || ld_lld || !dll),
        dynamic_base: if ld_lld && machine == bald_coff_types::IMAGE_FILE_MACHINE_ARM64 {
            true
        } else {
            pe_args.dynamic_base.unwrap_or(!pe_args.fixed)
        },
        nx_compat: pe_args.nx_compat,
        // A 32-bit image has no 64-bit address space to randomize in.
        high_entropy_va: pe_args.high_entropy_va && !i386,
        file_characteristics: lld_options::file_characteristics(pe_args) | header.characteristics,
        dll_characteristics: lld_options::dll_characteristics(pe_args, dll, ld_lld),
        checksum: release,
        repro: pe_args.repro,
        function_pad_min,
        dependent_load_flags: pe_args.dependent_load_flags,
        force_unresolved: pe_args.force_unresolved || noinhibit_exec,
        force_multiple: pe_args.force_multiple || noinhibit_exec,
        msvc_weak: pe_args.msvc_weak_defaults(),
        strict_msvc_absolutes: pe_args.native_msvc
            && !(pe_args.force_multiple || noinhibit_exec || allow_multiple_definition),
        duplicate_weak: (pe_args.lld_link && !pe_args.allow_duplicate_weak.unwrap_or(pe_args.lld_mingw))
            .then_some(pe_args.force_multiple),
        order: pe_args.order.clone(),
        separate_debug_directory: pe_args.no_dbg_dir_merge,
        build_id: pe_args.build_id || (!pe_args.lld_link && gnu_build_id.is_some()),
        build_id_guid: gnu_build_id.and_then(GnuBuildId::guid).filter(|_| !pe_args.lld_link && !ld_lld),
        gnu_debug_directory: !pe_args.lld_link || pe_args.lld_mingw,
        debug_record: (ld_lld && (!strip_all && !strip_debug || pe_args.pdb.is_some() || gnu_build_id.is_some()))
            || (pe_args.lld_link && pe_args.debug_directory),
        require_entry: (pe_args.lld_link || ld_lld) && !pe_args.no_entry,
        call_graph_profile_sort: pe_args.call_graph_profile_sort,
        call_graph_order: pe_args.call_graph_order.clone(),
        call_graph_order_file: pe_args.call_graph_order_file,
        guard_cf: pe_args.guard_cf,
        // lld-link's: on for x86 unless MinGW (GNU ld writes no table).
        safe_seh: i386 && pe_args.lld_link && pe_args.safe_seh.unwrap_or(!pe_args.lld_mingw),
        gnu_symbols: !pe_args.lld_link && !ld_lld,
        gnu_dll: pe_args.gnu_dll,
        gnu_ld: !pe_args.lld_link && !ld_lld,
        leading_underscore: pe_args.leading_underscore,
        mingw_driver: !pe_args.lld_link,
        // MinGW's PDB replaces the COFF symtab unless -S requests it too.
        // GNU ld's unless `-s`; lld-link's with /DEBUG:DWARF or SYMTAB.
        coff_symbols: if pe_args.lld_link {
            pe_args.debug_symtab
        } else if ld_lld {
            !strip_all && (pe_args.pdb.is_none() || strip_debug)
        } else {
            !strip_all
        },
        // lld-link's unless some /DEBUG value is DWARF.
        warn_long_section_names: pe_args.lld_link && !pe_args.debug_dwarf_given,
        mingw_section_names: ld_lld || pe_args.lld_mingw,
        short_section_names: pe_args.short_section_names,
        dos_stub: pe_args.stub.as_deref().map(bald_pe_option_files::dos_stub).transpose()?,
        // As lld-link: a file that cannot be read is skipped, with a warning.
        print_symbol_order: pe_args.print_symbol_order.clone(),
        pdb_streams: (pe_args.pdb_streams.iter())
            .filter_map(|(name, path)| match std::fs::read(path) {
                Ok(bytes) => Some((name.clone(), bytes)),
                Err(_) => {
                    warnings.push(format!("Cannot open input file: {}", path.display()).into());
                    None
                }
            })
            .collect(),
        section_layout: match &pe_args.section_layout {
            Some(path) => bald_pe_option_files::section_layout(path, &mut warnings)?,
            None => Vec::new(),
        },
        discard_local_symbols: !pe_args.lld_link && discard_locals,
        retain_symbols: retain_symbols.filter(|_| !pe_args.lld_link).map(<[_]>::to_vec),
        writable_text: !pe_args.lld_link && omagic,
        no_seh: i386 && pe_args.no_seh,
        guard_longjmp: pe_args.guard_longjmp,
        guard_ehcont: pe_args.guard_ehcont,
        delay_load: pe_args.delay_load.clone(),
        collect_export_metadata: out_implib.is_some() || pe_args.output_def.is_some(),
        base_file: pe_args.base_file.is_some(),
        // GNU ld's --exclude-all-symbols wins in either order; lld-link's does not.
        export_all_symbols: pe_args.export_all_symbols && (ld_lld || pe_args.lld_link || !pe_args.exclude_all_symbols),
        auto_export_all: dll
            && (!pe_args.lld_link || pe_args.lld_mingw)
            && !(pe_args.exclude_all_symbols || pe_args.gnu_dll_only),
        auto_export_eager_members: bald_pe_auto_export::filter::eager_members(&paths, pe_args.lld_link || ld_lld),
        stdcall: bald_pe_write_types::StdcallExports {
            msvc: pe_args.lld_link || ld_lld,
            mingw: pe_args.stdcall.mingw || ld_lld,
            ..pe_args.stdcall
        },
        excluded_symbols,
        excluded_bytes: module_definition
            .as_ref()
            .map_or_else(Vec::new, |definition| definition.excluded_symbols.clone()),
        excluded_raw_symbols: auto_export_exclusions,
        excluded_libraries: pe_args.excluded_libraries.clone(),
        excluded_modules: pe_args.excluded_modules.clone(),
        version_script: request.version_script.cloned(),
        no_default_excludes: pe_args.no_default_excludes,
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
            let base = pe_args.pdb_source_path.as_ref().map(|path| native_name(path));
            bald_pe_map::pdb_names(&objects, &paths, base.as_deref())
        }),
        map_demangle: pe_args.demangle,
        lld_map: !lld_map_files.is_empty(),
        msvc_map: !msvc_map_files.is_empty(),
        map_exports: pe_args.map_exports,
        ..Default::default()
    };
    if let Some(image_base) = image_base {
        ensure!(!i386 || image_base <= u64::from(u32::MAX), "image base {image_base:#x} does not fit a 32-bit image");
        opts.image_base = image_base;
    } else if command_dll && pe_args.auto_image_base && !pe_args.lld_link {
        opts.image_base = bald_pe_write_plan::image_base::auto_image_base(
            &name.to_string_lossy(),
            i386,
            pe_args.auto_image_base_start,
        );
    } else if command_dll {
        // The DLL defaults of lld-link and GNU ld; EXEs keep 0x140000000,
        // or 0x400000 for i386.
        opts.image_base = if i386 { 0x1000_0000 } else { 0x1_8000_0000 };
    } else if i386 || machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64 && !opts.large_address_aware {
        // An x64 EXE restricted to the low 2 GiB needs a usable preferred
        // base even when /FIXED prevents the loader from rebasing it.
        opts.image_base = 0x40_0000;
    }
    for name in
        bald_pe_section_order::order_file::missing_order_symbols(&objects, &pe_args.order, i386, pe_args.lld_mingw)
            .into_iter()
            .filter(|_| !pe_args.ignore_missing_order())
    {
        warnings.push(format!("/order: missing symbol: {name} [LNK4037]").into());
    }
    // Conventional suffixes guarantee distinct final path components even on
    // case-insensitive Windows filesystems and through aliased parent paths.
    // Unusual names and alternate data streams retain serialized output.
    let conventional = |path: &std::path::Path, extensions: &[&str]| {
        path.file_name().is_some_and(|name| !name.to_string_lossy().contains(':'))
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| extensions.iter().any(|allowed| e.eq_ignore_ascii_case(allowed)))
    };
    // Very large images regressed with overlapped writes, so they keep the
    // late-write path. Without a PDB, the image is written while the next
    // patch's state is recorded.
    const MAX_PARALLEL_IMAGE_BYTES: usize = 256 * 1024 * 1024;
    let overlap_image = cfg!(any(windows, target_os = "linux"))
        && rayon::current_num_threads() > 1
        && conventional(output, &["exe", "dll"])
        && (pe_args.pdb.as_ref()).map_or(opts.incremental_record, |path| conventional(path, &["pdb"]));
    let write_image = |image: &[u8]| {
        bald_output_io::write_fresh_file(output, image, output_transaction, bald_output_io::OutputMode::Executable)
    };
    // Compiler PDBs are read during PDB writing: record them for the cache
    // and for reports such as `/reproduce`, which must ship them too.
    if pe_args.pdb.is_some() && (input_context.cache_recorder().is_enabled() || input_context.record_dependencies) {
        for object in &objects {
            let types = object.codeview_types()?;
            if types.is_empty() {
                continue;
            }
            for path in bald_pe_pdb::type_server_search_paths(types, &object.name, opts.type_server_dir.as_deref())? {
                if bald_input_probe::is_file(input_context.cache_recorder(), &path) {
                    mmap_input(input_context, &path)?;
                    break;
                }
            }
        }
    }
    relink_files::forget_state(input_context);
    // Released first, the build need not wait for the next patch's record:
    // a job after the release makes it (`LinkOutput::pending_record`), and
    // it borrows the objects and options until then.
    opts.defer_incremental_record = opts.incremental_record && bald_input_cache_io::output_digest::forked();
    // SAFETY: neither drops by reading what it borrows; the inputs outlive
    // the link's storage, which holds both until the link ends.
    let (objects, opts): (&'link Vec<coff::CoffObject<'link>>, &'link PeOptions) =
        unsafe { (input_context.storage().retain_borrowed(objects), input_context.storage().retain_borrowed(opts)) };
    // Released first, the archives' record joins the deferred one; worked out
    // beside the link, it took cores and memory bandwidth the link needs.
    let (archive_sender, late_archives) = if opts.defer_incremental_record {
        (None, archive_sender.map(|sender| (sender, paths.clone(), datas.clone(), pe_args.delay_load.clone())))
    } else {
        (archive_sender, None)
    };
    let linked = bald_execution::threads::scope(|scope| -> Result<_> {
        if let Some(sender) = archive_sender {
            let (paths, datas, delay_load) = (&paths, &datas, &pe_args.delay_load);
            let auto_import = opts.auto_import;
            scope.spawn(move || {
                let _ = sender.send(bald_pe_incr_archive::record(
                    paths,
                    datas,
                    delay_load,
                    auto_import,
                    auto_import_linear,
                ));
            });
        }
        Ok(if let Some(path) = &pe_args.pdb {
            let mut write_pdb = |size, populate: &mut dyn FnMut(&mut [u8]) -> Result<()>| {
                bald_output_io::write_pdb_artifact(path, size, output_transaction, populate)
                    .with_context(|| format!("cannot create PDB file {}", path.display()))
            };
            if overlap_image {
                link_with_outputs_timed(
                    objects,
                    &imports,
                    opts,
                    timer,
                    &mut write_pdb,
                    &write_image,
                    MAX_PARALLEL_IMAGE_BYTES,
                )?
            } else {
                link_with_pdb_output_timed(objects, &imports, opts, timer, &mut write_pdb)?
            }
        } else {
            let image: &bald_pe_write_plan::ImageWriter<'_> = &write_image;
            let image = overlap_image.then_some((image, MAX_PARALLEL_IMAGE_BYTES));
            link_with_pdb_timed(objects, &imports, opts, timer, image)?
        })
    })?;
    timer.phase("pe-link");
    if let Some(reuse) = &opts.replan {
        // The deferred record adds to the store: it saves it once done.
        if !opts.defer_incremental_record {
            reuse.save();
        }
        if stats {
            reuse.report();
        }
    }
    let warnings: Vec<bald_pe_warning::Warning> = warnings
        .into_iter()
        .chain(linked.warnings.clone())
        .filter(|warning| {
            !pe_args.ignore_missing_debug() || !matches!(warning, bald_pe_warning::Warning::MissingDebug { .. })
        })
        .collect();
    for warning in &warnings {
        diagnostics.warn(format_args!("{warning}"));
    }
    if let Some(cache) = input_context.cache_read().cache_path() {
        bald_pe_relink_warnings::save(cache, &warnings);
    }
    if let Some(path) = &pe_args.full_path_rsp {
        let inputs = response_paths.as_deref().unwrap_or(&paths);
        bald_output_io::write_artifact(path, &bald_pe_write_types::full_path_rsp(inputs), output_transaction)
            .with_context(|| format!("cannot create {}", path.display()))?;
    }
    let manifest = bald_pe_driver_types::manifest_path(pe_args, name).or_else(|| {
        (pe_args.lld_link
            && !pe_args.manifest_explicit
            && objects.iter().any(|object| {
                object
                    .directive_values(bald_coff_directive_option::DirectiveOption::ManifestDependency)
                    .next()
                    .is_some()
            }))
        .then(|| bald_pe_driver_types::dependency_manifest_path(pe_args, name))
        .flatten()
    });
    if let Some(path) = manifest {
        let manifest = resources::default_manifest(objects, pe_args)?;
        bald_output_io::write_artifact(&path, manifest.as_bytes(), output_transaction)
            .with_context(|| format!("cannot create manifest {}", path.display()))?;
    }
    for (map, paths) in [(&linked.map, lld_map_files), (&linked.msvc_map, msvc_map_files)] {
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
            &if pe_args.lld_output_def || ld_lld {
                bald_pe_implib::image_def::definition_file(&linked.exports, &linked.image)
            } else {
                let mut file = driver_definition_file(
                    definition_name,
                    dll.then_some(opts.dll_name.as_slice()),
                    &linked.exports,
                    (!ld_lld && !pe_args.lld_link).then_some(pe_args.leading_underscore.unwrap_or(i386)),
                    opts.image_base,
                );
                // GNU repeats the input .def's other statements after LIBRARY.
                if let Some(definition) = module_definition.as_ref().filter(|_| !pe_args.lld_link) {
                    let at = if file.starts_with(b"LIBRARY") || file.starts_with(b"NAME") {
                        file.iter().position(|&b| b == b'\n').map_or(file.len(), |n| n + 1)
                    } else {
                        0
                    };
                    file.splice(at..at, definition.gnu_output_def_header());
                }
                file
            },
            output_transaction,
        )
        .with_context(|| format!("cannot create definition file {}", path.display()))?;
    }
    if let Some(path) = out_implib
        && (dll || !linked.exports.is_empty())
    {
        let bytes = if pe_args.lld_link || ld_lld {
            let mingw = pe_args.stdcall.mingw || ld_lld;
            lld_link_import_library(opts.machine, &import_name, &linked.exports, mingw)?
        } else {
            let modules = bald_pe_option_files::implib_modules(objects, &pe_args.excluded_modules);
            let extras = bald_pe_implib::GnuExtras {
                objects: &modules,
                compat: pe_args.compat_implib,
                leading_underscore: pe_args.leading_underscore.unwrap_or(i386),
            };
            bald_pe_implib::gnu_import_library(opts.machine, &opts.dll_name, &linked.exports, extras)?
        };
        if !(incremental || pe_args.debug) || std::fs::read(path).ok().as_deref() != Some(bytes.as_slice()) {
            bald_output_io::write_artifact(path, &bytes, output_transaction)
                .with_context(|| format!("cannot create import library {}", path.display()))?;
        }
    }
    if !overlap_image || linked.image.len() > MAX_PARALLEL_IMAGE_BYTES {
        bald_output_io::write_file(output, &linked.image, output_transaction, bald_output_io::OutputMode::Executable)?;
    }
    if let Some(digests) = bald_input_cache_state::output_digests(input_context.cache_read()) {
        digests.note_written(output, &[&linked.image]);
    }
    let recorded = bald_pe_write_plan::Recorded {
        incremental: linked.incremental,
        state: linked.incremental_state,
        uses: linked.incremental_uses,
    };
    let pending = linked.pending_record.map(|pending| (pending, linked.image, imports));
    let retained = (input_context.cache_read().cache_path())
        .map(|cache| (output.to_path_buf(), pe_args.pdb.clone(), cache.to_path_buf()));
    let auto_import = opts.auto_import;
    input_context.defer_before_cache(move |context| {
        if let Some((sender, paths, datas, delay_load)) = late_archives {
            let _ =
                sender.send(bald_pe_incr_archive::record(&paths, &datas, &delay_load, auto_import, auto_import_linear));
        }
        let recorded = match pending {
            Some((pending, image, imports)) => {
                let recorded = pending(opts, &imports, &image);
                if let Some(reuse) = &opts.replan {
                    reuse.save();
                }
                recorded
            }
            None => recorded,
        };
        let bald_pe_write_plan::Recorded { incremental: patch, state, uses } = recorded;
        if state.is_some() || patch.is_some() {
            context.cache_recorder().record_code_root(opts.incremental_generation);
        }
        let saved = state.as_deref().map(|b| relink_files::save_state(context, b, uses.as_ref(), patch.as_deref()));
        if let (Some(bytes), None | Some(Ok(false) | Err(_))) = (&patch, saved) {
            relink_files::save_patch(context, bytes);
        }
        if patch.is_some()
            && let Some((output, pdb, cache)) = retained
        {
            context.defer(move |_| bald_pe_driver_relink_commit::retain_outputs(&output, pdb.as_deref(), &cache));
        }
    });
    timer.phase("pe-write");
    Ok(())
}
/// A COFF object of one section, `.CRT$XCV` (after the C++ initializers'
/// `.CRT$XCU`, before the table's end), of 32 null entries.
fn spare_initializers(machine: u16) -> Vec<u8> {
    const ENTRIES: u32 = 32;
    let i386 = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let raw = ENTRIES * if i386 { 4 } else { 8 };
    let mut out = Vec::new();
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(60 + raw).to_le_bytes());
    out.extend_from_slice(&u32::from(i386).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(b".CRT$XCV");
    for value in [0, 0, raw, 60, 0, 0] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(if i386 { 0x4030_0040u32 } else { 0x4040_0040 }).to_le_bytes());
    out.resize(out.len() + raw as usize, 0);
    if i386 {
        out.extend_from_slice(b"@feat.00");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[3, 0]);
    }
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}
