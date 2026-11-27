use anyhow::{Context, Result, bail};
use bald_args_common::InputKind;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_UNKNOWN};
use bald_error::implementation::anyhow_context_message as ctx;
use bald_input_format::is_module_definition_input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::CompactArena;
use bald_pe_definition::parse_module_definition;
use bald_pe_definition_types::ModuleDefinition;
use bald_pe_driver_directives as directives;
use bald_pe_driver_entry::{i386_entry, infer_subsystem, main_definitions, mangled_entry};
use bald_pe_driver_extract::extract_coff_inputs;
use bald_pe_driver_extract::{auto_import, stdcall};
use bald_pe_driver_lto::lto;
use bald_pe_driver_paths::inputs::{self, InputMode};
use bald_pe_driver_paths::machine::{library_data_machine, library_file_machine, library_file_mismatch};
use bald_pe_driver_paths::{DefaultLibraryCache, load_unique_inputs, next_pe_default_library};
use bald_pe_driver_types::LinkRequest;
use bald_pe_driver_types::{LoadedInputs, is_gui_subsystem};
use bald_pe_extract_types::{
    COMPACT_INPUT_ARENA_BLOCK, COMPACT_INPUT_ARENA_MIN_FILES, CompletedExtraction, ExportRoots, ExtractionCache,
    MemberRewrite,
};
use bald_pe_write_plan::{SUBSYSTEM_CONSOLE, SUBSYSTEM_GUI};
use std::sync::Arc;
pub fn load<'link>(
    input_context: &InputContext<'link>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<(LoadedInputs<'link>, Option<CompactArena<'link>>)> {
    timer.phase("pe-init");
    let LinkRequest {
        inputs,
        lib_dirs,
        output,
        entry: requested_entry,
        shared: dll,
        llvm_options,
        options: pe_args,
        undefined,
        require_defined,
        wrap,
        defsyms,
        defsym_aliases,
        allow_multiple_definition,
        ..
    } = *request;
    let gnu = !pe_args.lld_link && !request.ld_lld;
    let mut search_dirs = lib_dirs.to_vec();
    if !pe_args.provisional_sysroot_dirs.is_empty() {
        let machine = inputs.iter().find_map(|input| {
            let path = match &input.kind {
                InputKind::File(path) => std::path::Path::new(path.as_ref()),
                InputKind::NativeFile(path) => path.as_path(),
                InputKind::ScriptFile(file) => file.path.as_path(),
                InputKind::Lib(_) | InputKind::Framework(_) => return None,
            };
            library_file_machine(&input_context.resolve(path))
        });
        if let Some(machine) = machine {
            bald_pe_driver_paths::retarget_sysroot(&mut search_dirs, &pe_args.provisional_sysroot_dirs, machine);
        }
    }
    if pe_args.lld_link
        && !pe_args.lld_mingw
        && !pe_args.ignore_env
        && let Some(lib) = bald_env::get(bald_env::Var::Lib)
    {
        search_dirs.extend(bald_input_file_name::split_paths(&lib, b';'));
    }
    let lib_dirs = search_dirs.as_slice();
    let overlay = bald_pe_driver_paths::overlay::read(input_context, pe_args.vfs_overlay.as_deref())?;
    if pe_args.print_search_paths {
        let mut listing = String::from("Library search paths:\n  (cwd)\n");
        for dir in lib_dirs {
            let dir = dir.to_string_lossy();
            let dir = if dir.is_empty() { "(cwd)" } else { &dir };
            listing.push_str(&format!("  {dir}\n"));
        }
        println!("{listing}");
    }
    let mut warnings = Vec::new();
    let side_outputs = request.side_outputs();
    for (i, side) in side_outputs.iter().enumerate() {
        if side.as_path() == output {
            bail!("PE side-output path must differ from the image output path");
        }
        if side_outputs[..i].contains(side) {
            bail!("PE side-output paths must be distinct");
        }
    }
    if pe_args.no_entry && !dll {
        bail!("/noentry must be specified with /dll");
    }
    let wdm = pe_args.driver_wdm && pe_args.lld_link;
    let msvc_entries = pe_args.lld_link && !pe_args.lld_mingw;
    let default_entry = if dll && !msvc_entries {
        "DllMainCRTStartup"
    } else if dll {
        "_DllMainCRTStartup"
    } else if wdm {
        "_NtProcessStartup"
    } else {
        "mainCRTStartup"
    };
    let mut defaulted_entry = !request.entry_explicit && (requested_entry == "_start" || requested_entry == "start");
    let mut requested_entry = requested_entry.to_owned();
    let mut directive_entries = rustc_hash::FxHashSet::default();
    let mut settings;
    let mut entry = if pe_args.no_entry {
        String::new()
    } else if defaulted_entry {
        default_entry.to_string()
    } else {
        requested_entry.to_string()
    };
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut modes = Vec::new();
    let mut module_definition: Option<ModuleDefinition> = None;
    let mut definition_inputs: rustc_hash::FxHashSet<std::path::PathBuf> = Default::default();
    let mut definition_ranges = Vec::new();
    let mut import_definitions = Vec::new();
    let is_file = inputs::file_probe(inputs, overlay.is_none(), input_context.cache_recorder());
    for input in inputs {
        match &input.kind {
            kind @ (InputKind::File(_) | InputKind::ScriptFile(_) | InputKind::NativeFile(_)) => {
                let mut path = match kind {
                    InputKind::File(path) => std::path::PathBuf::from(path.as_ref()),
                    InputKind::ScriptFile(file) => file.path.clone(),
                    InputKind::NativeFile(path) => path.clone(),
                    InputKind::Lib(_) | InputKind::Framework(_) => unreachable!(),
                };
                let obj = (pe_args.lld_link || request.ld_lld) && !path.as_os_str().as_encoded_bytes().contains(&b'.');
                if overlay.is_none()
                    && (!(pe_args.lld_link || request.ld_lld) || !path.is_absolute())
                    && (pe_args.lld_link
                        || request.ld_lld
                        || (path.extension()).is_some_and(|ext| ext.eq_ignore_ascii_case("lib")))
                    && !is_file(&path)
                    && let Some(found) = std::iter::once(std::path::Path::new(""))
                        .chain(lib_dirs.iter().map(std::path::PathBuf::as_path))
                        .find_map(|dir| {
                            let mut found = dir.join(&path).into_os_string();
                            (is_file(found.as_ref())
                                || obj && {
                                    found.push(".obj");
                                    is_file(found.as_ref())
                                })
                            .then_some(found)
                        })
                {
                    path = found.into();
                }
                if let Some(overlay) = &overlay {
                    path = bald_pe_driver_paths::overlay::find_file(
                        &path,
                        lib_dirs,
                        overlay,
                        input_context.cache_recorder(),
                    );
                }
                if !input.binary && is_module_definition_input(&pe_args.definitions, &path) {
                    let data = mmap_input(input_context, &path).map_err(|e| {
                        let path = path.display();
                        ctx(e, format!("cannot read module-definition file {path}"))
                    })?;
                    let next = parse_module_definition(&path.display().to_string(), data, gnu)?;
                    if gnu {
                        bald_pe_dll_import::deferred::record(&mut import_definitions, &path, &next.imports);
                        let start = module_definition.as_ref().map_or(0, |d| d.exports.len());
                        definition_ranges.push((path.clone(), start..start + next.exports.len()));
                        definition_inputs.insert(path.clone());
                        paths.push(path);
                        modes.push(inputs::mode(input, pe_args.whole_archive_all));
                    }
                    if gnu && let Some(old) = module_definition.as_mut() {
                        old.merge(next);
                    } else {
                        module_definition = Some(next);
                    }
                } else {
                    paths.push(path);
                    modes.push(inputs::mode(input, pe_args.whole_archive_all));
                }
            }
            InputKind::Framework(name) => {
                bail!("-framework {name} is a Mach-O option, but this is a PE link")
            }
            InputKind::Lib(name) => {
                let candidates: Vec<String> = match name.strip_prefix(':') {
                    Some(file) => vec![file.to_string()],
                    None if input.link_static => {
                        vec![format!("lib{name}.a"), format!("{name}.lib")]
                    }
                    None => {
                        let mut candidates = vec![
                            format!("lib{name}.dll.a"),
                            format!("{name}.dll.a"),
                            format!("lib{name}.a"),
                            format!("{name}.lib"),
                        ];
                        if gnu {
                            candidates.push(format!("lib{name}.lib"));
                        }
                        // Then the DLL itself, which GNU ld links directly.
                        if !pe_args.lld_link {
                            if let Some(prefix) = &pe_args.dll_search_prefix {
                                candidates.push(format!("{prefix}{name}.dll"));
                            }
                            candidates.push(format!("lib{name}.dll"));
                            candidates.push(format!("{name}.dll"));
                        }
                        candidates
                    }
                };
                // GNU ld skips a library for another machine and searches on.
                let machine = pe_args.machine.filter(|_| !pe_args.lld_link);
                let mut probe = |d: &std::path::Path, cand: &str| {
                    let p = d.join(cand);
                    let p = match &overlay {
                        Some(overlay) => {
                            overlay.resolve(&p, |path| bald_input_probe::exists(input_context.cache_recorder(), path))
                        }
                        None => p,
                    };
                    if bald_input_probe::exists(input_context.cache_recorder(), &p) {
                        if machine.is_some() && library_file_mismatch(&input_context.resolve(&p), machine) {
                            let warning = format!("skipping incompatible {} when searching for -l{name}", p.display());
                            warnings.push(warning.into());
                            return None;
                        }
                        return Some(p);
                    }
                    None
                };
                let found = if input.link_static && gnu && !name.starts_with(':') {
                    candidates.iter().find_map(|cand| lib_dirs.iter().find_map(|dir| probe(dir, cand)))
                } else {
                    lib_dirs.iter().find_map(|dir| candidates.iter().find_map(|cand| probe(dir, cand)))
                };
                match found {
                    Some(p) => paths.push(p),
                    None => bail!("cannot find -l{name}"),
                }
                modes.push(inputs::mode(input, pe_args.whole_archive_all));
            }
        }
    }
    let compact_arena = (paths.len() >= COMPACT_INPUT_ARENA_MIN_FILES && rayon::current_num_threads() > 1)
        .then(|| CompactArena::install_current_pool_with_block(input_context.storage(), COMPACT_INPUT_ARENA_BLOCK))
        .flatten();
    if pe_args.pdb.is_some() {
        input_context.read_medium_windows_inputs();
    }
    timer.phase("pe-inputs");
    if input_context.cache_recorder().is_enabled() {
        for path in pe_args.manifest_inputs.iter().chain(&pe_args.stub).chain(&pe_args.section_layout) {
            mmap_input(input_context, path)?;
        }
        // A `/PDBSTREAM` or `/NATVIS` file that cannot be read is skipped with a warning.
        for path in (pe_args.pdb_streams.iter().map(|(_, path)| path)).chain(&pe_args.natvis) {
            let _ = mmap_input(input_context, path);
        }
    }
    input_context.note_dependency_inputs(paths.iter().map(|path| path.as_path()));
    let staged = load_unique_inputs(&paths, |path| mmap_input(input_context, path))?;
    let mut datas = staged.data;
    if !definition_inputs.is_empty() {
        for (path, data) in paths.iter().zip(&mut datas) {
            if definition_inputs.contains(path) {
                // Keep a DEF event without object machine or lazy providers.
                *data = b"!<arch>\n";
            }
        }
    }
    let same_bytes = if pe_args.lld_link || request.ld_lld {
        inputs::deduplicate_objects(&mut paths, &mut datas, &mut modes, &staged.duplicates)
    } else {
        Default::default()
    };
    let implicit_assignments = if gnu {
        bald_pe_driver_paths::scripts::expand(&mut paths, &mut datas, &mut modes, lib_dirs, input_context)?
    } else {
        Vec::new()
    };
    bald_pe_driver_paths::binary::prepare(&paths, &mut datas, &modes, pe_args.machine, input_context)?;
    let mut object_paths = Vec::with_capacity(paths.len());
    let mut object_datas = Vec::with_capacity(datas.len());
    let mut object_modes = Vec::with_capacity(datas.len());
    let mut seen_archives = rustc_hash::FxHashMap::default();
    let mut dlls = Vec::new();
    let mut direct_dll_paths = rustc_hash::FxHashSet::default();
    let mut type_server_inputs = Vec::new();
    let mut dll_cdecl = rustc_hash::FxHashSet::default();
    let mut resource_paths = Vec::new();
    let import_order = (!import_definitions.is_empty()).then(|| paths.clone());
    for ((path, data), mode) in paths.into_iter().zip(datas).zip(modes) {
        if pe_args.lld_link && data.starts_with(b"Microsoft C/C++ MSF 7.00") {
            let server = bald_pdb_type_server::type_server::Server::read(data)?;
            type_server_inputs.push((server.guid, path));
        } else if coff::is_resource(data) {
            // CMake/windres also names COFF objects `.res`; only resource magic selects conversion.
            resource_paths.push(path);
        } else if (!pe_args.lld_link || pe_args.lld_mingw) && bald_pe_dll_import::is_dll(data) {
            // GNU reads direct DLL providers after ordinary archives; repeated DLL names
            // add nothing (`pe_implied_import_dll`).
            let imports = bald_pe_dll_import::import_library(data)
                .map_err(|e| ctx(e, format!("cannot import from {}", path.display())))?;
            if let Some(imports) = imports
                && !dlls.iter().any(|(name, _, _)| *name == imports.name)
            {
                // i386's undecorated exports, which a stdcall or fastcall reference may import.
                dll_cdecl.extend(
                    imports
                        .exports
                        .iter()
                        .filter(|name| !name.contains(&b'@'))
                        .map(|name| [b"_".as_slice(), name.as_slice()].concat()),
                );
                let archive = input_context.storage().retain(imports.archive).as_slice();
                dlls.push((imports.name, path, archive));
            }
        } else {
            // GNU archive occurrences are distinct scan events.
            if (pe_args.lld_link || request.ld_lld) && coff_archive::is_archive(data) {
                let key = (data.as_ptr() as usize, data.len());
                if let Some(&first) = seen_archives.get(&key) {
                    // `x.lib /WHOLEARCHIVE:x.lib` links x.lib whole.
                    let first: &mut InputMode = &mut object_modes[first];
                    first.whole |= mode.whole;
                    continue;
                }
                seen_archives.insert(key, object_paths.len());
            }
            object_paths.push(path);
            object_datas.push(data);
            object_modes.push(mode);
        }
    }
    if let Some(order) = import_order {
        let machine = (pe_args.machine)
            .or_else(|| object_datas.iter().find_map(|data| library_data_machine(data)))
            .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
        bald_pe_dll_import::deferred::definitions(&mut dlls, &import_definitions, &order, machine, |bytes| {
            input_context.storage().retain(bytes).as_slice()
        })?;
    }
    if gnu {
        dlls.reverse();
    }
    for (_, path, archive) in dlls {
        direct_dll_paths.insert(bald_input_file_name::of_path(&path).into_owned());
        object_paths.push(path);
        object_datas.push(archive);
        object_modes.push(InputMode::default());
    }
    paths = object_paths;
    datas = object_datas;
    let mut i386 = pe_args.machine == Some(bald_coff_types::IMAGE_FILE_MACHINE_I386)
        || datas.iter().any(|data| {
            (bald_coff::is_coff(data) || coff_archive::is_archive(data))
                && library_data_machine(data) == Some(bald_coff_types::IMAGE_FILE_MACHINE_I386)
        });
    let gnu_underscore = gnu && pe_args.leading_underscore == Some(true);
    let prefix = i386 || gnu_underscore;
    if gnu_underscore && !i386 && defaulted_entry && !pe_args.no_entry {
        entry.insert(0, '_');
    }
    if i386 && !pe_args.no_entry {
        entry = i386_entry(&entry, defaulted_entry, dll, msvc_entries, pe_args.lld_link, request.ld_lld);
    }
    let mut scan_groups = Default::default();
    let mut archive_origins = Default::default();
    let (mut lazy, mut whole_imports) = inputs::expand_whole_archives(
        &mut paths,
        &mut datas,
        object_modes,
        &mut archive_origins,
        &mut scan_groups,
        |path| {
            mmap_input(input_context, path)
                .map_err(|e| ctx(e, format!("cannot read thin archive member {}", path.display())))
        },
    )?;
    let eager_exports = bald_pe_auto_export::filter::eager_members(&paths, pe_args.lld_link || request.ld_lld);
    let lld = pe_args.lld_link || request.ld_lld;
    let wrapping: Option<&'link MemberRewrite<'link>> =
        (!wrap.is_empty() || !defsym_aliases.is_empty() && !lld).then(|| {
            let renames = bald_pe_command_symbols::Renames::new(wrap, i386, lld, defsym_aliases);
            let definitions = lld.then(|| bald_pe_command_symbols::redirect::wrapped_definitions(wrap, i386));
            let storage = input_context.storage();
            // SAFETY: metadata teardown drops owned containers without reading borrowed input.
            let rewrite: &'link MemberRewrite<'link> = unsafe {
                storage.retain_borrowed(move |data: &'link [u8]| {
                    let redirected = (definitions.as_ref())
                        .and_then(|wrapped| bald_pe_command_symbols::redirect::redirect_definitions(data, wrapped))
                        .map(|bytes| storage.retain(bytes).as_slice());
                    renames
                        .rewrite(redirected.unwrap_or(data))
                        .map(|bytes| storage.retain(bytes).as_slice())
                        .or(redirected)
                })
            };
            rewrite
        });
    let mut late_wrapping = if lld {
        wrapping.map(|rewrite| bald_pe_driver_extract::wrapping::Stage::new(rewrite, wrap, i386))
    } else {
        None
    };
    let wrapping = if late_wrapping.is_some() { None } else { wrapping };
    let rewrite_member = if pe_args.fat_lto_objects || !pe_args.discard_sections.is_empty() {
        let storage = input_context.storage();
        let discard_sections = pe_args.discard_sections.clone();
        let fat_lto = pe_args.fat_lto_objects;
        let rewrite: &'link MemberRewrite<'link> = unsafe {
            storage.retain_borrowed(move |data: &'link [u8]| {
                let wrapped = wrapping.and_then(|wrap| wrap(data));
                let data = wrapped.unwrap_or(data);
                if fat_lto && let Some(bitcode) = bald_pe_driver_lto::fat_lto_bitcode(data) {
                    return Some(bitcode);
                }
                bald_pe_command_symbols::discard::rewrite(data, &discard_sections)
                    .map(|bytes| storage.retain(bytes).as_slice())
                    .or(wrapped)
            })
        };
        Some(rewrite)
    } else {
        wrapping
    };
    if let Some(rewrite) = rewrite_member {
        for data in &mut datas {
            if coff::is_coff(data)
                && let Some(renamed) = rewrite(data)
            {
                *data = renamed;
            }
        }
    }
    let mut lto = lto::Lto::new(
        input_context,
        pe_args.lto_library.clone(),
        (pe_args.lto_cache.clone(), pe_args.lto_tuning.clone()),
        llvm_options,
        pe_args.lto_adapter.clone(),
        (
            !pe_args.lld_link || pe_args.lld_mingw,
            pe_args.force_multiple || allow_multiple_definition || request.noinhibit_exec,
            pe_args.lld_link && !pe_args.allow_duplicate_weak.unwrap_or(pe_args.lld_mingw),
        ),
    )
    .with_gnu_comdats(gnu)
    .with_inputs(&datas)
    .with_wrap(wrap, i386)
    .with_output(request.output);
    inputs::unique_whole_imports(
        &mut whole_imports,
        (
            pe_args.force_multiple || allow_multiple_definition || request.noinhibit_exec,
            pe_args.force_multiple || request.noinhibit_exec,
        ),
        &mut warnings,
    )?;
    let mut command_directives = pe_args.directives.clone();
    if pe_args.lld_link && pe_args.no_entry && request.entry_explicit {
        let root = if i386 {
            i386_entry(request.entry, false, dll, msvc_entries, true, false)
        } else {
            request.entry.to_owned()
        };
        command_directives.push(bald_coff::DirectiveOption::Include.spell_str(&root));
    }
    let mut whole_directives = Vec::new();
    if !request.gc_sections {
        for import in &whole_imports {
            whole_directives.push(bald_coff::DirectiveOption::Include.spell([b"__imp_", &import.name[..]].concat()));
            if import.import_type == coff_archive::IMPORT_TYPE_CODE {
                whole_directives.push(bald_coff::DirectiveOption::Include.spell(&import.name));
            }
        }
    }
    if let Some(definition) = &module_definition {
        command_directives.extend(definition.directives.iter().cloned());
    }
    if !pe_args.delay_load.is_empty() {
        command_directives.push(if i386 {
            bald_coff::DirectiveOption::Include.spell_str("___delayLoadHelper2@8")
        } else {
            bald_coff::DirectiveOption::Include.spell_str("__delayLoadHelper2")
        });
    }
    let optional_start = command_directives.len();
    let imported_directives = whole_directives.len();
    let optional: Vec<&[u8]> = pe_args
        .include_optional
        .iter()
        .map(String::as_bytes)
        .chain(undefined.iter().map(|name| name.as_bytes()))
        .collect();
    let mut late_includes = Vec::new();
    for name in inputs::optional_includes(&optional, &pe_args.include_glob, &datas)? {
        if pe_args.lld_link || request.ld_lld {
            late_includes.push(name);
        } else {
            whole_directives.push(bald_coff::DirectiveOption::Include.spell(&name));
        }
    }
    for name in require_defined {
        command_directives.push(bald_coff::DirectiveOption::Include.spell_str(&name));
    }
    bald_pe_command_symbols::append_alias_directives(&mut command_directives, defsym_aliases, gnu);
    let source_input_count = paths.len();
    if !command_directives.is_empty() || !whole_directives.is_empty() || !defsyms.is_empty() {
        let machine = pe_args.machine.or_else(|| {
            datas
                .iter()
                .filter(|data| coff::is_coff(data))
                .map(|data| {
                    let at = if coff_archive::is_bigobj(data) { 6 } else { 0 };
                    u16::from_le_bytes([data[at], data[at + 1]])
                })
                .find(|machine| *machine != IMAGE_FILE_MACHINE_UNKNOWN)
        });
        let machine = if let Some(machine) = machine {
            machine
        } else if let Some((data, path)) = datas.iter().zip(&paths).find(|(data, _)| bald_llvm_lto::is_bitcode(data)) {
            lto.parse(path.display().to_string(), data)?.header.machine
        } else {
            IMAGE_FILE_MACHINE_AMD64
        };
        if !command_directives.is_empty() || !whole_directives.is_empty() {
            let data = directives::object_bytes(
                machine,
                command_directives[..optional_start]
                    .iter()
                    .map(String::as_bytes)
                    .chain(whole_directives[imported_directives..].iter().map(Vec::as_slice))
                    .chain(command_directives[optional_start..].iter().map(String::as_bytes))
                    .chain(whole_directives[..imported_directives].iter().map(Vec::as_slice)),
            )?;
            paths.insert(0, bald_coff_types::SyntheticObject::CommandLine.name().into());
            datas.insert(0, input_context.storage().retain(data).as_slice());
            lazy.insert(0, false);
        }
        if !defsyms.is_empty() {
            let data = bald_pe_command_symbols::absolute_object(machine, defsyms)?;
            paths.insert(0, bald_coff_types::SyntheticObject::Defsym.name().into());
            datas.insert(0, input_context.storage().retain(data).as_slice());
            lazy.insert(0, false);
        }
        let prefix = paths.len() - source_input_count;
        if prefix != 0 && !scan_groups.is_empty() {
            scan_groups = scan_groups.into_iter().map(|(slot, group)| (slot + prefix, group)).collect();
        }
    }
    timer.phase("pe-load");
    let mut explicit_exports = pe_args
        .exports
        .iter()
        .map(|value| bald_pe_export_request::parse_export(value.as_bytes(), "command line"))
        .collect::<Result<Vec<_>>>()?;
    let command_export_count = explicit_exports.len();
    if let Some(definition) = &mut module_definition {
        explicit_exports.append(&mut definition.exports);
    }
    let mut gnu_export_slots = Vec::new();
    if !definition_ranges.is_empty() {
        gnu_export_slots.resize(explicit_exports.len(), 0);
        let mut positions = rustc_hash::FxHashMap::default();
        for (i, path) in paths.iter().enumerate() {
            if definition_inputs.contains(path) {
                positions.entry(path).or_insert(i);
            }
        }
        for (path, range) in definition_ranges {
            let slot = *positions.get(&path).context("DEF input event disappeared")?;
            gnu_export_slots[command_export_count + range.start..command_export_count + range.end].fill(slot);
        }
    }
    for import in &mut whole_imports {
        import.member.0 = paths
            .iter()
            .position(|path| bald_input_file_name::of_path(path) == import.library)
            .context("whole import archive disappeared from inputs")?;
    }
    let mut extraction_cache = ExtractionCache {
        scan_groups,
        gnu_export_slots,
        archive_origins,
        same_bytes: same_bytes.clone(),
        rewrite_member,
        eager_imports: whole_imports.clone(),
        optional_roots: late_includes.clone(),
        script_defined: bald_pe_driver_types::script_definitions(request.script_sections, gnu),
        ..ExtractionCache::default()
    };
    let mut generated_slots: Vec<usize> = Vec::new();
    let mut native_before_lto: Option<rustc_hash::FxHashSet<usize>> = None;
    let mut auto_imports = auto_import::Aliases::default();
    let mut stdcall_fixups = stdcall::Fixups {
        dll_cdecl,
        x64: !i386,
        undecorated_only: pe_args.lld_link || request.ld_lld,
        ..stdcall::Fixups::default()
    };
    let mut default_libraries = DefaultLibraryCache::with_overlay(overlay);
    default_libraries.mingw = !pe_args.lld_link || pe_args.lld_mingw;
    for (path, data) in paths.iter().zip(&datas) {
        if coff_archive::is_archive(data) {
            default_libraries.mark_loaded(path);
        }
    }
    let mut import_wrap = bald_pe_driver_extract::import_wrap::Roots::default();
    let mut eager_entry_definitions = None;
    let (mut objects, imports) = loop {
        let (mut objects, mut imports) = extract_coff_inputs(
            &paths,
            &datas,
            &entry,
            ExportRoots {
                requests: &explicit_exports,
                i386: prefix,
                msvc: pe_args.lld_link,
                gnu,
                auto_import: pe_args.auto_import || !pe_args.auto_import_disabled,
                mingw: pe_args.lld_mingw,
                fixup: pe_args.stdcall.fixup,
            },
            &lazy,
            &mut extraction_cache,
            &mut lto,
            &mut |name| timer.phase(name),
        )?;
        if let Some(object) = bald_pe_driver_lto::first_gcc_lto_slim(&objects) {
            bail!(
                "{}: GCC LTO (-flto) input, but no linker plugin is available for PE: \
                 recompile without -flto or with -ffat-lto-objects",
                object.name
            );
        }
        settings = if pe_args.lld_link || request.ld_lld {
            directives::image_settings(objects.iter().map(|object| &**object))?
        } else if !request.ld_lld {
            directives::gnu_image_settings(objects.iter().map(|object| &**object))
        } else {
            directives::ImageSettings::default()
        };
        if !pe_args.no_entry
            && (defaulted_entry || directive_entries.contains(&requested_entry))
            && let Some(name) = settings.entry.clone()
            && directive_entries.insert(name.clone())
        {
            entry = if i386 {
                i386_entry(&name, false, dll, msvc_entries, pe_args.lld_link, request.ld_lld)
            } else {
                name.clone()
            };
            requested_entry = name;
            defaulted_entry = false;
            continue;
        }
        let subsystem = settings.subsystem(pe_args.subsystem);
        let lld_link_inference = msvc_entries && subsystem.is_none();
        if !i386 && objects.iter().any(|object| object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386) {
            i386 = true;
            if !pe_args.no_entry {
                entry = i386_entry(&entry, defaulted_entry, dll, msvc_entries, pe_args.lld_link, request.ld_lld);
                continue;
            }
        }
        if (pe_args.lld_link || request.ld_lld)
            && !pe_args.no_entry
            && (!defaulted_entry || dll)
            && let Some(mangled) = mangled_entry(&entry, i386, &extraction_cache)
        {
            entry = mangled;
            continue;
        }
        if !dll && defaulted_entry && !wdm {
            // Infer the CRT startup from application definitions, including lazy archive symbols.
            // Do this before discovering more CRT libraries: pulling mainCRTStartup for a wmain
            // application otherwise creates an unresolved reference to main.
            let mains = main_definitions(&mut eager_entry_definitions, &extraction_cache, prefix);
            // GNU ld's entries for `--subsystem native`, `posix` and `wince`.
            use bald_args_pe::Subsystem;
            let gnu = subsystem.filter(|_| gnu);
            let startup = if gnu == Some(Subsystem::NATIVE) {
                "NtProcessStartup"
            } else if gnu == Some(Subsystem::POSIX) {
                "__PosixProcessStartup"
            } else if gnu == Some(Subsystem::WINDOWS_CE) {
                "WinMainCRTStartup"
            } else if is_gui_subsystem(subsystem)
                || (lld_link_inference && infer_subsystem(dll, mains) == Some(SUBSYSTEM_GUI))
            {
                if msvc_entries && !mains[2] && mains[3] { "wWinMainCRTStartup" } else { "WinMainCRTStartup" }
            } else if msvc_entries && !mains[0] && mains[1] {
                "wmainCRTStartup"
            } else {
                "mainCRTStartup"
            };
            let startup = if prefix { format!("_{startup}") } else { startup.to_owned() };
            let startup = if pe_args.lld_link {
                mangled_entry(&startup, i386, &extraction_cache).unwrap_or(startup)
            } else {
                startup
            };
            if entry != startup {
                entry = startup;
                continue;
            }
        }
        let Some((path, source)) = next_pe_default_library(
            &objects,
            &mut default_libraries,
            lib_dirs,
            pe_args.no_default_libraries,
            pe_args.lld_link || request.ld_lld,
            input_context.cache_recorder(),
        )?
        else {
            if late_wrapping.as_mut().is_some_and(|stage| stage.activate(&objects, &mut extraction_cache)) {
                continue;
            }
            let original_objects = if let Some(stage) = &mut late_wrapping {
                Some(stage.rewrite(&mut objects, |data| lto.is_summary(data) || lto.is_generated(data))?)
            } else {
                None
            };
            if (pe_args.lld_link || request.ld_lld)
                && import_wrap.apply(
                    input_context,
                    (&mut objects, &mut imports),
                    (&mut paths, &mut datas),
                    &extraction_cache,
                    (wrap, i386, !lto.has_ir()),
                )?
            {
                extraction_cache.reset();
                eager_entry_definitions = None;
                continue;
            }
            if (i386
                || !pe_args.lld_link
                    && !request.ld_lld
                    && objects.first().is_some_and(|object| object.header.machine == IMAGE_FILE_MACHINE_AMD64))
                && (!pe_args.lld_link || pe_args.lld_mingw)
                && pe_args.stdcall.fixup
                && let Some(directives) = stdcall_fixups.discover(
                    &objects,
                    &imports,
                    &entry,
                    explicit_exports.iter().filter_map(bald_pe_extract_types::explicit_local_export_target),
                    &extraction_cache,
                )?
            {
                let bytes = directives::object(objects[0].header.machine, &directives)?;
                paths.push(bald_coff_types::SyntheticObject::StdcallFixup.name().into());
                datas.push(input_context.storage().retain(bytes).as_slice());
                extraction_cache.reset();
                eager_entry_definitions = None;
                continue;
            }
            if (pe_args.auto_import || !(pe_args.lld_link || pe_args.auto_import_disabled))
                && let Some(aliases) = auto_imports.discover(&objects, &imports, &extraction_cache, gnu)?
            {
                let machine =
                    objects.first().map(|o| o.header.machine).or(pe_args.machine).unwrap_or(IMAGE_FILE_MACHINE_AMD64);
                let bytes = auto_import::object(machine, &aliases)?;
                paths.push(bald_coff_types::SyntheticObject::AutoImport.name().into());
                datas.push(input_context.storage().retain(bytes).as_slice());
                extraction_cache.reset();
                eager_entry_definitions = None;
                continue;
            }
            if let Some(generated) = lto.compile(
                &objects,
                bald_pe_driver_lto::roots::Roots {
                    entry: &entry,
                    optional: &extraction_cache.optional_roots,
                    exports: &explicit_exports,
                    export_all: pe_args.export_all_symbols,
                    auto_export: dll
                        && (!pe_args.lld_link || pe_args.lld_mingw)
                        && !(pe_args.exclude_all_symbols || pe_args.gnu_dll_only),
                    i386,
                    stdcall: bald_pe_write_types::StdcallExports {
                        msvc: pe_args.lld_link || request.ld_lld,
                        mingw: pe_args.stdcall.mingw || request.ld_lld,
                        ..pe_args.stdcall
                    },
                    filter: bald_pe_auto_export::filter::AutoExportFilter {
                        raw_symbols: None,
                        lld: pe_args.lld_link || request.ld_lld,
                        eager_members: Some(&eager_exports),
                        symbols: &pe_args.excluded_symbols,
                        excluded_bytes: module_definition.as_ref().map_or(&[], |def| &def.excluded_symbols),
                        libraries: &pe_args.excluded_libraries,
                        modules: &pe_args.excluded_modules,
                        version_script: request.version_script,
                        i386,
                        no_default_excludes: pe_args.no_default_excludes,
                    },
                },
                (&imports, pe_args.force_unresolved || request.noinhibit_exec || request.ignore_ir_undefined),
            )? {
                if !lto.gnu_ld() && native_before_lto.is_none() {
                    native_before_lto = Some(
                        objects.iter().filter(|o| !lto.is_summary(o.data)).map(|o| o.data.as_ptr() as usize).collect(),
                    );
                }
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
                        let name = if i == 0 {
                            format!("{}.lto.obj", output.display())
                        } else {
                            format!("{}.lto.{i}.obj", output.display())
                        };
                        paths.push(if pe_args.lld_link || request.ld_lld { name } else { format!("<{name}>") }.into());
                        datas.push(object);
                    }
                }
                extraction_cache.reset_after_lto(original_objects.as_deref().unwrap_or(&objects), &imports, |data| {
                    !lto.is_summary(data)
                });
                eager_entry_definitions = None;
                timer.phase("pe-lto");
                continue;
            }
            break (objects, imports);
        };
        extraction_cache.completed = Some(CompletedExtraction {
            entry: entry.clone(),
            eager_count: extraction_cache.object_slots.len(),
            objects,
            imports,
        });
        let data = mmap_input(input_context, &path).map_err(|e| {
            let path = path.display();
            ctx(e, format!("cannot read default library {path} requested by {source}"))
        })?;
        default_libraries.mark_loaded(&path);
        paths.push(path);
        datas.push(data);
    };
    drop(late_wrapping);
    let mut imports = imports;
    if !direct_dll_paths.is_empty() {
        for import in &mut imports {
            import.direct_dll = direct_dll_paths.contains(&import.library);
        }
    }
    if msvc_entries && !dll && !wdm {
        let mains = main_definitions(&mut eager_entry_definitions, &extraction_cache, prefix);
        warnings.extend(bald_pe_driver_entry::inference_warnings(
            mains,
            settings.subsystem(pe_args.subsystem).map(|subsystem| subsystem.0),
            defaulted_entry,
        ));
    }
    let subsystem = if pe_args.lld_mingw && settings.subsystem(pe_args.subsystem).is_none() {
        Some(if dll { SUBSYSTEM_GUI } else { SUBSYSTEM_CONSOLE })
    } else if pe_args.lld_link && settings.subsystem(pe_args.subsystem).is_none() {
        if dll {
            Some(SUBSYSTEM_GUI)
        } else {
            let mains = main_definitions(&mut eager_entry_definitions, &extraction_cache, prefix);
            infer_subsystem(false, mains)
        }
    } else {
        None
    };
    let auto_export_exclusions = if (dll || pe_args.export_all_symbols) && (pe_args.lld_link || request.ld_lld) {
        extraction_cache
            .names
            .iter()
            .filter_map(|(_, name)| name.strip_prefix(b"__imp_").map(<[u8]>::to_vec))
            .chain(lto.locally_imported_definitions().map(<[u8]>::to_vec))
            .collect()
    } else {
        Default::default()
    };
    let relocator: &[u8] = if i386 { b"__pei386_runtime_relocator" } else { b"_pei386_runtime_relocator" };
    let runtime_relocator_known =
        (pe_args.lld_link || request.ld_lld) && extraction_cache.names.lookup(relocator).is_some();
    let roots = std::mem::take(&mut extraction_cache.optional_gc_roots);
    let auto_import_linear = extraction_cache.scan_groups.is_empty();
    drop(extraction_cache);
    // Keep the selected bitcode inputs' directive-only views: exports remain
    // effective even when codegen discarded their defining COMDAT copy.
    if let Some(before) = native_before_lto.filter(|_| !lto.gnu_ld()) {
        inputs::order_lto_objects(&mut objects, |o| {
            if lto.is_generated(o.data) {
                1
            } else if lto.is_summary(o.data) || before.contains(&(o.data.as_ptr() as usize)) {
                0
            } else {
                2
            }
        });
    }
    let retained_imports = if !request.gc_sections && lto.has_ir() && !imports.is_empty() {
        let selected: rustc_hash::FxHashSet<_> = imports.iter().map(|i| i.name.as_slice()).collect();
        let aliases = coff::alternate_names(objects.iter().map(Arc::as_ref))?
            .into_iter()
            .map(|(from, to)| (from.to_vec(), to.to_vec()))
            .collect();
        Some((selected, aliases))
    } else {
        None
    };
    let objects: Vec<_> = objects
        .into_iter()
        .map(|object| {
            if !lto.is_summary(object.data) {
                return Ok(object);
            }
            let bytes = if let Some((selected, aliases)) = &retained_imports {
                lto.directive_view_with_imports(object.data, selected, aliases)?
            } else {
                lto.directive_view(object.data)
            }
            .unwrap();
            let mut directives = coff::CoffObject::parse(object.name.clone(), bytes)?;
            directives.origin = object.origin;
            directives.lto_summary = true;
            if lto.gnu_ld() {
                directives.retain_gnu_directives();
            }
            Ok(Arc::new(directives))
        })
        .collect::<Result<Vec<_>>>()?;
    drop(retained_imports);
    // Preserve extraction chronology: a member loaded on an archive rescan
    // follows earlier loads, including members from later command-line inputs.
    let lto_emitted = lto.take_emitted();
    let mut comdats = lto.take_comdats();
    if pe_args.force_multiple || request.allow_multiple_definition || request.noinhibit_exec {
        warnings.append(&mut comdats.duplicates);
        warnings.append(&mut comdats.strong.warnings);
    }
    let response_paths = pe_args.full_path_rsp.as_ref().map(|_| {
        paths.iter().zip(&datas).filter(|(_, data)| !lto.is_generated(data)).map(|(path, _)| path.clone()).collect()
    });
    let thin_paths = lto.into_thin_paths();
    let mut objects: Vec<_> = objects
        .into_iter()
        .map(|object| {
            let mut object = Arc::into_inner(object).expect("live COFF input has unique ownership after extraction");
            if let Some(selected) =
                comdats.native.get_mut(&(object.data.as_ptr() as usize)).and_then(|rows| rows.pop_front())
            {
                object.selected_comdats = selected;
            }
            comdats.strong.apply(&mut object)?;
            comdats.weak.apply(&mut object);
            Ok(object)
        })
        .collect::<Result<Vec<_>>>()?;
    inputs::retain_optional_definitions(input_context, &mut objects, &imports, &roots)?;
    stdcall_fixups.append_warnings(pe_args.stdcall.fixup_warnings, pe_args.lld_link, &mut warnings);
    bald_pe_input_policy::script(&request.script_machines, request.script_sections, &objects)?;
    timer.phase("pe-parse");
    Ok((
        LoadedInputs {
            implicit_assignments,
            objects,
            imports,
            entry,
            paths,
            response_paths,
            datas,
            thin_paths,
            resource_paths,
            type_server_inputs,
            module_definition,
            explicit_exports,
            auto_import_names: auto_imports.names,
            auto_import_linear,
            runtime_relocator_known,
            auto_export_exclusions,
            subsystem,
            settings,
            warnings,
            lto_emitted,
        },
        compact_arena,
    ))
}
