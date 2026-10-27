use bald_pe_driver_directives as directives;
use bald_pe_driver_extract::{auto_import, stdcall};
use bald_pe_driver_lto::lto;
use bald_pe_driver_types::LinkRequest;

use anyhow::{Context, Result, bail};
use bald_args_common::InputKind;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_SYM_CLASS_EXTERNAL,
};
use bald_input_format::is_module_definition_input;
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::CompactArena;
use bald_pe_definition::{ModuleDefinition, parse_module_definition};
use std::sync::Arc;

use bald_pe_driver_extract::extract_coff_inputs;
use bald_pe_extract_types::{
    COMPACT_INPUT_ARENA_BLOCK, COMPACT_INPUT_ARENA_MIN_FILES, CompletedExtraction, ExportRoots,
    ExtractionCache, MemberRewrite,
};

use bald_pe_driver_paths::inputs::{self, InputMode};
use bald_pe_driver_paths::machine::{library_data_machine, library_file_machine};
use bald_pe_driver_paths::{DefaultLibraryCache, load_unique_inputs, next_pe_default_library};
use bald_pe_driver_types::{LoadedInputs, is_gui_subsystem, subsystem_id};
use bald_pe_write_plan::{SUBSYSTEM_CONSOLE, SUBSYSTEM_GUI};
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
    let mut search_dirs = lib_dirs.to_vec();
    // lld-link reads %LIB%, split at `;` on every host, outside its MinGW
    // mode; GNU ld never reads it.
    if pe_args.lld_link
        && !pe_args.lld_mingw
        && !pe_args.ignore_env
        && let Some(lib) = std::env::var_os("LIB")
    {
        let lib = lib.to_string_lossy().into_owned();
        search_dirs.extend(lib.split(';').map(std::path::PathBuf::from));
    }
    let lib_dirs = search_dirs.as_slice();
    let overlay =
        bald_pe_driver_paths::overlay::read(input_context, pe_args.vfs_overlay.as_deref())?;
    if pe_args.print_search_paths {
        // lld-link's listing; an empty entry is the working directory.
        let mut listing = String::from("Library search paths:\n  (cwd)\n");
        for dir in lib_dirs {
            let dir = dir.to_string_lossy();
            let dir = if dir.is_empty() { "(cwd)" } else { &dir };
            listing.push_str(&format!("  {dir}\n"));
        }
        println!("{listing}");
    }
    // A DLL (`-shared`) exports its `__declspec(dllexport)` symbols and may
    // have no entry point; an executable defaults to the CRT entry. Compute
    // this before archive extraction because an entry living in a library is
    // itself a reachability root even when no relocation names it.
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
    // lld-link's /DRIVER:WDM implies its entry; GNU ld's --wdmdriver only
    // marks the image.
    let wdm = pe_args.driver_wdm && pe_args.lld_link;
    // lld-link's MSVC CRT entries; under -lldmingw lld-link takes MinGW's,
    // as GNU ld does.
    let msvc_entries = pe_args.lld_link && !pe_args.lld_mingw;
    // GNU ld's DLL entry is `DllMainCRTStartup` (x86's `_..@12`, below).
    let default_entry = if dll && !msvc_entries {
        "DllMainCRTStartup"
    } else if dll {
        "_DllMainCRTStartup"
    } else if wdm {
        "_NtProcessStartup"
    } else {
        "mainCRTStartup"
    };
    // `.drectve` may name the entry (unless the command line did) and the
    // subsystem; it is read again as the live objects change.
    let mut defaulted_entry = !request.entry_explicit && requested_entry == "_start";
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

    // Resolve inputs to concrete file paths: plain object/library files, and
    // `-l<name>` searched as `<name>.lib` / `lib<name>.a` in the -L dirs.
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut modes = Vec::new();
    let mut resource_paths = Vec::new();
    let mut module_definition: Option<ModuleDefinition> = None;
    for input in inputs {
        match &input.kind {
            InputKind::NativeFile(path) => anyhow::bail!(
                "{}: non-UTF-8 filelist paths require a Mach-O link",
                path.display()
            ),
            kind @ (InputKind::File(_) | InputKind::ScriptFile(_)) => {
                let p = match kind {
                    InputKind::File(path) => path.as_ref(),
                    InputKind::ScriptFile(file) => file.path.to_str().ok_or_else(|| {
                        anyhow::anyhow!(
                            "{}: non-UTF-8 input path requires an ELF or Mach-O link",
                            file.path.display()
                        )
                    })?,
                    InputKind::NativeFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => {
                        unreachable!()
                    }
                };
                let mut path = std::path::PathBuf::from(p);
                // Native link commands name SDK libraries directly. As with
                // link.exe, search a bare name in /LIBPATH and LIB only after
                // checking the working directory; explicit paths stay exact.
                // lld-link searches any bare name so, and tries `NAME.obj`
                // for one with no `.` (its doFindFile).
                let is_file = |p: &std::path::Path| {
                    bald_input_probe::is_file(input_context.cache_recorder(), p)
                };
                let obj = pe_args.lld_link && !p.contains('.');
                if overlay.is_none()
                    && path.components().count() == 1
                    && (pe_args.lld_link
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
                if is_module_definition_input(&pe_args.definitions, &path) {
                    if module_definition.is_some() {
                        bail!("a PE link accepts only one module-definition (.def) file");
                    }
                    let data = mmap_input(input_context, &path).with_context(|| {
                        format!("cannot read module-definition file {}", path.display())
                    })?;
                    module_definition = Some(parse_module_definition(
                        &path.display().to_string(),
                        data,
                        !pe_args.lld_link,
                    )?);
                } else if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("res"))
                {
                    resource_paths.push(path);
                } else {
                    paths.push(path);
                    modes.push(InputMode {
                        whole: input.whole_archive || pe_args.whole_archive_all,
                        lazy: input.lazy,
                    });
                }
            }
            // Frameworks are a Mach-O concept; a PE link cannot use one.
            InputKind::Framework(name) => {
                bail!("-framework {name} is a Mach-O option, but this is a PE link")
            }
            InputKind::Lib(name) => {
                // GNU ld's PE search: import libraries first, `-Bstatic`
                // only `libNAME.a`, and `-l:FILE` names the file.
                let candidates: Vec<String> = match name.strip_prefix(':') {
                    Some(file) => vec![file.to_string()],
                    None if input.link_static => vec![format!("lib{name}.a")],
                    None => {
                        let mut candidates = vec![
                            format!("lib{name}.dll.a"),
                            format!("{name}.dll.a"),
                            format!("lib{name}.a"),
                            format!("{name}.lib"),
                            format!("lib{name}.lib"),
                        ];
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
                let found = lib_dirs.iter().find_map(|d| {
                    for cand in &candidates {
                        let p = d.join(cand);
                        let p = match &overlay {
                            Some(overlay) => overlay.resolve(&p, |path| {
                                bald_input_probe::exists(input_context.cache_recorder(), path)
                            }),
                            None => p,
                        };
                        if bald_input_probe::exists(input_context.cache_recorder(), &p) {
                            if machine.is_some_and(|machine| {
                                library_file_machine(&input_context.resolve(&p))
                                    .is_some_and(|found| found != machine)
                            }) {
                                warnings.push(format!(
                                    "skipping incompatible {} when searching for -l{name}",
                                    p.display()
                                ));
                                continue;
                            }
                            return Some(p);
                        }
                    }
                    None
                });
                match found {
                    Some(p) => paths.push(p),
                    None => bail!("cannot find -l{name}"),
                }
                modes.push(InputMode {
                    whole: input.whole_archive || pe_args.whole_archive_all,
                    lazy: input.lazy,
                });
            }
        }
    }

    // A worker's ordinary arena starts with a 2 MiB huge-page block. Parallel
    // loading would fault one such block per worker even when each worker only
    // stages a handful of tiny object files. Seed wide PE links with compact
    // 512 KiB blocks instead; workers that genuinely need more fall back to
    // the ordinary block path without changing object lifetimes.
    let compact_arena = (paths.len() >= COMPACT_INPUT_ARENA_MIN_FILES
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
            .manifest_inputs
            .iter()
            .chain(&pe_args.stub)
            .chain(&pe_args.section_layout)
            .chain(&resource_paths)
        {
            mmap_input(input_context, path)?;
        }
        // A `/PDBSTREAM` or `/NATVIS` file that cannot be read is skipped
        // with a warning.
        for path in (pe_args.pdb_streams.iter().map(|(_, path)| path)).chain(&pe_args.natvis) {
            let _ = mmap_input(input_context, path);
        }
    }
    let staged = load_unique_inputs(&paths, |path| mmap_input(input_context, path))?;
    let mut datas = staged.data;
    if pe_args.lld_link {
        inputs::deduplicate_objects(&mut paths, &mut datas, &mut modes, &staged.duplicates);
    }
    if !pe_args.lld_link && !request.ld_lld {
        bald_pe_driver_paths::scripts::expand(
            &mut paths,
            &mut datas,
            &mut modes,
            lib_dirs,
            input_context,
        )?;
    }
    let mut object_paths = Vec::with_capacity(paths.len());
    let mut object_datas = Vec::with_capacity(datas.len());
    let mut object_modes = Vec::with_capacity(datas.len());
    let mut seen_archives = rustc_hash::FxHashMap::default();
    let mut dlls = Vec::new();
    let mut dll_cdecl = rustc_hash::FxHashSet::default();
    for ((path, data), mode) in paths.into_iter().zip(datas).zip(modes) {
        if coff::is_resource(data) {
            resource_paths.push(path);
        } else if !pe_args.lld_link && bald_pe_dll_import::is_dll(data) {
            // GNU ld imports from a DLL after loading every other input, so
            // an archive anywhere on the command line defines a name first;
            // a DLL whose export directory names a DLL already linked adds
            // nothing (`pe_implied_import_dll`).
            let imports = bald_pe_dll_import::import_library(data)
                .with_context(|| format!("cannot import from {}", path.display()))?;
            if let Some(imports) = imports
                && !dlls.iter().any(|(name, _, _)| *name == imports.name)
            {
                // i386's undecorated exports, which a stdcall or fastcall
                // reference may import.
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
            // Every archive uses the first definer in command-line order.
            // Repeated views of the same input cannot introduce a new member.
            // Keep ordinary objects: repeating one must still diagnose duplicate
            // definitions (or honor the caller's multiple-definition policy).
            if coff_archive::is_archive(data) {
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
    for (_, path, archive) in dlls {
        object_paths.push(path);
        object_datas.push(archive);
        object_modes.push(InputMode::default());
    }
    // A GNU-style `.def` file's IMPORTS, after every other input, as GNU
    // ld adds them once the inputs are loaded.
    if let Some(definition) = module_definition.as_ref().filter(|d| !d.imports.is_empty()) {
        let machine = (pe_args.machine)
            .or_else(|| {
                object_datas
                    .iter()
                    .find_map(|data| library_data_machine(data))
            })
            .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
        for (name, archive) in bald_pe_dll_import::definition_imports(machine, &definition.imports)?
        {
            object_paths.push(format!("<IMPORTS {name}>").into());
            object_datas.push(input_context.storage().retain(archive).as_slice());
            object_modes.push(InputMode::default());
        }
    }
    paths = object_paths;
    datas = object_datas;
    // 32-bit x86 decorates C names with a leading underscore; the entry is
    // spelled so (see `i386_entry`).
    let mut i386 = pe_args.machine == Some(bald_coff_types::IMAGE_FILE_MACHINE_I386)
        || datas.iter().any(|data| {
            (bald_coff::is_coff(data) || coff_archive::is_archive(data))
                && library_data_machine(data) == Some(bald_coff_types::IMAGE_FILE_MACHINE_I386)
        });
    if i386 && !pe_args.no_entry {
        entry = i386_entry(&entry, defaulted_entry, dll, msvc_entries, pe_args.lld_link);
    }
    let (mut lazy, mut whole_imports) =
        inputs::expand_whole_archives(&mut paths, &mut datas, object_modes, |path| {
            mmap_input(input_context, path)
                .with_context(|| format!("cannot read thin archive member {}", path.display()))
        })?;
    let eager_exports =
        bald_pe_auto_export::filter::eager_members(&paths, pe_args.lld_link || request.ld_lld);
    // `--wrap`: every object's references are renamed before it is read:
    // the inputs' here, archive members' as their archive is indexed.
    // lld-link's `-wrap` also redirects references to an object's own
    // definition, as lld redirects every reference at the symbol table.
    let wrapping: Option<&'link MemberRewrite<'link>> = (!wrap.is_empty()).then(|| {
        let renames = bald_pe_command_symbols::wrap_renames(wrap, i386);
        let definitions = (pe_args.lld_link)
            .then(|| bald_pe_command_symbols::redirect::wrapped_definitions(wrap, i386));
        let storage = input_context.storage();
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        let rewrite: &'link MemberRewrite<'link> = unsafe {
            storage.retain_borrowed(move |data: &'link [u8]| {
                let redirected = (definitions.as_ref())
                    .and_then(|wrapped| {
                        bald_pe_command_symbols::redirect::redirect_definitions(data, wrapped)
                    })
                    .map(|bytes| storage.retain(bytes).as_slice());
                bald_pe_command_symbols::rewrite(redirected.unwrap_or(data), &renames)
                    .map(|bytes| storage.retain(bytes).as_slice())
                    .or(redirected)
            })
        };
        rewrite
    });
    // lld-link's `/fat-lto-objects`: a fat object (clang's
    // `-ffat-lto-objects`) links as the bitcode in its `.llvm.lto`.
    let rewrite_member = if pe_args.fat_lto_objects {
        let rewrite: &'link MemberRewrite<'link> =
            // SAFETY: metadata teardown drops owned containers without reading borrowed input.
            unsafe { input_context.storage().retain_borrowed(move |data: &'link [u8]| {
                bald_pe_driver_lto::fat_lto_bitcode(data)
                    .or_else(|| wrapping.and_then(|wrap| wrap(data)))
            }) };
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
            pe_args.force_multiple || allow_multiple_definition,
        ),
    )
    .with_inputs(&datas)
    .with_wrap(wrap, i386)
    .with_output(request.output);
    inputs::unique_whole_imports(
        &mut whole_imports,
        (
            pe_args.force_multiple || allow_multiple_definition,
            pe_args.force_multiple,
        ),
        &mut warnings,
    )?;
    let mut command_directives = pe_args.directives.clone();
    let mut whole_directives = Vec::new();
    if !request.gc_sections {
        // /OPT:NOREF keeps every eagerly loaded import chunk. Under /OPT:REF
        // providers still participate in resolution, but unused imports die.
        for import in &whole_imports {
            whole_directives.push([b"/include:__imp_".as_slice(), import.name.as_slice()].concat());
            if import.import_type == coff_archive::IMPORT_TYPE_CODE {
                whole_directives.push([b"/include:".as_slice(), import.name.as_slice()].concat());
            }
        }
    }
    if let Some(definition) = &module_definition {
        command_directives.extend(definition.directives.iter().cloned());
    }
    if !pe_args.delay_load.is_empty() {
        // x86's helper is stdcall and decorated.
        command_directives.push(if i386 {
            "/include:___delayLoadHelper2@8".into()
        } else {
            "/include:__delayLoadHelper2".into()
        });
    }
    // GNU `-u` pulls a library member defining the name, as
    // `/INCLUDEOPTIONAL` does; a name nothing defines stays unreported, as
    // in GNU ld and lld's MinGW driver.
    let optional_start = command_directives.len();
    let imported_directives = whole_directives.len();
    let optional: Vec<&[u8]> = pe_args
        .include_optional
        .iter()
        .map(String::as_bytes)
        .chain(undefined.iter().map(|name| name.as_bytes()))
        .collect();
    for name in inputs::optional_includes(&optional, &pe_args.include_glob, &datas)? {
        whole_directives.push([b"/include:".as_slice(), name.as_slice()].concat());
    }
    // `--require-defined` is lld's MinGW `/include`: undefined is an error.
    for name in require_defined {
        command_directives.push(format!("/include:{name}"));
    }
    // `--defsym name=other` resolves `name` to `other`.
    for (name, target) in defsym_aliases {
        command_directives.push(format!("/alternatename:{name}={target}"));
    }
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
        } else if let Some((data, path)) = datas
            .iter()
            .zip(&paths)
            .find(|(data, _)| bald_llvm_lto::is_bitcode(data))
        {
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
                    .chain(
                        whole_directives[imported_directives..]
                            .iter()
                            .map(Vec::as_slice),
                    )
                    .chain(
                        command_directives[optional_start..]
                            .iter()
                            .map(String::as_bytes),
                    )
                    .chain(
                        whole_directives[..imported_directives]
                            .iter()
                            .map(Vec::as_slice),
                    ),
            )?;
            paths.insert(0, "<command line>".into());
            datas.insert(0, input_context.storage().retain(data).as_slice());
            lazy.insert(0, false);
        }
        if !defsyms.is_empty() {
            let data = bald_pe_command_symbols::absolute_object(machine, defsyms)?;
            paths.insert(0, "<defsym>".into());
            datas.insert(0, input_context.storage().retain(data).as_slice());
            lazy.insert(0, false);
        }
    }
    timer.phase("pe-load");
    let mut explicit_exports = pe_args
        .exports
        .iter()
        .map(|value| bald_pe_export_request::parse_export(value.as_bytes(), "command line"))
        .collect::<Result<Vec<_>>>()?;
    if let Some(definition) = &mut module_definition {
        explicit_exports.append(&mut definition.exports);
    }
    // Default-library discovery can revisit extraction. Thin members are real
    // inputs: stage each path once and retain the same bytes for every round.
    for import in &mut whole_imports {
        import.member.0 = paths
            .iter()
            .position(|path| path.to_string_lossy() == import.library)
            .context("whole import archive disappeared from inputs")?;
    }
    let mut extraction_cache = ExtractionCache {
        rewrite_member,
        eager_imports: whole_imports.clone(),
        ..ExtractionCache::default()
    };
    let mut generated_slots: Vec<usize> = Vec::new();
    let mut auto_imports = auto_import::Aliases::default();
    let mut stdcall_fixups = stdcall::Fixups {
        dll_cdecl,
        undecorated_only: pe_args.lld_link,
        ..stdcall::Fixups::default()
    };
    let mut default_libraries = DefaultLibraryCache::with_overlay(overlay);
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
            ExportRoots {
                requests: &explicit_exports,
                i386,
                msvc: pe_args.lld_link,
                mingw: pe_args.lld_mingw,
                fixup: pe_args.stdcall.fixup,
            },
            &lazy,
            &mut extraction_cache,
            &mut lto,
            &mut |name| timer.phase(name),
        )?;
        if let Some(object) = objects
            .iter()
            .find(|object| bald_pe_driver_lto::is_gcc_lto_slim(object))
        {
            bail!(
                "{}: GCC LTO (-flto) input, but no linker plugin is available for PE: \
                 recompile without -flto or with -ffat-lto-objects",
                object.name
            );
        }
        // GNU ld takes no image settings from `.drectve`: its /ENTRY,
        // /SUBSYSTEM, /STACK and /RELEASE are unrecognized there.
        settings = if pe_args.lld_link {
            directives::image_settings(objects.iter().map(|object| &**object))?
        } else {
            directives::ImageSettings::default()
        };
        // lld-link: the last `.drectve` /ENTRY, unless the command line
        // named one. Each is tried once, so an entry whose root drops the
        // object naming another cannot cycle.
        if !pe_args.no_entry
            && (defaulted_entry || directive_entries.contains(&requested_entry))
            && let Some(name) = settings.entry.clone()
            && directive_entries.insert(name.clone())
        {
            entry = if i386 {
                i386_entry(&name, false, dll, msvc_entries, pe_args.lld_link)
            } else {
                name.clone()
            };
            requested_entry = name;
            defaulted_entry = false;
            continue;
        }
        let subsystem = settings.subsystem(pe_args.subsystem.as_deref());
        let lld_link_inference = msvc_entries && subsystem.is_none();
        // Only LLVM bitcode named no machine before: its objects do now.
        if !i386
            && objects
                .iter()
                .any(|object| object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386)
        {
            i386 = true;
            if !pe_args.no_entry {
                entry = i386_entry(&entry, defaulted_entry, dll, msvc_entries, pe_args.lld_link);
                continue;
            }
        }
        // lld-link's /entry:name, with no `_name`, may be a decorated one.
        if pe_args.lld_link
            && !pe_args.no_entry
            && !defaulted_entry
            && let Some(mangled) = mangled_entry(&entry, i386, &extraction_cache)
        {
            entry = mangled;
            continue;
        }
        if !dll && defaulted_entry && !wdm {
            // Infer the CRT startup from application definitions, including
            // lazy archive symbols. Do this before discovering more CRT
            // libraries: pulling mainCRTStartup for a wmain application
            // otherwise creates an unresolved reference to main.
            let mains =
                inputs::main_definitions(&mut eager_entry_definitions, &extraction_cache, i386);
            // GNU ld's entries for `--subsystem native`, `posix` and `wince`.
            let gnu = subsystem
                .filter(|_| !pe_args.lld_link)
                .and_then(subsystem_id);
            let startup = if gnu == Some(1) {
                "NtProcessStartup"
            } else if gnu == Some(7) {
                "__PosixProcessStartup"
            } else if gnu == Some(9) {
                "WinMainCRTStartup"
            } else if is_gui_subsystem(subsystem)
                || (lld_link_inference && infer_subsystem(dll, mains) == Some(SUBSYSTEM_GUI))
            {
                // GNU ld takes its entry from the subsystem alone: mingw's
                // startup code calls `wmain` or `wWinMain` itself.
                if msvc_entries && !mains[2] && mains[3] {
                    "wWinMainCRTStartup"
                } else {
                    "WinMainCRTStartup"
                }
            } else if msvc_entries && !mains[0] && mains[1] {
                "wmainCRTStartup"
            } else {
                "mainCRTStartup"
            };
            let startup = if i386 {
                format!("_{startup}")
            } else {
                startup.to_owned()
            };
            if entry != startup {
                entry = startup;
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
            pe_args.lld_link || request.ld_lld,
            input_context.cache_recorder(),
        )?
        else {
            if i386
                && (!pe_args.lld_link || pe_args.lld_mingw)
                && pe_args.stdcall.fixup
                && let Some(directives) = stdcall_fixups.discover(&objects, &imports)?
            {
                let bytes = directives::object(objects[0].header.machine, &directives)?;
                paths.push("<stdcall-fixup>".into());
                datas.push(input_context.storage().retain(bytes).as_slice());
                extraction_cache = ExtractionCache {
                    rewrite_member,
                    eager_imports: whole_imports.clone(),
                    ..ExtractionCache::default()
                };
                eager_entry_definitions = None;
                continue;
            }
            if (pe_args.auto_import || !(pe_args.lld_link || pe_args.auto_import_disabled))
                && let Some(aliases) =
                    auto_imports.discover(&objects, &imports, &extraction_cache)?
            {
                let machine = objects
                    .first()
                    .map(|o| o.header.machine)
                    .or(pe_args.machine)
                    .unwrap_or(IMAGE_FILE_MACHINE_AMD64);
                let bytes = auto_import::object(machine, &aliases)?;
                paths.push("<auto-import>".into());
                datas.push(input_context.storage().retain(bytes).as_slice());
                extraction_cache = ExtractionCache {
                    rewrite_member,
                    eager_imports: whole_imports.clone(),
                    ..ExtractionCache::default()
                };
                eager_entry_definitions = None;
                continue;
            }
            if let Some(generated) = lto.compile(
                &objects,
                bald_pe_driver_lto::roots::Roots {
                    entry: &entry,
                    exports: &explicit_exports,
                    export_all: pe_args.export_all_symbols,
                    i386,
                    stdcall: bald_pe_write_types::StdcallExports {
                        msvc: pe_args.lld_link,
                        ..pe_args.stdcall
                    },
                    filter: bald_pe_auto_export::filter::AutoExportFilter {
                        lld: pe_args.lld_link || request.ld_lld,
                        eager_members: Some(&eager_exports),
                        symbols: &pe_args.excluded_symbols,
                        libraries: &pe_args.excluded_libraries,
                        modules: &pe_args.excluded_modules,
                        version_script: request.version_script,
                        i386,
                        no_default_excludes: pe_args.no_default_excludes,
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
                extraction_cache = ExtractionCache {
                    rewrite_member,
                    eager_imports: whole_imports.clone(),
                    ..ExtractionCache::default()
                };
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
    // lld-link infers a missing /SUBSYSTEM from the entry functions defined,
    // lazily or not; under -lldmingw, a DLL's is GUI and a program's console.
    let subsystem = if pe_args.lld_mingw
        && settings.subsystem(pe_args.subsystem.as_deref()).is_none()
    {
        Some(if dll {
            SUBSYSTEM_GUI
        } else {
            SUBSYSTEM_CONSOLE
        })
    } else if pe_args.lld_link && settings.subsystem(pe_args.subsystem.as_deref()).is_none() {
        let mains = inputs::main_definitions(&mut eager_entry_definitions, &extraction_cache, i386);
        infer_subsystem(dll, mains)
    } else {
        None
    };
    drop(extraction_cache);
    let lto_emitted = lto.take_emitted();
    let mut comdats = lto.take_comdats();
    // The final selection sees these as decided: warn of them as it would.
    if pe_args.force_multiple {
        warnings.append(&mut comdats.duplicates);
    }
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
    // GNU ld and lld-link warn of each fixup unless asked for them.
    if pe_args.stdcall.fixup_warnings && !stdcall_fixups.made.is_empty() {
        for (name, target) in &stdcall_fixups.made {
            let resolving = if pe_args.lld_link {
                "Resolving"
            } else {
                "resolving"
            };
            warnings.push(format!("{resolving} {name} by linking to {target}"));
        }
        // lld-link gives no hint.
        if !pe_args.lld_link {
            warnings.push(
                "use --enable-stdcall-fixup to disable these warnings, \
                 --disable-stdcall-fixup to disable these fixups"
                    .to_owned(),
            );
        }
    }
    timer.phase("pe-parse");
    Ok((
        LoadedInputs {
            objects,
            imports,
            entry,
            paths,
            datas,
            thin_paths,
            resource_paths,
            module_definition,
            explicit_exports,
            auto_import_names: auto_imports.names,
            subsystem,
            settings,
            warnings,
            lto_emitted,
        },
        compact_arena,
    ))
}
/// lld-link's findMangle() of an undefined entry, among the symbols defined
/// eagerly or by a library's index: on i386 the first stdcall, fastcall,
/// vectorcall or C++ function of its name, elsewhere the C++ one.
fn mangled_entry(
    entry: &str,
    i386: bool,
    cache: &bald_pe_extract_types::ExtractionCache<'_>,
) -> Option<String> {
    let eager = cache.object_slots.iter().flat_map(|&slot| {
        let object = &cache.objects[&(slot, u64::MAX)];
        object
            .symbols
            .iter()
            .filter(|symbol| {
                symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0
            })
            .map(|symbol| object.symbol_name(symbol))
    });
    let indexed = cache
        .names
        .iter()
        .filter(|&(id, _)| cache.definers.get(id).is_some_and(Option::is_some))
        .map(|(_, name)| name);
    let names: Vec<&[u8]> = eager.chain(indexed).collect();
    if names.contains(&entry.as_bytes()) {
        return None;
    }
    bald_pe_write_types::find_mangle(entry, i386, false, names)
        .map(|name| String::from_utf8_lossy(name).into_owned())
}
/// lld-link's subsystem for an image without /SUBSYSTEM: a DLL is a GUI
/// image; otherwise `main` or `wmain` makes a console one, `WinMain` or
/// `wWinMain` a GUI one, and anything else cannot be inferred.
fn infer_subsystem(dll: bool, [main, wmain, win_main, w_win_main]: [bool; 4]) -> Option<u16> {
    if dll || (!main && !wmain && (win_main || w_win_main)) {
        Some(SUBSYSTEM_GUI)
    } else if main || wmain {
        Some(SUBSYSTEM_CONSOLE)
    } else {
        None
    }
}
/// The entry of a 32-bit x86 link, which decorates C names with `_`. A
/// default entry (`defaulted`) is the CRT's: GNU ld's `_` plus its name, with
/// `@12` for a DLL's stdcall entry; lld-link's MSVC CRT names its DLL entry
/// `__DllMainCRTStartup@12` (MinGW's under -lldmingw). A named entry is
/// GNU ld's verbatim and lld-link's decorated.
fn i386_entry(entry: &str, defaulted: bool, dll: bool, msvc: bool, lld_link: bool) -> String {
    match (defaulted, dll, lld_link) {
        (true, true, _) if msvc => "__DllMainCRTStartup@12".to_owned(),
        (true, true, _) => "_DllMainCRTStartup@12".to_owned(),
        (false, _, false) => entry.to_owned(),
        _ if entry.starts_with('?') => entry.to_owned(),
        _ => format!("_{entry}"),
    }
}
