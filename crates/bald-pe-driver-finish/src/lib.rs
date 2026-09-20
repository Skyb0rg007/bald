use bald_pe_driver_directives as directives;
use bald_pe_driver_relink::relink;
use bald_pe_driver_types::LinkRequest;
use bald_pe_resources::resources;

use anyhow::{Context, Result};
use bald_coff as coff;
use bald_input_load::{InputContext, mmap_input};
use bald_pe_implib::{definition_file, import_library};
use bald_pe_write_link::{
    link_with_outputs_timed, link_with_pdb_output_timed, link_with_pdb_timed,
};
use bald_pe_write_plan::{PeOptions, SUBSYSTEM_CONSOLE, SUBSYSTEM_GUI};

use bald_pe_driver_types::LoadedInputs;
pub fn finish<'link>(
    input_context: &InputContext<'link>,
    request: LinkRequest<'_, '_>,
    loaded: LoadedInputs<'link>,
    timer: &mut bald_timing::Timer,
) -> Result<()> {
    let LinkRequest {
        output,
        output_transaction,
        shared,
        image_base,
        allow_multiple_definition,
        gc_sections,
        icf,
        incremental,
        options: pe_args,
        ..
    } = request;
    let dll = shared;
    let LoadedInputs {
        objects,
        imports,
        entry,
        paths,
        thin_paths,
        resource_paths,
        module_definition,
        explicit_exports,
        auto_import_names,
    } = loaded;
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
        auto_import_symbols: auto_import_names,
        incremental,
        incremental_record: input_context.cache_read().is_enabled() && !pe_args.auto_import,
        incremental_inputs: (incremental && input_context.cache_read().is_enabled()).then(|| {
            paths
                .iter()
                .chain(thin_paths.iter())
                .map(|path| path.display().to_string())
                .collect()
        }),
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
                        if bald_input_probe::is_file(input_context.cache_recorder(), &path) {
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
}
