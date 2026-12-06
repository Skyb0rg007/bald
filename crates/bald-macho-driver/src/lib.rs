use anyhow::{Context, Result};
use bald_args_common::{IcfArg, Input};
use bald_args_macho::MachoArgs;
use bald_args_macho::TargetArch;
use bald_error::ResultExt as _;
use bald_error_core::ErrorKind;
use bald_fast_relink_commit::commit_null;
use bald_fast_relink_plan::ForeignVerdict;
use bald_input_load::InputContext;
use bald_macho_atoms::IcfMode;
use bald_macho_core::{Arch, HeaderOptions, MachoOpts, OutputKind};
use bald_macho_driver_dylibs::{DylibRequest, parse as parse_dylibs};
#[cfg(unix)]
use bald_macho_driver_ld64::ensure_executable;
use bald_macho_driver_load::load;
use bald_macho_link as macho_layout;
use bald_macho_load_types::{LoadRequest, LoadedInputs};
use bald_macho_relink_probe::cached_foreign_relink;
use bald_output_io::{OutputMode, OutputTransaction, write_artifact, write_file};
use bald_timing::Timer;
use rustc_hash::FxHashSet;
use std::path::{Path, PathBuf};
pub struct LinkRequest<'view, 'arg> {
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [PathBuf],
    pub output: &'view Path,
    /// `-o` as named, which reports name whatever path the bytes go to.
    pub output_name: &'view Path,
    pub output_transaction: &'view OutputTransaction,
    pub entry: &'view str,
    pub strip_all: bool,
    pub strip_debug: bool,
    pub discard_locals: bool,
    pub icf: IcfArg,
    pub shared: bool,
    pub soname: Option<&'view str>,
    pub relocatable: bool,
    pub force_common: bool,
    pub rpaths: &'view [String],
    pub init: Option<&'view str>,
    pub map_file: Option<&'view Path>,
    pub trace: bool,
    pub why_load: bool,
    pub llvm_options: &'view [String],
    pub options: &'view MachoArgs,
    /// `-u`: names that must be defined, pulled from archives if need be.
    pub undefined: &'view [String],
    /// `-static`: an executable that loads no dylib, not even libSystem.
    pub static_executable: bool,
    /// No thread count was configured, so a large link may use every core.
    pub widen_pool: bool,
    /// `--stats`: say why a relink could not reuse the output.
    pub stats: bool,
    /// `--incremental`: see `HeaderOptions::incremental`.
    pub incremental: bool,
}
/// Whether `objects` laid out with incremental room stay within an arm64
/// branch's reach (when `arm64`) and the image size the writer takes.
fn incremental_fits(objects: &[bald_macho_input::MachoObject<'_>], arm64: bool) -> bool {
    // Room for every function and the reserves past them, generously: the
    // ladder's, or on arm64 the tightest level's, which a layout falls back
    // to (each of an object's atoms, at most one per symbol and section,
    // keeps a sixteenth and 15 bytes more).
    let (mut ladder, mut tight, mut image) = (0u64, 0u64, 0u64);
    for object in objects {
        let functions =
            (object.symbols.iter()).filter(|symbol| !symbol.is_stab() && symbol.is_defined_sect()).count() as u64;
        for section in &object.sections {
            // As `should_skip` in bald-macho-prepare: debug, bitcode and unwind input never reach the image.
            let dropped = (section.in_segment(bald_macho_types::Segment::Dwarf)
                || section.in_segment(bald_macho_types::Segment::Llvm)
                || section.in_segment(bald_macho_types::Segment::Ld))
                || section.is_section(bald_macho_types::SectionKind::CompactUnwind);
            let unwritten = dropped || matches!(section.flags & bald_macho_types::SECTION_TYPE, 0x1 | 0xc | 0x12);
            if section.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0 {
                ladder += bald_input_types::incremental_slot_of(section.size);
                tight += section.size + section.size / 16 + 15;
            } else if !unwritten {
                image += section.size + section.size / 8;
            }
        }
        (ladder, tight) = (ladder + functions * 48, tight + functions * 15);
    }
    let code = if arm64 { tight + tight / 4 + (1 << 20) } else { ladder + ladder / 8 };
    !(arm64 && code > bald_input_types::INCREMENTAL_ARM64_CODE) && code + image < 448 << 20
}
/// Loaded input relocations from which a link runs on every core; see
/// `link_inner`.
const WIDE_POOL_MIN_RELOCATIONS: usize = 750_000;

pub fn link(
    input_context: &InputContext<'_>,
    cache_commit: bald_input_cache_state::CacheCommit<'_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    request: LinkRequest<'_, '_>,
    timer: &mut Timer,
) -> bald_error_core::Result<()> {
    validate_output_options(&request)?;
    if input_context.cache_recorder().is_enabled() {
        diagnostics.retain_warnings();
    }
    let result =
        link_inner(input_context, cache_commit, diagnostics, request, timer).with_kind(ErrorKind::InvalidInput);
    for text in diagnostics.take_retained_warnings() {
        if !bald_input_cache_state::fast_relink_committed(input_context.cache_read()) {
            bald_input_cache_state::note_warning(input_context.cache_recorder(), &text);
        }
    }
    result
}

/// Validate before cache replay, LTO or writing any artifacts.
fn validate_output_options(request: &LinkRequest<'_, '_>) -> bald_error_core::Result<()> {
    let args = request.options;
    let relocatable = request.relocatable;
    let executable = !relocatable && !request.shared && !args.bundle;
    let static_output = executable && request.static_executable;
    let conflict = if args.stack_size.is_some() && !executable {
        Some("-stack_size requires an executable output")
    } else if args.pagezero_size.is_some_and(|size| size != 0) && !executable {
        Some("-pagezero_size requires an executable output when nonzero")
    } else if !request.rpaths.is_empty() && (relocatable || static_output) {
        Some("-rpath requires a dynamic final linked image")
    } else if !args.dyld_env.is_empty() && (!executable || static_output) {
        Some("-dyld_env can only be used when creating executable output with dyld")
    } else if args.fixup_chains == Some(true) && (relocatable || static_output) {
        Some("-fixup_chains requires a dynamic final linked image")
    } else if relocatable && args.dead_strip {
        Some("-r and -dead_strip cannot be used together")
    } else if relocatable && args.client_name.is_some() {
        Some("-client_name requires a final linked image")
    } else if request.init.is_some() && (!request.shared || args.bundle || relocatable) {
        Some("-init requires -dylib")
    } else {
        None
    };
    if let Some(message) = conflict {
        return Err(bald_error::message(ErrorKind::InvalidInvocation, message));
    }
    if relocatable {
        if request.map_file.is_some() {
            return Err(bald_error::message(ErrorKind::UnsupportedFeature, "-map is not supported with Mach-O -r"));
        }
        args.validate_partial_options().map_err(anyhow::Error::msg).with_kind(ErrorKind::UnsupportedFeature)?;
    }
    Ok(())
}

#[expect(clippy::wildcard_enum_match_arm)]
fn link_inner(
    input_context: &InputContext<'_>,
    cache_commit: bald_input_cache_state::CacheCommit<'_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    request: LinkRequest<'_, '_>,
    timer: &mut Timer,
) -> Result<()> {
    let LinkRequest {
        inputs,
        lib_dirs,
        output,
        output_name,
        output_transaction,
        entry,
        strip_all,
        strip_debug,
        discard_locals,
        icf,
        shared,
        soname,
        relocatable,
        force_common,
        rpaths,
        init,
        map_file,
        trace,
        why_load,
        llvm_options,
        options: macho_args,
        undefined,
        static_executable,
        widen_pool,
        stats,
        incremental,
    } = request;
    // Both dylib passes of this link share the stubs either one locates.
    let reexports = bald_macho_reexport_memo::Memo::default();
    bald_macho_driver_ld64::validate_namespace(macho_args, shared)?;
    let rpaths = &bald_macho_driver_ld64::rpaths(diagnostics, macho_args, rpaths)[..];
    let static_output = static_executable && !shared && !macho_args.bundle;
    // LLD's LTO options are checked whether or not an input is bitcode.
    let lto = bald_macho_driver_lto::settings::settings(macho_args)?.adapter;
    let (index_only, emit_llvm) = (lto.index_only, lto.emit_llvm);
    bald_macho_driver_load::enable_copy_hashes(
        input_context,
        !relocatable && !incremental && icf == IcfArg::None && !index_only && !emit_llvm,
    );
    // Null-link proofs cover the image, not LTO side files or full-link diagnostics.
    if bald_env::macho_zero_ar_date()
        && macho_args.object_path_lto.is_none()
        && !index_only
        && !emit_llvm
        && !lto.save_temps
        && macho_args.dependency_info.is_none()
        && !macho_args.warn_unused_dylibs
        && !macho_args.warn_duplicate_libraries
        && !macho_args.print_dylib_search
        && !macho_args.strict_auto_link
        && !macho_args.warn_dylib_install_name
        && !macho_args.no_pie
        && !trace
        && !why_load
        && macho_args.why_live.is_empty()
    {
        let verdict = cached_foreign_relink(input_context.cache_read(), inputs, !incremental);
        // A renamed input the debug map names needs its new path there, as
        // rustc renames its objects every build: a patch with no changed
        // bytes rewrites the debug map.
        #[cfg(unix)]
        let verdict = match verdict {
            ForeignVerdict::Null(plan)
                if plan
                    .rename
                    .as_ref()
                    .is_some_and(|rename| bald_macho_patch_proof::debug_map_names(output, &rename.renamed)) =>
            {
                let files = Vec::new();
                let changes = bald_fast_relink_plan::ForeignChanges::new(plan, files);
                ForeignVerdict::Changed(changes)
            }
            verdict => verdict,
        };
        let retained_map = map_file.and_then(|_| bald_relink_artifact::load(input_context.cache_read()));
        let verdict = match verdict {
            ForeignVerdict::Null(plan) if map_file.is_some() && (retained_map.is_none() || plan.rename.is_some()) => {
                ForeignVerdict::Full(bald_fast_relink_plan::FastRelinkMiss::MapNeedsRebuild)
            }
            ForeignVerdict::Changed(changes)
                if map_file.is_some() && (retained_map.is_none() || changes.cache.rename.is_some()) =>
            {
                ForeignVerdict::Full(bald_fast_relink_plan::FastRelinkMiss::MapNeedsRebuild)
            }
            verdict => verdict,
        };
        if matches!(&verdict, ForeignVerdict::Full(miss) if miss.kind() == bald_relink_reason::Kind::Performance) {
            bald_input_cache_state::veto_replan(input_context.cache_read());
        }
        match verdict {
            ForeignVerdict::Null(plan) => {
                // chmod changes ctime, not the output identity used by the
                // null-link proof, so restore an accidentally cleared
                // executable bit explicitly. A -r object has none, as ld64
                // creates it 0666 less the umask.
                #[cfg(unix)]
                if !relocatable {
                    ensure_executable(output)?;
                }
                commit_null(cache_commit, &plan)?;
                for warning in &plan.warnings {
                    diagnostics.replay_warning(warning);
                }
                // The commit may move the output's timestamp: the kept copy
                // of an incremental output follows it.
                if incremental && let Some(cache) = input_context.cache_read().cache_path() {
                    let (output, cache) = (output.to_owned(), cache.to_owned());
                    input_context.defer(move |_| bald_output_retain::retain(&output, &cache));
                }
                if let Some((map, bytes)) = map_file.zip(retained_map.as_deref()) {
                    bald_relink_artifact::replay(input_context.cache_read(), output, map, bytes, output_transaction)?;
                }
                timer.phase("null-link");
                return Ok(());
            }
            #[cfg(unix)]
            ForeignVerdict::Changed(changes) if !macho_args.app_extension_safe => {
                let hidden_archives = if incremental && !macho_args.hidden_inputs.is_empty() {
                    bald_macho_driver_load::hidden_archives(
                        input_context,
                        &LoadRequest {
                            output,
                            inputs,
                            lib_dirs,
                            entry,
                            shared,
                            relocatable,
                            incremental,
                            init,
                            undefined,
                            trace,
                            why_load,
                            llvm_options,
                            options: macho_args,
                            reexports: &reexports,
                        },
                    )?
                } else {
                    Vec::new()
                };
                let entry = (!shared && !macho_args.bundle).then_some(entry);
                let entries =
                    entry.map(|entry| bald_macho_core::entry_candidates(entry, static_executable)).unwrap_or_default();
                let required: Vec<&str> = entries
                    .iter()
                    .map(String::as_str)
                    .chain(init)
                    .chain(undefined.iter().map(String::as_str))
                    .chain(macho_args.literal_export_names().filter_map(|name| std::str::from_utf8(name).ok()))
                    .chain(macho_args.aliases.iter().map(|(real, _)| real.as_str()))
                    .collect();
                let patched = if incremental
                    && !macho_args.objc_stubs_small
                    && macho_args.byte_policies_fit_snapshot()
                    && map_file.is_none()
                    && macho_args.commons == bald_args_macho::Commons::IgnoreDylibs
                {
                    bald_macho_incr::patch::patch(
                        &bald_macho_incr::patch::PatchRequest {
                            context: input_context,
                            cache: cache_commit,
                            output,
                            transaction: output_transaction,
                            split: bald_macho_incr_place::place::Split {
                                // An incremental link splits every symbol.
                                all: true,
                                dead_strip: macho_args.dead_strip,
                                keep_all_globals: shared || macho_args.bundle || macho_args.export_dynamic,
                                weak_exports: false,
                                binds_to_weak: false,
                                data_const: false,
                            },
                            symbols: bald_macho_incr_linkedit::linkedit::SymbolOptions {
                                header_symbol: OutputKind::from_flags(shared, macho_args.bundle).header_symbol(),
                                discard_locals: discard_locals || strip_all,
                                oso_prefix: macho_args.oso_prefix.as_deref(),
                                debug_map: !(strip_debug || strip_all),
                                exported: macho_args.exported_symbols.as_deref(),
                                unexported: macho_args.unexported_symbols.as_deref(),
                                aliases: &macho_args.aliases,
                            },
                            no_weak_imports: macho_args.no_weak_imports,
                            optimize_hints: !macho_args.ignore_optimization_hints,
                            no_inits: macho_args.no_inits,
                            hidden_archives: &hidden_archives,
                            dylibs: bald_macho_incr_imports::DylibSearch::new(
                                &macho_args.syslibroot,
                                &macho_args.dylib_files,
                                !macho_args.no_implicit_dylibs && !macho_args.flat_namespace,
                                macho_args.platform_version.0,
                            )
                            .with_min_os(macho_args.platform_version.1)
                            .with_loader(macho_args.bundle_loader.as_deref()),
                            static_executable,
                            required: &required,
                            entry,
                            init,
                            // As the full link's header options; renames route by name instead.
                            data_const: &|arch| {
                                macho_args.section_renames.is_empty()
                                    && macho_args.segment_renames.is_empty()
                                    && macho_args.data_const.unwrap_or_else(|| {
                                        let no_pie =
                                            macho_args.no_pie && !shared && !macho_args.bundle && arch != Arch::Arm64;
                                        bald_macho_driver_ld64::data_const_by_default(
                                            macho_args.platform_version,
                                            no_pie,
                                        )
                                    })
                            },
                        },
                        &changes,
                        &mut |name| timer.phase(name),
                    )
                } else {
                    bald_macho_patch::patch::patch(
                        &bald_macho_patch::patch::PatchRequest {
                            context: input_context,
                            cache: cache_commit,
                            output,
                            transaction: output_transaction,
                        },
                        &changes,
                    )
                    .map_err(bald_relink_reason::Decline::proof)
                };
                if patched.as_ref().is_err_and(|r| r.kind == bald_relink_reason::Kind::Performance) {
                    bald_input_cache_state::veto_replan(input_context.cache_read());
                }
                if patched.is_err() {
                    // Staged and possibly torn: the full link starts afresh.
                    let _ = output_transaction.discard(output);
                }
                match patched {
                    Ok(()) => {
                        if !relocatable {
                            ensure_executable(output)?;
                        }
                        if let Some((map, bytes)) = map_file.zip(retained_map.as_deref()) {
                            bald_relink_artifact::replay(
                                input_context.cache_read(),
                                output,
                                map,
                                bytes,
                                output_transaction,
                            )?;
                        }
                        for warning in &changes.cache.warnings {
                            diagnostics.replay_warning(warning);
                        }
                        timer.phase("patch-link");
                        return Ok(());
                    }
                    Err(reason) if stats => {
                        eprintln!("bald: fast relink declined: {reason}");
                    }
                    Err(_) => {}
                }
            }
            ForeignVerdict::Full(miss) if stats => {
                eprintln!("bald: fast relink declined: {miss}");
            }
            _ => {}
        }
    }
    bald_macho_driver_ld64::warn_ignored_options(diagnostics, macho_args, shared);
    // Full links record fresh input notes; old notes cannot certify a replacement.
    bald_relink_artifact::forget(input_context);
    bald_input_cache_state::mark_cache_stale(input_context.cache_recorder());
    let LoadedInputs {
        loader_exports,
        loader_weak_exports,
        lto_hidden_definitions,
        lto_facts,
        lto_references,
        mut paths,
        duplicate_archives,
        hidden_archives,
        mut objects,
        dylib_paths,
        target_cputype,
        target_subtype,
        explicit_dylibs,
        lto_objects,
        lto_strong_references,
        lto_emitted,
        missing_autolinks,
        foreign_objects,
    } = load(
        input_context,
        LoadRequest {
            output,
            inputs,
            lib_dirs,
            entry,
            shared,
            relocatable,
            incremental,
            init,
            trace,
            why_load,
            llvm_options,
            options: macho_args,
            undefined,
            reexports: &reexports,
        },
        diagnostics,
        &mut |phase| timer.phase(phase),
    )?;
    // As ld64.lld: the index files, or the bitcode, are the output.
    if index_only {
        return Ok(());
    }
    if let Some(bitcode) = lto_emitted {
        write_file(output, bitcode, output_transaction, OutputMode::Regular)?;
        return Ok(());
    }
    for warning in foreign_objects {
        diagnostics.warn(format_args!("{warning}"));
    }
    for path in duplicate_archives {
        diagnostics.warn(format_args!("duplicate library: {}", path.display()));
    }
    let ld64 = bald_macho_driver_ld64::apply(
        diagnostics,
        macho_args,
        OutputKind::from_flags(shared, macho_args.bundle),
        Arch::from_cputype(target_cputype),
        soname,
        &missing_autolinks,
        &objects,
    )?;
    bald_macho_driver_ld64::warn_hidden_exports(diagnostics, macho_args, &objects);
    for (path, bytes) in &lto_objects {
        // Refuse an input alias before opening the side output for writing.
        if let Ok(existing) = std::fs::canonicalize(path) {
            anyhow::ensure!(
                !paths.iter().any(|input| std::fs::canonicalize(input).ok().as_ref() == Some(&existing)),
                "-object_path_lto must not overwrite an input"
            );
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating LTO object directory {}", parent.display()))?;
        }
        write_artifact(path, bytes, output_transaction)
            .with_context(|| format!("cannot write -object_path_lto {}", path.display()))?;
    }
    let image_info_segment = (!relocatable).then(|| {
        if macho_args
            .data_const
            .unwrap_or_else(|| bald_macho_driver_ld64::data_const_by_default(macho_args.platform_version, ld64.no_pie))
        {
            "__DATA_CONST"
        } else {
            "__DATA"
        }
    });
    bald_macho_coalesce::merge_objc_image_info(&mut objects, image_info_segment, &mut |text| {
        diagnostics.warn(format_args!("{text}"))
    })
    .map_err(anyhow::Error::msg)?;
    // Refuse a report that would replace an input before the image is opened:
    // reusing the previous output's file consumes it, so a refusal found only
    // when the reports are published would leave no previous output to keep.
    for report in map_file.into_iter().chain(macho_args.dependency_info.as_deref()) {
        output_transaction.check_artifact(report)?;
    }
    if relocatable {
        if explicit_dylibs > 0 {
            diagnostics.warn(format_args!("-r ignores dynamic libraries on the command line"));
        }
        bald_macho_rel::hide_unexported(
            &mut objects,
            macho_args.exported_symbols.as_deref(),
            macho_args.unexported_symbols.as_deref(),
        )?;
        let reuse = bald_relink_reuse::Session::open_derived(
            input_context.cache_read(),
            bald_relink_reuse::ReuseStore::MachoPartial,
        );
        let image = bald_macho_rel::build_reusing(
            &mut objects,
            macho_args.platform_version,
            macho_args.demangle,
            discard_locals,
            macho_args.keep_private_externs,
            (force_common, macho_args.max_default_common_align.unwrap_or(15)),
            reuse.as_deref(),
        )?;
        write_file(output, &image, output_transaction, OutputMode::Regular)?;
        bald_macho_dependency_info::write(macho_args, &paths, output_name, output_transaction)?;
        if let Some(reuse) = reuse {
            reuse.save();
            if stats {
                reuse.report();
            }
        }
        timer.phase("write");
        return Ok(());
    }
    // An incremental layout gives every function room to grow and has no
    // branch islands: code it would spread past an arm64 branch's reach, or
    // an image past the size the writer takes, is laid out as a plain link.
    // Compact selector stubs have no retained-patch representation yet.
    let incremental = incremental && !macho_args.objc_stubs_small && {
        let fits = incremental_fits(&objects, target_cputype == bald_macho_types::CPU_TYPE_ARM64);
        if !fits && stats {
            eprintln!("bald: the image is too large to keep incremental room; linked without it");
        }
        fits
    };
    let parsed_dylibs = parse_dylibs(DylibRequest {
        input_context,
        record_paths: macho_args.dependency_info.is_some(),
        missing: macho_args.dependency_info.as_ref().map(|_| &macho_args.dependency_misses),
        overrides: &macho_args.dylib_files,
        inputs: &dylib_paths,
        objects: &objects,
        target_cputype,
        target_subtype,
        platform: macho_args.platform_version.0,
        min_os: macho_args.platform_version.1,
        export_patterns: &macho_args
            .export_patterns()
            .filter(|name| name.bytes().any(|byte| b"*?[".contains(&byte)))
            .cloned()
            .collect::<Vec<_>>(),
        library_paths: lib_dirs,
        framework_paths: &macho_args.framework_dirs,
        no_default_search: macho_args.no_default_search,
        syslibroot: &macho_args.syslibroot,
        executable: (!shared && !macho_args.bundle).then_some(output),
        runtime_paths: rpaths,
        flat_namespace: macho_args.flat_namespace,
        reexports: &reexports,
        app_extension_safe: macho_args.app_extension_safe,
        implicit_dylibs: !macho_args.no_implicit_dylibs && !macho_args.flat_namespace,
        roots: &(undefined.iter().map(String::as_bytes))
            .chain(lto_strong_references.iter().map(Vec::as_slice))
            .chain(lto_references.iter().map(|(name, _)| name.as_slice()))
            .chain((!shared && !macho_args.bundle).then_some(entry.as_bytes()))
            .chain(macho_args.export_patterns().map(|name| name.as_bytes()))
            .chain(macho_args.aliases.iter().map(|(real, _)| real.as_bytes()))
            .chain(bald_macho_driver_ld64::common_roots(macho_args.commons, &objects))
            .filter(|name| !name.iter().any(|byte| b"*?[".contains(byte)))
            .collect::<Vec<_>>(),
    })?;
    bald_macho_driver_ld64::validate_clients(macho_args, output, &parsed_dylibs.dylibs[..explicit_dylibs])?;
    bald_macho_driver_ld64::warn_undefined_roots(diagnostics, macho_args, undefined, &objects, &parsed_dylibs.dylibs);
    bald_macho_driver_ld64::warn_dylibs(diagnostics, macho_args, &parsed_dylibs.dylibs);
    paths.extend(parsed_dylibs.dependency_paths);
    let (dylibs, implicit_parents) = (parsed_dylibs.dylibs, parsed_dylibs.implicit_parents);
    bald_macho_driver_ld64::commons(
        macho_args.commons,
        &mut objects,
        dylibs.iter().flat_map(|d| d.exports.iter().map(Vec::as_slice)),
    )?;
    let page = Arch::from_cputype(target_cputype).map_or(0x4000, Arch::page);
    if let Some(size) = macho_args.stack_size {
        anyhow::ensure!(size % page == 0, "-stack_size must be a multiple of segment alignment");
        anyhow::ensure!(
            target_cputype != bald_macho_types::CPU_TYPE_ARM64 || size <= 512 * 1024 * 1024,
            "-stack_size exceeds the arm64 limit of 512MB"
        );
    }
    let pagezero_size = macho_args.pagezero_size.map(|size| {
        // ld64 rounds down; a sub-page request removes __PAGEZERO entirely.
        let aligned = size & !(page - 1);
        if aligned != size {
            diagnostics.warn(format_args!("-pagezero_size not aligned, rounded down to: {aligned:#x}"));
        }
        aligned
    });
    let explicit_install_names: FxHashSet<_> = if macho_args.warn_unused_dylibs {
        dylibs.iter().take(explicit_dylibs).map(|dylib| dylib.install_name.clone()).collect()
    } else {
        Default::default()
    };
    if macho_args.warn_duplicate_libraries {
        let mut seen = FxHashSet::default();
        let mut warned = FxHashSet::default();
        for dylib in dylibs.iter().take(explicit_dylibs) {
            if !seen.insert(&dylib.install_name) && warned.insert(&dylib.install_name) {
                diagnostics.warn(format_args!("duplicate library: {}", dylib.install_name));
            }
        }
    }
    let sectcreate = macho_args.created_sections();
    let oso_prefix = match macho_args.oso_prefix.as_deref() {
        Some(".") => Some(format!("{}/", std::env::current_dir().context("cannot resolve -oso_prefix .")?.display())),
        other => other.map(str::to_string),
    };
    bald_macho_driver_load::attach_signature_reuse(input_context, &mut objects);
    // Rollback removes the staged image and may restore the previous output.
    #[cfg(unix)]
    let output_file = {
        // Darwin caches signatures by inode; full images need fresh inodes.
        // A loaded dylib or bundle must not change under its process.
        if cfg!(target_os = "macos") || shared || macho_args.bundle {
            output_transaction.reuse_in_place_only_when_unused();
        }
        let (file, _) = bald_output_io::open_output(output, output_transaction)?;
        file.set_len(0).with_context(|| format!("cannot truncate output file {}", output.display()))?;
        file
    };
    // A later link may patch this output only if the link writes nothing
    // a patch would leave stale, and folds no code by content.
    let side_outputs = lto.save_temps
        || macho_args.object_path_lto.is_some()
        || macho_args.dependency_info.is_some()
        || macho_args.warn_unused_dylibs
        || macho_args.warn_duplicate_libraries
        || macho_args.oso_prefix.is_some()
        || !macho_args.why_live.is_empty();
    let order_file = bald_macho_driver_ld64::order_file(macho_args, target_cputype);
    if macho_args.objc_stubs_small && target_cputype == bald_macho_types::CPU_TYPE_X86_64 {
        diagnostics.warn(format_args!("-objc_stubs_small is not supported on x86_64; using fast stubs"));
    }
    let mut options = MachoOpts {
        lto_hidden_definitions: &lto_hidden_definitions,
        lto_strong_references: &lto_strong_references,
        lto_facts: &lto_facts,
        lto_references: &lto_references,
        replan: bald_relink_reuse::Session::open_derived(
            input_context.cache_read(),
            bald_relink_reuse::ReuseStore::Macho,
        ),
        #[cfg(unix)]
        early_output: Some(&output_file),
        #[cfg(not(unix))]
        early_output: None,
        retain_link: input_context.storage().is_one_shot(),
        record_patch: cfg!(unix) && !side_outputs && input_context.cache_read().is_enabled(),
        warn_unused_dylibs: macho_args.warn_unused_dylibs,
        kind: OutputKind::from_flags(shared, macho_args.bundle),
        entry,
        demangle: macho_args.demangle,
        platform_version: macho_args.platform_version,
        install_name: soname.or(macho_args.final_output.as_deref()),
        // A non-PIE image is not slid, and so has no chained rebases.
        chained_fixups: !ld64.no_pie
            && !macho_args.preload
            && macho_args.fixup_chains.unwrap_or_else(|| {
                Arch::from_cputype(target_cputype)
                    .is_none_or(|arch| bald_macho_core::chained_fixups_by_default(arch, macho_args.platform_version))
            }),
        optimize_hints: !macho_args.ignore_optimization_hints,
        exported_symbols: macho_args.exported_symbols.as_deref(),
        unexported_symbols: macho_args.unexported_symbols.as_deref(),
        reexported_symbols: macho_args.reexported_symbols.as_deref(),
        order_file: order_file.as_deref(),
        rpaths,
        ast_paths: &macho_args.ast_paths,
        dead_strip: macho_args.dead_strip,
        undefined_dynamic: macho_args.undefined.dynamic(),
        flat_namespace: macho_args.flat_namespace,
        compatibility_version: macho_args.compatibility_version,
        current_version: macho_args.current_version,
        sectcreate: &sectcreate,
        sectalign: &macho_args.sectalign,
        segprot: &macho_args.segprot,
        aliases: &macho_args.aliases,
        headerpad: macho_args.headerpad,
        headerpad_max: macho_args.headerpad_max,
        strip_debug: strip_debug || strip_all,
        init,
        emit_map: map_file.is_some(),
        header: HeaderOptions {
            call_graph_profile_sort: macho_args.call_graph_profile_sort,
            objc_stubs_small: macho_args.objc_stubs_small,
            encryptable: macho_args.encryptable.unwrap_or(matches!(macho_args.platform_version.0, 2 | 3 | 4 | 11)),
            platform_variant: macho_args.platform_variant,
            keep_icf_stabs: macho_args.keep_icf_stabs,
            cpu_subtype: macho_args.arch.map(|arch| match arch {
                TargetArch::Arm64e => bald_macho_types::CPU_SUBTYPE_ARM64E_ABI_V1,
                TargetArch::X86_64h => bald_macho_types::CPU_SUBTYPE_X86_64_H,
                TargetArch::Arm64 => bald_macho_types::CPU_SUBTYPE_ARM64_ALL,
                TargetArch::X86_64 => bald_macho_types::CPU_SUBTYPE_X86_64_ALL,
            }),
            app_extension_safe: macho_args.app_extension_safe,
            dead_strippable_dylib: macho_args.dead_strippable_dylib,
            stack_size: macho_args.stack_size.unwrap_or(0),
            // Only a dylib carries LC_SUB_FRAMEWORK; see `bald_macho_driver_ld64::apply`.
            umbrella: (macho_args.umbrella.clone()).filter(|_| shared && !macho_args.bundle),
            no_uuid: macho_args.no_uuid,
            no_function_starts: macho_args.no_function_starts.unwrap_or(static_output),
            no_code_signature: macho_args.no_adhoc_codesign.unwrap_or(
                static_output
                    || target_cputype != bald_macho_types::CPU_TYPE_ARM64
                    || !matches!(macho_args.platform_version.0, 1 | 7 | 8 | 9 | 12),
            ),
            pagezero_size,
            image_base: ld64.image_base,
            source_version: macho_args.source_version,
            no_source_version: !macho_args
                .source_version_command
                .unwrap_or_else(|| bald_macho_core::source_version_by_default(macho_args.platform_version)),
            no_version_command: static_output && !macho_args.version_load_command,
            no_dysymtab: static_output,
            incremental,
            no_pie: ld64.no_pie,
            init_offsets: macho_args.init_offsets,
            no_data_in_code: macho_args.no_data_in_code.unwrap_or(static_output),
            string_commands: ld64.string_commands,
            segment_protections: macho_args.segprot.clone(),
            data_const: macho_args.data_const,
            data_const_default: bald_macho_driver_ld64::data_const_by_default(macho_args.platform_version, ld64.no_pie),
            section_renames: macho_args.section_renames.clone(),
            segment_renames: macho_args.segment_renames.clone(),
            export_dynamic: macho_args.export_dynamic,
            deduplicate_strings: macho_args.deduplicate_strings,
            separate_cstring_literals: macho_args.separate_cstring_literals,
            local_symbols: macho_args.local_symbols.clone(),
        },
        oso_prefix: oso_prefix.as_deref(),
        dynamic_lookup: &macho_args.dynamic_lookup,
        no_weak_imports: macho_args.no_weak_imports,
        max_default_common_align: macho_args.max_default_common_align.unwrap_or(15),
        dead_strip_dylibs: macho_args.dead_strip_dylibs,
        loader_exports: &loader_exports,
        loader_weak_exports: &loader_weak_exports,
        previous_dylibs: &parsed_dylibs.previous_dylibs,
        why_live: &macho_args.why_live,
        undefined,
        static_executable,
        no_compact_unwind: macho_args.no_compact_unwind,
        discard_locals: discard_locals || strip_all,
        icf: match icf {
            IcfArg::None if macho_args.deduplicate.unwrap_or(macho_args.optimize > 0) => IcfMode::Deduplicate,
            IcfArg::None => IcfMode::None,
            IcfArg::Safe => IcfMode::Safe,
            IcfArg::All => IcfMode::All,
        },
    };
    options.record_patch &= options.icf == IcfMode::None && options.header.patchable();
    bald_macho_dependency_info::write(macho_args, &paths, output_name, output_transaction)?;
    timer.phase("dylibs");
    bald_macho_driver_ld64::hide_archives(&mut objects, &hidden_archives);
    let mut dylib_uses = bald_macho_driver_ld64::dylib_uses(
        diagnostics,
        macho_args,
        OutputKind::from_flags(shared, macho_args.bundle),
        &paths,
        (dylib_paths.iter()).map(|(path, _, weak, _)| (path.as_path(), *weak)),
        (explicit_dylibs, &implicit_parents),
    )?;
    if let Some(owners) = parsed_dylibs.early_reexports {
        for (index, parent) in *owners {
            dylib_uses[index].reexport_parent = Some(parent);
        }
    }
    // Large links use every core; smaller macOS links favor performance cores.
    let wide_pool = (widen_pool && cfg!(target_os = "macos"))
        .then(|| {
            (objects.iter()).flat_map(|object| &object.sections).map(|section| section.relocs.len()).sum::<usize>()
        })
        .filter(|&relocations| relocations >= WIDE_POOL_MIN_RELOCATIONS)
        .and_then(|_| {
            let cores = std::thread::available_parallelism().map_or(1, usize::from);
            (cores > rayon::current_num_threads())
                .then(|| rayon::ThreadPoolBuilder::new().num_threads(cores).build().ok())
                .flatten()
        });
    let map_libraries = map_file.map(|_| {
        dylibs
            .iter()
            .zip(&dylib_paths)
            .map(|(library, (path, ..))| {
                (library.install_name.clone(), bald_input_file_name::of_path(path).into_owned())
            })
            .collect::<Vec<_>>()
    });
    let run = || macho_layout::link(output, &options, objects, dylibs, &dylib_uses, &mut |phase| timer.phase(phase));
    let mut linked = match &wide_pool {
        Some(pool) => pool.install(run),
        None => run(),
    }?;
    if let (Some(map), Some(libraries)) = (&mut linked.map, &map_libraries) {
        bald_macho_map::input_library_names(map, libraries);
    }
    bald_macho_driver_load::report_copy_hashes(input_context, stats);
    if let Some(reuse) = &options.replan {
        if stats {
            reuse.report();
        }
        // Saving hashes and writes every retained plan: a forked link does it after returning.
        let reuse = reuse.clone();
        input_context.defer_before_cache(move |_| reuse.save());
    }
    for warning in &linked.alias_warnings {
        diagnostics.warn(format_args!("{warning}"));
    }
    for name in &linked.unused_dylibs {
        if explicit_install_names.contains(name) {
            diagnostics.warn(format_args!("unused dylib: {name} supplies no live symbols"));
        }
    }
    if let (Some(path), Some(map)) = (map_file, linked.map.as_ref()) {
        write_artifact(path, &bald_input_file_name::restore(map.as_bytes()), output_transaction)
            .with_context(|| format!("cannot write map file {}", path.display()))?;
    }
    let mut patch = linked.patch.take();
    #[cfg(unix)]
    let digests = bald_input_cache_state::output_digests(input_context.cache_read());
    #[cfg(unix)]
    let uuid =
        write_signed(output, &output_file, linked, digests, patch.as_mut().map(|source| &mut source.unsigned_hashes))?;
    #[cfg(not(unix))]
    let uuid =
        write_signed(output, linked, output_transaction, patch.as_mut().map(|source| &mut source.unsigned_hashes))?;
    if let Some(map) = map_file {
        bald_relink_artifact::after_publish(input_context.cache_read(), output, map, output_transaction);
    }
    if let Some(source) = patch {
        let direct =
            bald_macho_patch::record::direct_positions(&paths, bald_fast_relink_probe::direct_input_paths(inputs));
        bald_macho_patch::record::record_after_link(input_context, paths, direct, source, output.to_path_buf(), uuid);
    }
    timer.phase("macho-write");
    Ok(())
}

/// Complete the signature and write whatever of the image `emit` did not
/// already write early: the header pages, which hold the UUID, and the
/// link-edit data, which ends in the signature.
#[cfg(unix)]
fn write_signed(
    path: &Path,
    file: &std::fs::File,
    linked: macho_layout::LinkedImage,
    digests: Option<&bald_input_cache_io::output_digest::OutputDigests>,
    patch: Option<&mut Vec<[u8; 32]>>,
) -> Result<Option<[u8; 16]>> {
    use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
    let macho_layout::LinkedImage { mut image, holes, mut linkedit, linkedit_start: base, early, signature, .. } =
        linked;
    let head = early.as_ref().map_or(image.len(), |early| early.start);
    let [uuid, blob] = signature.deferred(&image);
    // Everything but the UUID's pages and the signature is final; write it
    // while the page hashes are taken.
    let (written, mut hashes) = rayon::join(
        || -> std::io::Result<()> {
            let end = uuid.start.min(head);
            let write = |range: std::ops::Range<usize>| {
                let at = range.start as u64;
                bald_macho_linkedit::write_around_holes(file, &image[range], at, &holes)
            };
            write(0..end)?;
            if uuid.end < head {
                write(uuid.end..head)?;
            }
            file.write_all_at(&linkedit[..blob.start - base], base as u64)?;
            file.write_all_at(&linkedit[blob.end - base..], blob.end as u64)
        },
        || bald_macho_finish_emit::signed_page_hashes(&image, &linkedit, base, &signature, early),
    );
    written.with_context(|| format!("cannot write {}", path.display()))?;
    let written_uuid =
        bald_macho_finish_emit::complete_signature(&mut image, &mut linkedit, base, &signature, &mut hashes)?;
    if let Some(patch) = patch.filter(|_| signature.unsigned()) {
        *patch = hashes;
    }
    file.write_all_at(&image[uuid.clone()], uuid.start as u64)
        .and_then(|()| file.write_all_at(&linkedit[blob.start - base..blob.end - base], blob.start as u64))
        .with_context(|| format!("cannot write {}", path.display()))?;
    // The file is the image, then its link-edit data, all final now.
    if let Some(digests) = digests.filter(|_| base == image.len()) {
        digests.note_written(path, &[&image, &linkedit]);
    }
    file.set_permissions(std::fs::Permissions::from_mode(bald_output_stage::output_mode(true)))
        .with_context(|| format!("cannot set permissions on {}", path.display()))?;
    Ok(written_uuid)
}

#[cfg(not(unix))]
fn write_signed(
    path: &Path,
    linked: macho_layout::LinkedImage,
    transaction: &OutputTransaction,
    patch: Option<&mut Vec<[u8; 32]>>,
) -> Result<Option<[u8; 16]>> {
    let macho_layout::LinkedImage { mut image, mut linkedit, linkedit_start, signature, .. } = linked;
    let mut hashes = bald_macho_finish_emit::signed_page_hashes(&image, &linkedit, linkedit_start, &signature, None);
    let uuid =
        bald_macho_finish_emit::complete_signature(&mut image, &mut linkedit, linkedit_start, &signature, &mut hashes)?;
    if let Some(patch) = patch.filter(|_| signature.unsigned()) {
        *patch = hashes;
    }
    image.extend_from_slice(&linkedit);
    write_file(path, &image, transaction, OutputMode::Executable)?;
    Ok(uuid)
}
