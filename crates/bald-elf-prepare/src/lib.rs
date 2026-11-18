//! LTO and archive preparation after input expansion.

pub mod capacity;
mod early;
mod positions;
mod registers;

use anyhow::{Result, bail};
use bald_args_elf::{LinkArgs, OutputKind as ElfOutputKind};
use bald_elf_driver_state::PreparedLink;
use bald_elf_reports::ExtractionReports;
use bald_elf_types::Arch;
use bald_input_load::InputContext;
use bald_input_materialize as input_materialize;
use bald_input_types as input_types;
use bald_link_lto as lto;
use bald_output_io::OutputTransaction;
use bald_output_prepopulate::LayoutPrepopulate;
use bald_timing::Timer;

pub fn prepare_link_expanded<'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, '_>,
    timer: &mut Timer,
    (raw, input_positions): (Vec<input_types::RawInput<'link>>, &[u32]),
    layout_prepopulate: Option<LayoutPrepopulate>,
) -> Result<PreparedLink<'link>> {
    if !args.elf.linking.ld_lld
        && args.elf.script.script_sections.as_ref().is_some_and(|script| {
            !script.phdrs().is_empty() && !script.commands().iter().any(|command| !command.phdrs().is_empty())
        })
    {
        bail!("no sections assigned to phdrs");
    }
    let cross_ref_original = positions::capture(&raw, args.elf.linking.no_cross_refs_from.is_some());
    let (raw, shifted_positions) = bald_elf_driver_inputs::donors::insert(input_context, args, raw, input_positions)?;
    let input_positions = shifted_positions.as_ref();
    // No archive member upgrades a common: lld's default, or asked for.
    let linking = &args.elf.linking;
    let skip_backward = args.elf.output_kind.is_relocatable()
        || args.elf.linking.undef_action != bald_args_elf::UndefAction::Fail
        || matches!(
            linking.unresolved,
            bald_args_elf::Unresolved::IgnoreAll | bald_args_elf::Unresolved::IgnoreInObjectFiles
        )
        || (args.elf.output_kind.is_shared()
            && !linking.no_undefined
            && linking.unresolved == bald_args_elf::Unresolved::Default);
    // Output --no-undefined does not require definitions of a linked DSO's own references.
    let skip_backward_from_dsos = !args.elf.output_kind.is_relocatable() && !args.elf.checks_shlib_undefined();
    let keep_commons = !linking.fortran_common.unwrap_or(!linking.ld_lld);
    let lto_output_kind = match args.elf.output_kind {
        ElfOutputKind::Executable => bald_link_lto_plugin::OutputKind::Executable,
        ElfOutputKind::Pie => bald_link_lto_plugin::OutputKind::Pie,
        ElfOutputKind::Shared => bald_link_lto_plugin::OutputKind::Shared,
        ElfOutputKind::Relocatable => bald_link_lto_plugin::OutputKind::Relocatable,
    };
    let mut definitions: Vec<_> = args
        .elf
        .dynamic
        .extraction_definitions
        .iter()
        .map(|(name, position, provide, _)| {
            (name.clone(), input_positions.get(*position).map_or(raw.len(), |&at| at as usize), *provide)
        })
        .collect();

    if let Some(opening) = args.elf.script.cli_script_order.as_ref().and_then(|o| o.opening.as_ref()) {
        definitions.extend(
            opening
                .definitions
                .iter()
                .zip(&opening.positions)
                .map(|(d, p)| (d.0.clone(), if p.deferred && !args.elf.linking.ld_lld { raw.len() } else { d.1 }, d.2)),
        );
    }
    let mut provides =
        args.elf.script.cli_script_order.as_ref().map(|order| order.gnu_provides.clone()).unwrap_or_default();
    bald_elf_provide_facts::positional::explicit(args, input_positions, raw.len(), &mut provides);
    let mut expression_plan = bald_elf_expression_demand::plan(args, input_positions, raw.len());
    let (extract_only, entry_root) = extraction_roots(args);
    let ranks_observable = input_context.storage().has_ifunc_definitions()
        || raw.iter().any(|input| matches!(input, bald_input_types::RawInput::Lto(_)));
    // The output's own ifuncs observe relocation order; bitcode hides symbol
    // types. Capture their views now, materializing names only if used
    // (docs/output-order-policy.md); other links retain input order.
    let mut lld_symbol_names = if linking.ld_lld && ranks_observable {
        bald_symbol_insertion_names::deferred::capture(input_context.storage(), &raw)
    } else {
        Default::default()
    };
    let mut raw = raw;
    let mut dependent_libraries = bald_elf_driver_inputs::DependentLibraries::default();
    dependent_libraries.append(
        input_context,
        args,
        bald_resolve_extract_types::Roots {
            record_load_order: args.elf.linking.no_cross_refs_from.is_some(),
            excluded_libraries: &args.elf.dynamic.exclude_libs,
            expressions: Some(&expression_plan),
            undefined: &extract_only,
            definitions: &definitions,
            forced: &args.elf.dynamic.undefined,
            wrap: &args.elf.dynamic.wrap,
            ld_lld: args.elf.linking.ld_lld,
            keep_commons,
            skip_backward,
            skip_backward_from_dsos,
            lto: Default::default(),
        },
        &mut raw,
        None,
    )?;
    let mut raw = copy_needed(input_context, args, raw, &expression_plan)?;
    // Load DT_NEEDED before codegen: its references keep IR definitions exported.
    let (mut line, mut has_original_ir) = (Vec::new(), false);
    for unit in &raw {
        match unit {
            input_types::RawInput::Dso(dso) => line.push(&**dso),
            input_types::RawInput::Lto(_) => has_original_ir = true,
            input_types::RawInput::Object(_) | input_types::RawInput::Member(_) => {}
        }
    }
    let mut needed = bald_elf_needed::load(input_context, args, &line)?;
    drop(line);
    if !needed.line.is_empty() {
        bald_elf_extraction_dependencies::annotate(&mut raw, &needed);
    }
    // Pre-plugin archive selection needs every root of the final native scan.
    if linking.fat_lto_objects
        || !linking.ld_lld
            && linking
                .plugin
                .iter()
                .chain(linking.plugins.iter().map(|(path, _)| path))
                .any(|path| bald_link_lto_plugin::fat::llvm_plugin(path))
    {
        bald_link_lto_plugin::fat::extract(input_context.storage(), &mut raw)?;
        has_original_ir = raw.iter().any(|unit| matches!(unit, input_types::RawInput::Lto(_)));
    }
    let original_positions = positions::capture(
        &raw,
        has_original_ir
            && (!definitions.is_empty()
                || !provides.is_empty()
                || !expression_plan.reads.is_empty()
                || !expression_plan.provides.is_empty()),
    );
    let mut provide_names = rustc_hash::FxHashSet::default();
    if (has_original_ir || linking.ld_lld)
        && let Some(script) = args.elf.script.script_sections.as_deref()
    {
        for assignment in script.effective_assignments() {
            if assignment.provide {
                provide_names.insert(assignment.name.as_bytes());
            }
        }
    }
    let needs_lazy = args.elf.dynamic.version_script.is_some() || !provide_names.is_empty();
    let lazy_definition = |symbol: &input_types::LazySym<'link>| match symbol {
        input_types::LazySym::Def(name)
        | input_types::LazySym::StrongDef(name)
        | input_types::LazySym::Common(name) => Some(*name),
        input_types::LazySym::StrongUndef(_) | input_types::LazySym::WeakUndef(_) => None,
    };
    let mut lazy_ir_definitions = Vec::new();
    let lto::RunOutput {
        history,
        raw_inputs: raw,
        plugin: lto,
        excluded_symbols: excluded_lto_symbols,
        mut lto_objects,
        mut trace,
    } = if has_original_ir {
        // Selection retires unclaimed IR members before the final raw scan.
        // LLD's version checker still sees their pre-LTO lazy definitions.
        if args.elf.linking.ld_lld && needs_lazy {
            lazy_ir_definitions = raw
                .iter()
                .filter_map(|unit| match unit {
                    input_types::RawInput::Lto(unit) if unit.lazy => unit.syms,
                    input_types::RawInput::Object(_)
                    | input_types::RawInput::Dso(_)
                    | input_types::RawInput::Member(_)
                    | input_types::RawInput::Lto(_) => None,
                })
                .flatten()
                .filter_map(lazy_definition)
                .filter(|name| args.elf.dynamic.version_script.is_some() || provide_names.contains(name))
                .collect();
        }
        let mut raw = raw;
        loop {
            let mut lto_roots = bald_elf_driver_inputs::expand_undefined_globs(
                args.elf.linking.ld_lld,
                &args.elf.dynamic.undefined,
                if args.elf.linking.ld_lld { &[] } else { &args.elf.dynamic.undefined_glob },
                &raw,
            );
            lto_roots.extend(extract_only.iter().cloned());
            let has_dsos = raw.iter().any(|unit| matches!(unit, input_types::RawInput::Dso(_)));
            let replay = (args.elf.linking.dependent_libraries
                && !args.elf.output_kind.is_relocatable()
                && lto::summaries::needed(&raw))
            .then(|| raw.clone());
            let mut result = lto::run(
                input_context,
                raw,
                lto::RunOptions {
                    check_targets: check_bitcode_targets,
                    plugin: bald_link_lto_plugin::PluginOptions {
                        path: args.elf.linking.plugin.as_deref(),
                        previous: &args.elf.linking.plugins,
                        arguments: &args.elf.linking.plugin_opts,
                        output: &args.common.output_name,
                        kind: lto_output_kind,
                        save_temps: args.elf.diagnostics.save_temps,
                        lld: args.elf.linking.ld_lld,
                    },
                    symbols: lto::SymbolOptions {
                        duplicate_warnings: args.elf.linking.noinhibit_exec.then_some(diagnostics),
                        extraction_reports: args.elf.diagnostics.why_extract.is_some()
                            || args.elf.diagnostics.print_archive_stats.is_some()
                            || args.elf.diagnostics.print_symbol_counts.is_some()
                            || args.common.map_file.is_some()
                            || args.elf.diagnostics.print_map
                            || args.common.trace != 0
                            || diagnostics.backrefs_exclude().is_some(),
                        backrefs: diagnostics.backrefs_exclude().map(|_| diagnostics),
                        trace_symbols: &args.elf.diagnostics.trace_symbols,
                        entry: args.common.entry_name(),
                        init_fini: [args.common.init.as_deref(), args.elf.linking.fini.as_deref()],
                        undefined: &lto_roots,
                        undefined_globs: &args.elf.dynamic.undefined_glob,
                        wrap: &args.elf.dynamic.wrap,
                        defsyms: &args.elf.dynamic.defsyms,
                        defsym_aliases: &args.elf.dynamic.defsym_aliases,
                        script: args.elf.script.script_sections.as_deref(),
                        exclude_libs: &args.elf.dynamic.exclude_libs,
                        version_script: args.elf.dynamic.version_script.as_ref(),
                        no_undefined_version: args.elf.dynamic.no_undefined_version,
                        exports_all: args.elf.output_kind.is_shared()
                            || args.elf.exports_dynamic(has_dsos)
                            || !args.elf.linking.ld_lld && args.elf.linking.export_dynamic
                            || args.elf.output_kind.is_relocatable(),
                        allow_multiple_definitions: args.common.allow_multiple_def,
                        demangle: diagnostics.demangles(),
                        dynamic_list: bald_elf_common_policy::dynamic_list(args.elf, has_dsos),
                        needed: &needed.libraries,
                        extraction: bald_resolve_extract_types::Roots {
                            record_load_order: args.elf.linking.no_cross_refs_from.is_some(),
                            excluded_libraries: &args.elf.dynamic.exclude_libs,
                            expressions: Some(&expression_plan),
                            undefined: &lto_roots,
                            definitions: &definitions,
                            forced: &args.elf.dynamic.undefined,
                            wrap: &args.elf.dynamic.wrap,
                            lto: bald_resolve_extract_types::LtoObjects::default(),
                            ld_lld: args.elf.linking.ld_lld,
                            keep_commons,
                            skip_backward,
                            skip_backward_from_dsos,
                        },
                    },
                    libraries: bald_link_lto_generated::LibraryOptions {
                        directories: &args.common.lib_dirs,
                        // Plugin libraries inherit final flags, including
                        // positional -Bstatic (also passed by GCC -static).
                        link_static: args.elf.linking.late_static,
                        static_output: bald_elf_driver_inputs::static_output(args),
                    },
                },
            )?;
            if let Some(mut original) = replay {
                // LLVM codegen can discover inputs absent from summaries.
                // Re-run original IR so they affect final LTO resolution.
                let added = dependent_libraries.append(
                    input_context,
                    args,
                    bald_resolve_extract_types::Roots {
                        record_load_order: args.elf.linking.no_cross_refs_from.is_some(),
                        excluded_libraries: &args.elf.dynamic.exclude_libs,
                        expressions: Some(&expression_plan),
                        undefined: &extract_only,
                        definitions: &definitions,
                        forced: &args.elf.dynamic.undefined,
                        wrap: &args.elf.dynamic.wrap,
                        ld_lld: args.elf.linking.ld_lld,
                        keep_commons,
                        skip_backward,
                        skip_backward_from_dsos,
                        lto: Default::default(),
                    },
                    &mut original,
                    Some(&result.raw_inputs),
                )?;
                if added != 0 {
                    if input_context.verbose() {
                        eprintln!("bald: replaying LTO after reconstructed dependency metadata added {added} inputs");
                    }
                    result.trace.discard();
                    drop(result);
                    raw = copy_needed(input_context, args, original, &expression_plan)?;
                    let line: Vec<_> = raw
                        .iter()
                        .filter_map(|unit| match unit {
                            input_types::RawInput::Dso(dso) => Some(&**dso),
                            input_types::RawInput::Object(_)
                            | input_types::RawInput::Lto(_)
                            | input_types::RawInput::Member(_) => None,
                        })
                        .collect();
                    needed = bald_elf_needed::load(input_context, args, &line)?;
                    drop(line);
                    if !needed.line.is_empty() {
                        bald_elf_extraction_dependencies::annotate(&mut raw, &needed);
                    }
                    continue;
                }
            }
            break result;
        }
    } else {
        bald_link_lto_plugin::finish_empty_assembly(&args.elf.linking.plugin_opts)?;
        lto::RunOutput {
            history: None,
            raw_inputs: raw,
            plugin: None,
            excluded_symbols: Default::default(),
            lto_objects: Default::default(),
            trace: Default::default(),
        }
    };
    trace.emit();
    let selected = lto_objects.ir().map_or(&[][..], |ir| ir.definitions.as_slice());
    let mut lto_definitions = bald_elf_provide_facts::selected_lto_definitions(
        input_context.storage(),
        &provide_names,
        (linking.ld_lld, selected, lto_objects.version_definitions()),
    );
    if let Some(metadata) = &lto_objects.metadata {
        lld_symbol_names.complete(&metadata.insertion_symbols);
        lto_definitions.extend(
            metadata
                .script_symbols
                .iter()
                .filter(|(_, _, reference)| !reference)
                .map(|(name, _, _)| input_context.storage().retain(name.clone()).as_slice()),
        );
    }
    let ir_references = bald_elf_provide_facts::positional::ir_references(
        &provides,
        lto_objects.metadata.as_ref().map_or(&[], |metadata| metadata.script_symbols.as_slice()),
    );
    if let Some(original) = original_positions {
        positions::remap(
            &original,
            &raw,
            expression_plan
                .reads
                .iter_mut()
                .flat_map(|r| [&mut r.position, &mut r.scan_position])
                .chain(expression_plan.externs.iter_mut().flat_map(|r| [&mut r.position, &mut r.scan_position]))
                .chain(expression_plan.openings.iter_mut().map(|p| &mut p.start))
                .chain(expression_plan.provides.iter_mut().flat_map(|p| {
                    std::iter::once(&mut p.position)
                        .chain(p.reads.iter_mut().flat_map(|r| [&mut r.position, &mut r.scan_position]))
                })),
            (lto_objects.start, lto_objects.count),
        );
        positions::remap(
            &original,
            &raw,
            definitions
                .iter_mut()
                .map(|definition| &mut definition.1)
                .chain(provides.iter_mut().map(|provide| &mut provide.position))
                .chain(
                    lto_objects
                        .metadata
                        .iter_mut()
                        .flat_map(|m| m.script_provided.iter_mut().flatten().map(|p| &mut p.1)),
                ),
            (lto_objects.start, lto_objects.count),
        );
    }
    if let Some(plugins) = &lto {
        // Plugin output is reused only when nothing it depends on changed.
        bald_elf_lto_relink::record(input_context, args, plugins.0.iter().map(|host| host.path()));
    }
    timer.phase("lto");
    let trace_inputs = input_context.trace_inputs();
    let archive_options = bald_elf_archive_prepare::PreparationOptions {
        reads: lto_objects.metadata.as_ref().and_then(|m| m.reads.as_deref()),
        history: history.as_deref(),
        trace_symbols: &args.elf.diagnostics.trace_symbols,
        trace_inputs: lto.as_ref().map(|_| (lto_objects.start, lto_objects.count)),
        pipelines: bald_elf_archive_prepare::PipelineOptions {
            // Only the ICF prescan or a GC-free binning reads these scans; a
            // GC link without ICF scans its surviving merge inputs later.
            merge: !args.elf.output_kind.is_relocatable()
                && (args.common.icf != bald_args_common::IcfArg::None || !args.elf.layout.gc_sections),
            debug: bald_layout_bin_names::DebugOutput::new(
                args.common.strip_debug || args.common.strip_all,
                false,
                args.elf.linking.ld_lld,
            )
            .with_gdb_only(args.common.strip_debug_gdb),
            gc: args.elf.layout.gc_sections && !args.elf.output_kind.is_relocatable(),
            gc_backrefs: bald_elf_gc_backrefs::permitted(args),
        },
        roots: bald_elf_archive_prepare::Roots {
            cross_ref_frontiers: args.elf.linking.no_cross_refs_from.is_some(),
            excluded_libraries: &args.elf.dynamic.exclude_libs,
            expressions: Some(&expression_plan),
            undefined: &args.elf.dynamic.undefined,
            definitions: &definitions,
            extract_only: &extract_only,
            undefined_glob: &args.elf.dynamic.undefined_glob,
            wrap: &args.elf.dynamic.wrap,
            ld_lld: args.elf.linking.ld_lld,
            keep_commons,
            skip_backward,
            skip_backward_from_dsos,
            lto: bald_resolve_extract_types::LtoObjects {
                libcalls: &[],
                ir: lto_objects.ir(),
                library_rescan: lto_objects.library_rescan(),
                rescan_original: lto_objects.rescan_original(),
                start: lto_objects.start,
                count: lto_objects.count,
                references: lto_objects.references(),
                undefined: lto_objects.undefined(),
            },
        },
        reports: ExtractionReports {
            trace_inputs: &trace_inputs,
            why_extract: args.elf.diagnostics.why_extract.as_deref(),
            archive_stats: args.elf.diagnostics.print_archive_stats.as_deref(),
            archive_occurrences: input_context.archive_reports(),
            count_symbols: args.elf.diagnostics.print_symbol_counts.is_some(),
            map: args.common.map_file.is_some() || args.elf.diagnostics.print_map,
            trace: args.common.trace,
            lld: args.elf.linking.ld_lld,
            entry: extract_only.first().filter(|_| entry_root).map(|name| name.as_bytes()),
            undefined_glob: &args.elf.dynamic.undefined_glob,
            backrefs: diagnostics.backrefs_exclude().map(|_| diagnostics),
        },
    };
    // Keep RawInput compact through huge sparse archive extraction and
    // materialize only selected members. Smaller populations use ordinary
    // conversion; LTO requires plugin/fallback materialization.
    // LLD's exact version-name checks consider lazy definitions present,
    // without extracting their members or exporting the definitions.
    let wanted = |name: &&[u8]| args.elf.dynamic.version_script.is_some() || provide_names.contains(name);
    let mut lazy_definitions: Vec<&[u8]> = Vec::new();
    if args.elf.linking.ld_lld && needs_lazy {
        use rayon::prelude::*;
        // Every member's lazy definitions, in input order, gathered and joined
        // in parallel: joining Chrome's 1.5 million serially took 10 ms.
        let unit = |unit| lazy_unit_symbols(unit).into_iter().flatten().filter_map(lazy_definition).filter(wanted);
        let runs: Vec<Vec<&[u8]>> = raw.par_chunks(256).map(|units| units.iter().flat_map(unit).collect()).collect();
        bald_parallel_write::append_runs(None, &mut lazy_definitions, runs.iter().map(Vec::as_slice));
    }
    let members_end = lazy_definitions.len();
    lazy_definitions.extend(lazy_ir_definitions);
    lazy_definitions.extend_from_slice(lto_objects.version_definitions());
    // Only a definition spelling `@@` can alias another name. A member's
    // summary says whether its string table holds `@` at all; other sources
    // are few and are scanned.
    let lazy_default_versions: Vec<&[u8]> = if lazy_definitions.is_empty() {
        Vec::new()
    } else {
        use rayon::prelude::*;
        let spells_default = |name: &&[u8]| name.windows(2).any(|pair| pair == b"@@");
        // A member whose summary proves its names hold no `@` is skipped.
        let names_hold_at = |unit: &&input_types::RawInput<'_>| match unit {
            input_types::RawInput::Member(member) => {
                member.meta.len() != member.syms.len()
                    || member
                        .meta
                        .first()
                        .is_some_and(|row| row.flags & input_types::GsymMeta::MEMBER_NAMES_HOLD_AT != 0)
            }
            input_types::RawInput::Object(_) | input_types::RawInput::Dso(_) | input_types::RawInput::Lto(_) => true,
        };
        let member_names =
            raw.par_iter().filter(|_| args.elf.linking.ld_lld).filter(names_hold_at).filter_map(lazy_unit_symbols);
        let mut names: Vec<&[u8]> = member_names
            .flat_map_iter(|syms| (syms.iter()).filter_map(lazy_definition))
            .filter(|name| wanted(name) && spells_default(name))
            .collect();
        names.extend(lazy_definitions[members_end..].iter().copied().filter(|name| spells_default(name)));
        names
    };
    let (mut raw_members, mut has_lto) = (0, false);
    for unit in &raw {
        match unit {
            input_types::RawInput::Member(_) => raw_members += 1,
            input_types::RawInput::Lto(_) => has_lto = true,
            input_types::RawInput::Object(_) | input_types::RawInput::Dso(_) => {}
        }
    }
    let cross_ref_origins = cross_ref_original.as_deref().map(|original| positions::openings(original, &raw));
    let mut prepared = if bald_performance_policy::extraction::PRODUCTION.direct_raw_members(raw_members, has_lto) {
        timer.phase("parse");
        bald_elf_archive_prepare::prepare_raw(
            input_context.storage(),
            input_context.cache_recorder(),
            output_transaction,
            archive_options,
            timer,
            raw,
            lto,
            layout_prepopulate,
        )?
    } else {
        let (loaded, unclaimed_ir) = input_materialize::materialize_partial(
            input_context.storage(),
            raw,
            args.elf.linking.ld_lld,
            args.elf.output_kind.is_relocatable() && !args.elf.linking.ld_lld,
        )?;
        timer.phase("parse");
        let mut prepared = bald_elf_archive_prepare::prepare_loaded(
            input_context.storage(),
            input_context.cache_recorder(),
            output_transaction,
            archive_options,
            timer,
            loaded,
            lto,
            excluded_lto_symbols,
            layout_prepopulate,
        )?;
        prepared.unclaimed_ir = unclaimed_ir;
        prepared
    };
    if let (Some(origins), Some(frontiers)) = (cross_ref_origins, &mut prepared.cross_ref_indices) {
        for frontier in frontiers {
            *frontier = origins[*frontier];
        }
    }
    if let Some(metadata) = lto_objects.metadata {
        prepared.script_provided = metadata.script_provided;
        prepared.lto_ir = metadata.ir;
        if !args.elf.output_kind.is_relocatable() {
            prepared.lto_undefined = metadata.undefined;
        }
    }
    early::record(
        input_context.storage(),
        args,
        &mut prepared,
        &definitions,
        &provides,
        input_positions,
        &ir_references,
    );
    secure_gateway_veneers(
        input_context,
        args,
        PreparedLink { needed, lto_definitions, lazy_definitions, lazy_default_versions, lld_symbol_names, ..prepared },
    )
    .and_then(|prepared| resume_output_preparation(prepared, args))
}

/// The lazy symbol summary of an archive member or a lazily loaded LTO unit.
fn lazy_unit_symbols<'link>(unit: &input_types::RawInput<'link>) -> Option<&'link [input_types::LazySym<'link>]> {
    match unit {
        input_types::RawInput::Member(member) => Some(member.syms),
        input_types::RawInput::Lto(unit) if unit.lazy => unit.syms,
        input_types::RawInput::Object(_) | input_types::RawInput::Dso(_) | input_types::RawInput::Lto(_) => None,
    }
}

// Input mappings and archive parsing are complete; deferred output faults
// can now overlap resolution and layout without delaying those input writes.
fn resume_output_preparation<'link>(
    prepared: PreparedLink<'link>,
    args: &LinkArgs<'_, '_>,
) -> Result<PreparedLink<'link>> {
    if prepared
        .files
        .iter()
        .find(|file| file.e_machine != 0)
        .is_some_and(|file| file.e_machine == bald_elf_types::EM_SPARCV9)
    {
        registers::validate(&prepared.files, args)?;
    }
    // Split-stack callers of ordinary functions need prologue/call rewriting
    // to be fully safe. GNU ld links these objects without that rewriting
    // (calls into non-split code near a segment boundary can overrun), and
    // the GNU personality follows it so gccgo and -fsplit-stack builds link.
    // Partial links keep the notes for the final link. Final ld.lld-mode
    // links still refuse them, selected archive members included.
    let refuse_split_stack = args.elf.linking.ld_lld && !args.elf.output_kind.is_relocatable();
    for object in &prepared.files {
        if args.elf.layout.xosegment
            && !args.elf.output_kind.is_relocatable()
            && object.sections.iter().any(|section| section.sh_flags & 0x2000_0000 != 0)
            && matches!(object.e_machine, bald_elf_types::EM_AARCH64)
        {
            return Err(bald_error::unsupported("--xosegment with execute-only inputs is not implemented"));
        }
        if refuse_split_stack && object.section_features.has_split_stack() {
            return Err(bald_error::unsupported(format!(
                "{}: split-stack objects are not supported; recompile without -fsplit-stack",
                object.name
            )));
        }
    }
    if let Some(output) = &prepared.layout_prepopulate {
        output.resume();
    }
    Ok(prepared)
}

/// Add the CMSE veneer object once archive members are selected, so the entry functions extracted members define get veneers too. The object was never an input unit: the parse pipelines, indexed by unit, drop to their ordinary paths, and it sorts after every input.
fn secure_gateway_veneers<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    mut prepared: PreparedLink<'link>,
) -> Result<PreparedLink<'link>> {
    if args.elf.output_kind.is_relocatable()
        || args.elf.linking.ld_lld && !args.elf.linking.cmse_implib
        || !bald_arm_cmse::append(input_context.storage(), args.elf.linking.in_implib.as_deref(), &mut prepared.files)?
    {
        return Ok(prepared);
    }
    let position = (prepared.file_indices.iter()).chain(&prepared.dso_indices).max().map_or(0, |last| last + 1);
    prepared.file_indices.push(position);
    prepared.merge_pipeline = None;
    prepared.gc_pipeline = None;
    Ok(prepared)
}

/// Refuse LLVM bitcode compiled for another target before the plugin compiles it, as ld.lld does: LLVM aborts the link on some foreign targets, and code generated for another one only fails once parsed. The link's target is its first object's, else its first shared library's, else the first bitcode's.
fn check_bitcode_targets(raw: &[input_types::RawInput<'_>], live: Option<&[bool]>) -> Result<()> {
    use input_types::RawInput;
    let mut target = raw.iter().find_map(|unit| match unit {
        RawInput::Object(object) => {
            Some((object.name, Arch::from_header(object.e_machine, object.elf32, object.big_endian, object.e_flags)?))
        }
        RawInput::Dso(dso) => {
            Some((dso.name.as_str(), Arch::from_header(dso.e_machine, dso.elf32, dso.big_endian, dso.e_flags)?))
        }
        RawInput::Lto(_) | RawInput::Member(_) => None,
    });
    for (index, unit) in raw.iter().enumerate() {
        let RawInput::Lto(unit) = unit else {
            continue;
        };
        // A lazy unit (an archive member, or --start-lib's) is compiled
        // only once extracted, and only then checked, as ld.lld checks it.
        let extracted = live.is_some_and(|live| live.get(index) == Some(&true));
        let Some(triple) = (!unit.lazy || extracted).then(|| bald_llvm_irsymtab::target_triple(unit.data)).flatten()
        else {
            continue;
        };
        let triple = String::from_utf8_lossy(triple);
        let Some(arch) = Arch::from_triple(&triple) else {
            continue;
        };
        match target {
            None => target = Some((unit.name, arch)),
            Some((name, expected))
                if expected != arch
                    && !(expected.is_ppc64() && arch.is_ppc64() && expected.big_endian() == arch.big_endian()) =>
            {
                bail!("{}: LLVM bitcode for {triple} is incompatible with {name} ({expected:?})", unit.name)
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// The entry root is independent of positional expression demands. GNU's default entry comes from its implicit default script only.
fn extraction_roots(args: &LinkArgs<'_, '_>) -> (Vec<bald_script_name::Name>, bool) {
    let mut roots = Vec::new();
    if args.elf.output_kind.is_relocatable() {
        let explicit = args.common.entry_explicit || args.elf.linking.ld_lld && args.common.entry_from_script;
        if explicit {
            roots.push(args.common.entry_name().into());
        }
        return (roots, explicit);
    }
    if let Some(entry) =
        args.elf.script.cli_script_order.as_ref().and_then(|o| o.opening.as_ref()).and_then(|o| o.entry.as_ref())
    {
        roots.extend(entry.iter().cloned());
        return (roots, entry.is_some());
    }
    let common = &args.common;
    let script = args.elf.script.script_sections.as_deref();
    // The default entry comes from GNU ld's built-in script.
    let default_script = script.is_none_or(|script| script.insert().is_some());
    let (entry, script_root) = (common.entry_name(), common.entry_from_script);
    let entry_root = args.elf.linking.ld_lld
        || common.entry_explicit
        || script_root
        || (default_script && !args.elf.output_kind.is_shared());
    if entry_root && !entry.is_empty() {
        roots.push(entry.into());
    }
    (roots, entry_root)
}

/// `--copy-dt-needed-entries`: the libraries the shared libraries read under it need join the link after its inputs, as GNU ld adds them.
fn copy_needed<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    mut raw: Vec<input_types::RawInput<'link>>,
    expression_plan: &bald_resolve_extract_types::expressions::Plan,
) -> Result<Vec<input_types::RawInput<'link>>> {
    let line: Vec<_> = (raw.iter())
        .filter_map(|unit| match unit {
            input_types::RawInput::Dso(dso) => Some(&**dso),
            input_types::RawInput::Object(_) | input_types::RawInput::Lto(_) | input_types::RawInput::Member(_) => None,
        })
        .collect();
    if !line.iter().any(|dso| dso.copy_needed) {
        return Ok(raw);
    }
    let libraries: Vec<_> = raw
        .iter()
        .enumerate()
        .filter_map(|(index, unit)| matches!(unit, input_types::RawInput::Dso(dso) if dso.as_needed).then_some(index))
        .collect();
    let mut kept = vec![true; line.len()];
    if !libraries.is_empty() {
        let mut roots = args.elf.dynamic.undefined.clone();
        roots.extend(extraction_roots(args).0);
        let live = bald_resolve_extract::select_live_raw(
            input_context.storage(),
            &raw,
            bald_resolve_extract_types::Roots {
                excluded_libraries: &args.elf.dynamic.exclude_libs,
                expressions: Some(expression_plan),
                undefined: &roots,
                forced: &args.elf.dynamic.undefined,
                wrap: &args.elf.dynamic.wrap,
                ..Default::default()
            },
        )?
        .unwrap_or_else(|| vec![true; raw.len()]);
        let demanded = bald_resolve_extract_demand::as_needed_libraries_demanded(
            input_context.storage().name_hash().keys(),
            &raw,
            &libraries,
            &live,
            &mut None,
        );
        let mut dso_index = 0;
        for (input, unit) in raw.iter().enumerate() {
            if matches!(unit, input_types::RawInput::Dso(_)) {
                if let Ok(at) = libraries.binary_search(&input) {
                    kept[dso_index] = demanded[at];
                }
                dso_index += 1;
            }
        }
    }
    let copied = bald_elf_needed::copied(input_context, args, &line, &kept)?;
    drop(line);
    raw.extend((copied.into_iter()).map(|library| input_types::RawInput::Dso(Box::new(library))));
    Ok(raw)
}
