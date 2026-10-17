use anyhow::{Context, Result};
use bald_args_common::IcfArg;
use bald_args_elf::LinkArgs;
use bald_args_elf_formats::RawFormat;
use bald_elf_driver_state::PreparedLink;
use bald_elf_finish_resolution::{post_resolution, resolution};
use bald_elf_link_options::{LinkOptionsInputs, build as build_link_options};
use bald_elf_memory::{
    build_primed_route_pool, live_file_section_bytes, live_output_bytes,
    live_unmerged_section_bytes,
};
use bald_elf_post::post_process_debug;
use bald_input_load::InputContext;
use bald_layout as layout;
use bald_layout_bin_types::PreLayout;
use bald_layout_dyn_common::binding::BindingPolicy;
use bald_output as output;
use bald_output_io::OutputTransaction;
use bald_output_prepopulate::LayoutPrepopulate;
use bald_process_lifetime::{LinkLifetime, ProcessLifetime};
use bald_resolve_comdat::dedup_comdats;
use bald_resolve_shards::resolve_phase1;
use bald_timing::Timer;
pub fn finish_link_expanded<'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, '_>,
    timer: &mut Timer,
    layout_tuning: bald_layout_options::Tuning,
    prepared: PreparedLink<'link>,
) -> Result<()> {
    let PreparedLink {
        undefined,
        archive_counts,
        archive_members,
        mut files,
        excluded_lto_symbols,
        mut file_indices,
        dsos,
        dso_indices,
        needed,
        merge_pipeline,
        gc_pipeline,
        mut lto,
        mut layout_prepopulate,
        write_workers: link_write_workers,
    } = prepared;
    // Every downstream FileId/DsoId conversion is deliberately unchecked in
    // hot loops. Establish their shared collection bounds once, after archive
    // extraction has finalized both lists and before any parallel link phase.
    u32::try_from(files.len()).context("too many regular input files")?;
    u32::try_from(dsos.len()).context("too many shared-object inputs")?;
    validate_elf_id_capacities(
        &files,
        args.elf.script.script_sections.as_deref(),
        args.elf.optimization.emit_relocs,
    )?;
    // Before anything reads a section's type: from here on the converted
    // sections are BSS like any other.
    if args.elf.layout.content.zero_to_bss && !args.elf.output_kind.is_relocatable() {
        bald_elf_section_edits::zero_to_bss(input_context.storage(), &mut files)?;
    }
    let total_file_bytes = files.iter().fold(0u64, |total, obj| {
        total.saturating_add(obj.data.len() as u64)
    });
    if layout_prepopulate.is_none()
        && !args.elf.layout.gc_sections
        && !args.elf.output_kind.is_relocatable()
        && files.len() >= 1024
        && total_file_bytes >= 2 << 30
    {
        // Expansion exposes large archive-heavy links whose command line
        // did not provide enough separate inputs for the early estimate.
        let estimate = (total_file_bytes / 4 + (48 << 20)).min(2 << 30) as usize;
        layout_prepopulate = LayoutPrepopulate::start(
            output_transaction.staging(),
            &args.common.output,
            (estimate, estimate),
            16,
            false,
        )?;
    }
    let automatic_sparse_candidate = layout_prepopulate.is_none()
        && cfg!(target_os = "linux")
        && !args.common.output.exists()
        && bald_output_policy::memory::PRODUCTION
            .sparse_prepopulate_candidate(files.len(), total_file_bytes);
    let sparse_workers = rayon::current_num_threads().div_ceil(2).min(4);
    // COMDAT dedup runs after archive extraction (only live files own a group)
    // but before resolution (discarded STB_GNU_UNIQUE definitions would be
    // reported as duplicates). It, resolution's phase 1 (which never reads
    // the discard masks) and the gc-sections precompute (parsed relocations,
    // not comdat verdicts) are independent. Wide archive links prepared most
    // per-file gc pieces during extraction; smaller links compute them here.
    let serial = rayon::current_num_threads() == 1;
    let ((discarded, phase1), gc_work) = bald_join::join(
        serial,
        || {
            bald_join::join(
                serial,
                || dedup_comdats(input_context.storage(), &files),
                || resolve_phase1(input_context.storage(), &files, &args.elf.dynamic.wrap),
            )
        },
        || -> anyhow::Result<resolution::GcWork<'link>> {
            if !args.elf.layout.gc_sections || args.elf.output_kind.is_relocatable() {
                return Ok(resolution::GcWork::Disabled);
            }
            let pre = match gc_pipeline {
                Some(pipeline) => bald_gc_pre::precompute_pipelined(
                    input_context.storage(),
                    input_context.cache_recorder(),
                    &files,
                    &file_indices,
                    pipeline,
                ),
                None => bald_gc_pre::precompute(
                    input_context.storage(),
                    input_context.cache_recorder(),
                    &files,
                ),
            }?;
            Ok(resolution::GcWork::Ready(pre))
        },
    );
    let mut discarded = discarded?;
    // Before resolution's second phase reads the masks: a definition in a
    // discarded section must never enter the symbol table.
    if !args.elf.layout.content.discard_sections.is_empty() {
        bald_elf_section_edits::discard_sections(
            &files,
            &args.elf.layout.content.discard_sections,
            args.elf.script.script_sections.as_deref(),
            &mut discarded,
        )?;
    }
    // `--print-dependencies` leaves out what COMDAT selection dropped but
    // not what garbage collection will, so keep this stage's answer.
    let comdat_discarded = args
        .elf
        .diagnostics
        .print_dependencies
        .then(|| discarded.clone());
    let phase1 = phase1?;
    let gc_work = gc_work?;
    // With neither section GC nor ICF, COMDAT dedup above is the last pass
    // that can discard ordinary input sections. Price that exact live set now
    // and start the sparse mapping while resolve and layout are still ahead.
    // Other links retain the post-GC route below.
    //
    // Settle any prepared output here, not after resolution: on Linux 6.17
    // preparation runs at about 6.5 GB/s, and libmergedlo debug reached
    // 1.3 GB of its 802 MB image by the later settle, 850 MB by this one.
    // Truncating the excess held its write. A held reservation (Godot's debug
    // archives, small archive links) also stops waiting here.
    let exact_early_liveness = (automatic_sparse_candidate || layout_prepopulate.is_some())
        && !args.elf.output_kind.is_relocatable()
        && !args.elf.linking.incremental
        && !args.elf.layout.gc_sections
        && args.common.icf == IcfArg::None;
    // An in-place --gdb-index omits the inputs' GNU pubnames, which are most
    // of libmergedlo debug's copied bytes.
    // (Link options infer the same target from the first object, later.)
    let target = files
        .iter()
        .find_map(|f| bald_elf_types::Arch::from_ident(f.e_machine, f.elf32, f.big_endian));
    let omit_pubnames = bald_elf_link_options::omit_gnu_pubnames(
        args,
        target.unwrap_or(bald_elf_types::Arch::X86_64),
    );
    let early_live_file_bytes =
        exact_early_liveness.then(|| live_output_bytes(&files, &discarded, omit_pubnames));
    if let (Some(prepared), Some(live)) = (&layout_prepopulate, early_live_file_bytes) {
        prepared.settle_at(bald_output_policy::memory::PRODUCTION.prepopulate_after_gc(live));
    }
    let early_sparse_mib = early_live_file_bytes.and_then(|live| {
        bald_output_policy::memory::PRODUCTION.early_sparse_prepopulate_mib(
            exact_early_liveness,
            files.len(),
            total_file_bytes,
            live,
        )
    });
    let mut early_sparse_prepopulate =
        if let Some(mib) = early_sparse_mib.filter(|_| layout_prepopulate.is_none()) {
            LayoutPrepopulate::start_sparse(
                output_transaction.staging(),
                &args.common.output,
                mib << 20,
                sparse_workers,
            )?
        } else {
            None
        };
    let rpath_joined = (!args.common.rpath.is_empty()).then(|| args.common.rpath.join(":"));
    let opts = build_link_options(LinkOptionsInputs {
        tuning: layout_tuning,
        args,
        files: &files,
        dsos: &dsos,
        needed: &needed,
        file_indices: &file_indices,
        dso_indices: &dso_indices,
        excluded_lto_symbols: &excluded_lto_symbols,
        has_lto: lto.is_some(),
        rpath: rpath_joined.as_deref(),
    })?;
    let arch = opts.target.arch;
    let e_flags = opts.target.e_flags;
    // ELF32 truncates 64-bit --defsym values, just like script values.
    let defsyms: Vec<(String, u64)> = (args.elf.dynamic.defsyms.iter())
        .map(|(name, value)| {
            let value = if arch.is_32bit() {
                value & u64::from(u32::MAX)
            } else {
                *value
            };
            (name.clone(), value)
        })
        .collect();
    // ELFv1's DT_INIT and DT_FINI name descriptors, not sections.
    let v1_roots: Vec<String> = if arch == bald_elf_types::Arch::Ppc64V1 {
        [&args.common.init, &args.elf.linking.fini]
            .into_iter()
            .zip(["_init", "_fini"])
            .map(|(name, default)| name.as_deref().unwrap_or(default).to_owned())
            .collect()
    } else {
        Vec::new()
    };
    let archive_visibility = bald_elf_common_policy::ArchiveVisibility::new(
        &args.elf.dynamic.exclude_libs,
        &excluded_lto_symbols,
    );
    let resolution::ResolutionOutput {
        mut discarded,
        mut resolution,
        merge_roots,
        mut pre_core,
    } = resolution::run(
        input_context,
        diagnostics,
        resolution::ResolutionRequest {
            resolve: resolution::ResolveOptions {
                synthetic: bald_layout_bin_names::SyntheticPolicy::new(
                    arch,
                    args.elf.output_kind.is_shared()
                        || args.elf.output_kind.is_pie()
                        || !dsos.is_empty(),
                    args.elf.layout.build_id.is_some(),
                ),
                shared: args.elf.output_kind.is_shared() || args.elf.output_kind.is_relocatable(),
                relocatable: args.elf.output_kind.is_relocatable(),
                allocate_common: (!args.elf.output_kind.is_relocatable()
                    || args.elf.linking.force_common)
                    && !args.elf.linking.no_define_common,
                archive_visibility: archive_visibility.as_ref(),
                allow_multiple_definitions: args.common.allow_multiple_def,
                lld_duplicates: args.elf.linking.ld_lld,
                defsyms: &defsyms,
                defsym_aliases: &args.elf.dynamic.defsym_aliases,
                no_undefined: args.elf.linking.no_undefined,
                unresolved: args.elf.linking.unresolved,
                symbols: args.elf.linking.z_flags.symbols,
                undef_action: args.elf.linking.undef_action,
                ignore_unresolved: &args.elf.linking.ignore_unresolved,
                require_defined: &args.elf.dynamic.require_defined,
                warn_common: args.elf.diagnostics.warn_common,
                just_symbols: &args.elf.linking.just_symbols,
                script: args.elf.script.script_sections.as_deref(),
                layout_control: &args.elf.layout.control,
            },
            gc: resolution::GcOptions {
                enabled: args.elf.layout.gc_sections && !args.elf.output_kind.is_relocatable(),
                entry: &args.common.entry,
                keep_exported: args.elf.output_kind.is_shared()
                    || args.elf.exports_dynamic(!dsos.is_empty())
                    || args.elf.linking.gc_keep_exported,
                version_script: args.elf.dynamic.version_script.as_ref(),
                dynamic_list: args.elf.dynamic.dynamic_list.as_ref(),
                start_stop_gc: args.elf.linking.z_flags.symbols.start_stop_gc,
                print_collected_sections: args.elf.linking.print_gc_sections
                    && args.elf.layout.gc_sections
                    && !args.elf.output_kind.is_relocatable(),
                script: args.elf.script.script_sections.as_deref(),
                roots: &v1_roots,
                needed: &needed.libraries,
            },
            pre_layout: resolution::PreLayoutOptions {
                enabled: !args.elf.output_kind.is_relocatable(),
                strip_debug: bald_layout_bin_names::DebugOutput::new(
                    args.common.strip_debug || args.common.strip_all,
                    bald_elf_link_options::omit_gnu_pubnames(args, arch),
                )
                .with_gdb_only(args.common.strip_debug_gdb),
                prescan_merges: args.elf.layout.gc_sections || args.common.icf != IcfArg::None,
                icf: args.common.icf != IcfArg::None,
                script: args.elf.script.script_sections.as_deref(),
                keep_text_section_prefix: opts.image.control.keep_text_section_prefix,
            },
            timer,
            files: &files,
            dsos: &dsos,
            undefined: &undefined,
            file_indices: &file_indices,
            merge_pipeline: merge_pipeline.as_ref(),
            bin_options: bald_layout_build_options::bin_options(&opts),
            phase1,
            discarded,
            gc_work,
        },
    )?;
    if let Some(comdat_discarded) = &comdat_discarded {
        bald_elf_reports::dependencies::print_dependencies(
            bald_elf_reports::dependencies::DependencyInputs {
                files: &files,
                dsos: &dsos,
                resolution: &resolution,
                comdat_discarded,
                demangle: diagnostics.demangles(),
            },
        )?;
    }
    let icf_reuse = bald_relink_reuse::Session::open_derived(input_context.cache_read(), "elf-icf");
    let icf_folds = post_resolution::apply(
        diagnostics,
        post_resolution::PostResolutionRequest {
            options: post_resolution::PostResolutionOptions {
                no_define_common: args.elf.linking.no_define_common,
                why_live: post_resolution::WhyLiveOptions {
                    symbols: &args.elf.diagnostics.why_live,
                    gc_sections: args.elf.layout.gc_sections,
                    entry: &args.common.entry,
                },
                symbol_counts: args.elf.diagnostics.print_symbol_counts.as_deref(),
                icf: post_resolution::IcfOptions {
                    binding: BindingPolicy::from_args(args.elf, &excluded_lto_symbols),
                    reuse: icf_reuse.as_deref(),
                    merge_prescan: pre_core.as_ref().and_then(PreLayout::merge_prescan),
                    stats: args.common.stats,
                    mode: args.common.icf,
                    relocatable: args.elf.output_kind.is_relocatable(),
                    keep_unique: &args.elf.layout.keep_unique,
                    ignore_data_address_equality: args.elf.layout.ignore_data_address_equality,
                    exports_all: args.elf.output_kind.is_shared()
                        || args.elf.exports_dynamic(!dsos.is_empty()),
                    version_script: args.elf.dynamic.version_script.as_ref(),
                    dynamic_list: args.elf.dynamic.dynamic_list.as_ref(),
                    print_sections: args.elf.layout.print_icf_sections,
                },
            },
            timer,
            output_transaction,
            files: &files,
            dsos: &dsos,
            archive_counts: &archive_counts,
            arch,
            resolution: &mut resolution,
            discarded: &mut discarded,
        },
    )?;
    let opts = if (!args.elf.output_kind.is_relocatable() || args.elf.linking.force_common)
        && !args.elf.linking.no_define_common
        && resolution.has_common
        && args
            .elf
            .script
            .script_sections
            .as_deref()
            .is_some_and(|script| bald_layout_common_storage::requires_storage(script, &files))
    {
        drop(opts);
        let added = bald_layout_common_storage::materialize(
            input_context.storage(),
            args.elf.script.script_sections.as_deref(),
            &mut files,
            &mut resolution,
            &mut discarded,
            args.elf.linking.sort_common,
        )?;
        if !added.is_empty() {
            pre_core = None;
        }
        for owner in added {
            file_indices.push(file_indices[owner]);
        }
        build_link_options(LinkOptionsInputs {
            tuning: layout_tuning,
            args,
            files: &files,
            dsos: &dsos,
            needed: &needed,
            file_indices: &file_indices,
            dso_indices: &dso_indices,
            excluded_lto_symbols: &excluded_lto_symbols,
            has_lto: lto.is_some(),
            rpath: rpath_joined.as_deref(),
        })?
    } else {
        opts
    };
    // -r/--relocatable: merge into one ET_REL object — bin sections
    // verbatim, keep the relocations, and stop before any address is
    // assigned.
    if args.elf.output_kind.is_relocatable() {
        if !dsos.is_empty() {
            return Err(bald_error::invalid_invocation(
                "shared libraries cannot appear in a relocatable (-r) link",
            ));
        }
        // -r keeps relocations, so nothing is relaxed.
        let deletions = Default::default();
        let mut bin = bald_layout_bin::bin_sections(
            bald_layout_bin::BinInputs {
                storage: input_context.storage(),
                output_transaction,
                diagnostics,
                cache: input_context.cache_recorder(),
                files: &files,
                resolution: &resolution,
                core_options: bald_layout_build_options::bin_options(&opts),
                finish_options: bald_layout_build_options::bin_finish_options(&opts),
                deletions: &deletions,
                merge_roots: None,
            },
            &discarded,
            None,
        )?;
        // A script still places its sections and defines its symbols.
        let replacing = args
            .elf
            .script
            .script_sections
            .as_deref()
            .filter(|sc| sc.insert().is_none());
        let script_reuse = bald_relink_reuse::Session::open_derived(
            input_context.cache_read(),
            "elf-partial-script",
        );
        let script_symbols = match replacing {
            Some(sc) => Some(bald_layout_script_relocatable::assign_reusing(
                sc,
                &mut bin,
                &resolution,
                &files,
                arch,
                script_reuse.as_deref(),
            )?),
            None => None,
        };
        if let Some(session) = script_reuse {
            session.save();
            if args.common.stats {
                session.report_plans();
            }
        }
        timer.phase("layout");
        // Compression as GNU ld and lld apply it to -r output too: the
        // `.debug*` sections, then `--compress-sections` rules in order.
        let rules: Vec<_> = (args.elf.layout.compress_rules.iter())
            .map(|(glob, scheme)| (bald_symbol_pattern::Pattern::parse(glob), *scheme))
            .collect();
        let debug = args.elf.layout.compress_debug;
        let scheme = |name: &[u8]| {
            let mut scheme = if name.starts_with(b".debug") {
                debug
            } else {
                bald_args_elf::DebugCompress::None
            };
            for (pattern, rule) in &rules {
                if pattern.matches(name) {
                    scheme = *rule;
                }
            }
            match scheme {
                bald_args_elf::DebugCompress::None => None,
                bald_args_elf::DebugCompress::Zlib => Some(bald_elf_types::ELFCOMPRESS_ZLIB),
                bald_args_elf::DebugCompress::Zstd => Some(bald_elf_types::ELFCOMPRESS_ZSTD),
            }
        };
        let compress = debug != bald_args_elf::DebugCompress::None || !rules.is_empty();
        bald_output_rel::write(
            input_context.storage(),
            bald_output_rel::RelocatableOutput {
                cache: input_context.cache_read(),
                stats: args.common.stats,
                path: &args.common.output,
                compress: compress.then_some(&scheme as &bald_output_rel_compress::Scheme<'_>),
                transaction: output_transaction,
                script: args.elf.script.script_sections.as_deref(),
                symbols: bald_output_rel_plan::SymbolOptions {
                    common_type: args.elf.linking.z_flags.common_type,
                    unique_locals: args.elf.linking.z_flags.unique_locals,
                    force_group_allocation: args.elf.script.force_group_allocation,
                },
                script_symbols: script_symbols
                    .as_ref()
                    .map(bald_layout_script_relocatable::Symbols::view),
                note_offsets: script_symbols
                    .as_ref()
                    .map_or(&[][..], |symbols| symbols.note_offsets.as_slice()),
            },
            &files,
            &resolution,
            &bin,
            arch,
            e_flags,
        )?;
        // glibc uses partial-link maps for its dynamic loader.
        if args.common.map_file.is_some() || args.elf.diagnostics.print_map {
            let order: Vec<_> = (0..bin.outsecs.secs.len())
                .map(bald_layout_merge_types::OutputSectionId::from_usize_unchecked)
                .collect();
            let map = archive_members.clone().unwrap_or_default()
                + &bald_elf_reports::render_map(
                    &files,
                    &resolution,
                    bald_elf_reports::MapLayout {
                        order: &order,
                        outsecs: &bin.outsecs.secs,
                        placements: &bin.placements,
                    },
                );
            if let Some(path) = args.common.map_file.as_deref() {
                bald_output_io::write_artifact(path, map.as_bytes(), output_transaction)
                    .with_context(|| format!("cannot write map file {}", path.display()))?;
            }
            if args.elf.diagnostics.print_map {
                print!("{map}");
            }
        }
        timer.phase("write");
        if bald_elf_post::requested(args.elf) {
            post_process_debug(
                diagnostics,
                &args.common.output,
                args.elf,
                output_transaction,
                None,
                None,
                (input_context.cache_read(), args.common.stats),
            )?;
            timer.phase("debug-split");
        }
        if let Some(plugin) = &mut lto {
            if !args.elf.diagnostics.save_temps {
                plugin.cleanup()?;
            }
            timer.phase("lto-cleanup");
        }
        return Ok(());
    }
    // Moderate debug-heavy links are too small for the speculative reserved
    // mapping started before input expansion, but still pay thousands of
    // serialized write faults. At this point GC has finalized the live input
    // set and the remaining layout is long enough to hide a sparse mapping's
    // fault work. Count only section types that can contribute bytes to the
    // output; relocation/symbol/string metadata is consumed, not copied.
    // GC has fixed the live input: prepare as far as the copied bytes
    // predict, and no further. A held reservation continues; one priced from
    // all input stops early (libmergedlo reserves 768 MiB for a 190 MiB
    // image, and truncating the excess ran alone for 17 ms).
    if let Some(prepared) = &layout_prepopulate {
        // A giant image outgrows its first reservation (TensorFlow's debug
        // link prepared all 2 GiB of a 10 GiB output 300 ms before the
        // write). Extend it to what the unmergeable input alone will fill,
        // less a sixteenth for .eh_frame and relaxation; folding,
        // compression, stripping and --gdb-index (which omits pubnames)
        // shrink that input.
        if args.common.icf == IcfArg::None
            && args.elf.layout.compress_debug == Default::default()
            && !(args.common.strip_debug || args.common.strip_all)
            && !args.elf.diagnostics.gdb_index
            && !args.elf.diagnostics.debug_names
            && args.elf.diagnostics.separate_debug_file.is_none()
        {
            // Deduplicated strings are known by now too (TensorFlow debug:
            // 4.3 GB of .debug_str); without them the write waited 200 ms
            // for the remaining allocation.
            prepared.grow_to(|| {
                let bytes = live_unmerged_section_bytes(&files, &discarded);
                let merged = pre_core.as_ref().map_or(0, |pre| pre.merged_bytes());
                usize::try_from(bytes - bytes / 16 + merged).unwrap_or(0)
            });
        }
        let live = early_live_file_bytes
            .unwrap_or_else(|| live_output_bytes(&files, &discarded, omit_pubnames));
        prepared.settle_at(bald_output_policy::memory::PRODUCTION.prepopulate_after_gc(live));
    }
    let price_sparse = layout_prepopulate.is_none() && automatic_sparse_candidate;
    let live_file_bytes: u64 = if price_sparse {
        early_live_file_bytes.unwrap_or_else(|| live_file_section_bytes(&files, &discarded))
    } else {
        0
    };
    let sparse_mib = price_sparse
        .then(|| {
            bald_output_policy::memory::PRODUCTION.late_sparse_prepopulate_mib(
                files.len(),
                total_file_bytes,
                live_file_bytes,
            )
        })
        .flatten();
    if layout_prepopulate.is_none()
        && let Some(mib) = sparse_mib
    {
        layout_prepopulate = early_sparse_prepopulate.take();
        if layout_prepopulate.is_none() {
            layout_prepopulate = LayoutPrepopulate::start_sparse(
                output_transaction.staging(),
                &args.common.output,
                mib << 20,
                sparse_workers,
            )?;
        }
    }
    drop(early_sparse_prepopulate);
    let mut layout = layout::compute(
        diagnostics,
        input_context.cache_recorder(),
        layout::LayoutInputs {
            storage: input_context.storage(),
            output_transaction,
            files: &files,
            dsos: &dsos,
            discarded: &discarded,
            options: &opts,
            merge_roots: merge_roots.as_deref(),
            folds: &icf_folds,
        },
        &mut resolution,
        pre_core,
    )
    .map_err(bald_error::Error::into_anyhow)?;
    timer.phase("layout");
    // After the objects' reports, which the property merge in layout gives.
    if arch.is_aarch64() {
        bald_gnu_properties::report_dynamic(
            diagnostics,
            dsos.iter().map(|dso| (&*dso.name, dso.aarch64_features)),
            args.elf.linking.z_flags.cet,
            layout
                .metadata
                .gnu_property
                .as_ref()
                .map_or(0, |note| bald_gnu_properties::aarch64_features(&note.value)),
        )?;
    }
    if args.elf.linking.z_flags.no_copy_reloc
        && layout
            .dynamic
            .info
            .as_ref()
            .is_some_and(|info| !info.metadata.copies.is_empty())
    {
        anyhow::bail!("-z nocopyreloc: input requires a COPY relocation; recompile with -fPIC");
    }
    bald_elf_diagnostics::check(
        bald_elf_diagnostics::PostLayoutChecks {
            diagnostics,
            output_transaction,
            post_layout: bald_elf_diagnostics::PostLayoutOptions {
                symbol_uses: bald_elf_diagnostics::SymbolUseOptions {
                    trace: &args.elf.diagnostics.trace_symbols,
                    cross_reference: args.elf.diagnostics.cref,
                },
                print_memory_usage: args.elf.optimization.print_memory_usage,
                exec_stack: bald_elf_diagnostics::ExecStackOptions {
                    requested: args.elf.layout.execstack,
                    // `-z execstack-if-needed` asked for exactly this.
                    warn: args.elf.diagnostics.warn_execstack
                        && !args.elf.linking.z_flags.execstack_if_needed,
                    error: args.elf.diagnostics.error_execstack,
                },
                warn_textrel: args.elf.diagnostics.warn_textrel,
                rwx_segments: bald_elf_diagnostics::RwxSegmentOptions {
                    // SPARC's PLT is code the loader rewrites, so its segment
                    // is RWX by design; binutils builds its SPARC ld without
                    // the warning, and only an error is asked for there.
                    warn: args.elf.diagnostics.warn_rwx_segments
                        && (arch != bald_elf_types::Arch::Sparc64
                            || args.elf.diagnostics.error_rwx_segments),
                    error: args.elf.diagnostics.error_rwx_segments,
                    output: &args.common.output_name,
                },
                shared_objects: bald_elf_diagnostics::SharedObjectOptions {
                    check_undefined: args.elf.checks_shlib_undefined(),
                    dynamic_linker: &args.elf.layout.dynamic_linker,
                    gc_sections: args.elf.layout.gc_sections,
                    // ld.lld only warns under --noinhibit-exec too.
                    warn: match args.elf.linking.undef_action {
                        bald_args_elf::UndefAction::Warn => true,
                        bald_args_elf::UndefAction::ReportOnly => args.elf.linking.ld_lld,
                        bald_args_elf::UndefAction::Fail => false,
                    },
                    ld_lld: args.elf.linking.ld_lld,
                },
                no_cross_refs: &args.elf.linking.no_cross_refs,
                map: bald_elf_diagnostics::MapOptions {
                    path: args.common.map_file.as_deref(),
                    print: args.elf.diagnostics.print_map,
                    archive_members: archive_members.as_deref().unwrap_or(""),
                },
            },
            files: &files,
            dsos: &dsos,
            needed: &needed,
            resolution: &resolution,
        },
        bald_elf_diagnostics::PostLayoutView {
            script_regions: &layout.script.script_regions,
            stack_exec: layout.image.stack_exec,
            segments: &layout.image.segments,
            script_phdrs: layout.script.script_phdrs.as_deref(),
            dynamic: layout.dynamic.info.as_ref(),
            link_warnings: &layout.sections.link_warnings,
            map: bald_elf_reports::MapLayout {
                order: &layout.sections.order,
                outsecs: &layout.sections.outsecs,
                placements: &layout.sections.placements,
            },
        },
    )?;
    // Debug compression is the only post-layout operation that mutates
    // section geometry. Build blobs from an immutable snapshot, then expose
    // only the three fields the commit step rewrites.
    let debug_blobs = if opts.sections.compress_debug == Default::default()
        && opts.sections.compress_sections.is_empty()
    {
        Vec::new()
    } else {
        let blobs = bald_output_build::compress_sections(
            input_context.storage(),
            &files,
            &resolution,
            bald_output_build::CompressionLayout {
                jobs: bald_output_build::JobLayout {
                    outsecs: &layout.sections.outsecs,
                    placements: &layout.sections.placements,
                    icf_folded: &layout.sections.icf_folded,
                    deletions: &layout.relocations.deletions,
                    linker_contents: &[],
                },
                relocation: bald_output_apply_types::RelocationLayout::from_layout(&layout),
                merge_inputs: &layout.sections.merge_inputs,
            },
            opts.sections.compress_debug,
            &opts.sections.compress_sections,
        )?;
        bald_output_build::apply_compressed_sections(
            &blobs,
            &mut layout.sections.outsecs,
            &layout.sections.order,
            &mut layout.image.file_data_end,
        )?;
        blobs
    };
    timer.phase("compress-debug");
    if args.elf.linking.z_flags.report_relative {
        let output = args.common.output_name.display().to_string();
        for line in bald_relative_report::report(&output, &files, &resolution, &layout)? {
            eprintln!("{line}");
        }
    }
    bald_pool_topology::TopologySnapshot::enter_output_placement();
    // Phase 4: parallel copy + relocate into the output mmap.
    let write_workers = output::streaming_write_workers(
        layout.image.file_data_end,
        &layout.sections.merge_writes,
        layout_prepopulate
            .as_ref()
            .is_some_and(LayoutPrepopulate::streaming_supported),
    );
    // Hash only the index step's edits so the build ID covers .gdb_index.
    let retained_build_id = std::sync::OnceLock::new();
    let write = || {
        bald_elf_replan::write(
            output::WriteRequest {
                image_edits: bald_output_image_edits::ImageEdits {
                    rewrite_endbr: args.elf.linking.z_flags.cet.rewrite_endbr,
                    arm_exidx: arch.is_arm(),
                    // Link options allow a big-endian ARM image only as BE8.
                    arm_be8: arch == bald_elf_types::Arch::ArmBe,
                },
                apply_dynamic_relocs: bald_elf_link_options::apply_dynamic_relocs(args, arch),
                output_transaction,
                storage: input_context.storage(),
                cache: input_context.cache_recorder(),
                path: &args.common.output,
                files: &files,
                resolution: &resolution,
                layout: &layout,
                strip_all: args.common.strip_all,
                dynamic_linker: &args.elf.layout.dynamic_linker,
                debug_blobs: &debug_blobs,
                prepared_output: layout_prepopulate,
                tail_follows: bald_elf_link_options::omit_gnu_pubnames(args, arch),
                retained_build_id: Some(&retained_build_id),
                final_bytes: bald_elf_link_options::output_final_at_write(args),
                // Closing a large mapped output on macOS writes it back first;
                // a fork parent need not wait for that. Without one, exit would
                // pay it later and slower.
                defer_close: cfg!(target_os = "macos")
                    && args.common.fork
                    && input_context.storage().is_one_shot(),
            },
            args.common.stats,
        )
    };
    // Pubnames omitted from the output are read from the inputs while the
    // image is written; they need only final symbol values.
    let collect_pubs = || {
        bald_elf_link_options::omit_gnu_pubnames(args, arch)
            .then(|| {
                bald_output_gdb_inputs::collect(&files, &discarded, &layout.symbols.values, arch)
            })
            .transpose()
    };
    let write_workers = write_workers.or(link_write_workers);
    let (written, input_pubs) = if let Some(workers) = write_workers {
        let pool = LinkLifetime::new(
            build_primed_route_pool(workers, arch.is_riscv())?,
            input_context.storage().is_one_shot(),
        );
        rayon::join(|| pool.value().install(write), collect_pubs)
    } else {
        rayon::join(write, collect_pubs)
    };
    let pending_unmap = written?;
    let input_pubs = input_pubs?;
    // Convert the intermediate ELF to the requested raw format at the
    // working file before publishing the output.
    let staged = output_transaction.resolve(&args.common.output);
    let outsecs = &layout.sections.outsecs;
    let placements = &layout.sections.placements;
    let output_name = args.common.output.to_string_lossy();
    match args.elf.optimization.oformat {
        Some(RawFormat::Binary) => bald_output_binary::write_binary_image(&staged, outsecs)?,
        Some(RawFormat::Ihex) => {
            bald_output_records::write(&staged, None, &files, outsecs, placements)?
        }
        Some(RawFormat::Srec) => {
            let name = Some(&*output_name);
            bald_output_records::write(&staged, name, &files, outsecs, placements)?
        }
        None => {}
    }
    timer.phase("write");
    if bald_elf_post::requested(args.elf) {
        post_process_debug(
            diagnostics,
            &args.common.output,
            args.elf,
            output_transaction,
            input_pubs.as_ref(),
            retained_build_id.into_inner(),
            (input_context.cache_read(), args.common.stats),
        )?;
        timer.phase("debug-split");
    }
    // Drop the output mapping before reporting completion; without a fork
    // parent, exit reports it and teardown runs beside the arena discard.
    if let Some(pending) = pending_unmap {
        if !args.common.fork && input_context.storage().is_one_shot() {
            bald_output_unmap::defer_until_exit(pending);
        } else {
            pending.join();
        }
    }
    if args.elf.linking.in_implib.is_some() || args.elf.linking.out_implib.is_some() {
        cmse_import_library(args, &files, &resolution, &layout)?;
    }
    // Let the plugin delete its temporary object files now the output exists.
    if let Some(plugin) = &mut lto {
        plugin.cleanup()?;
        timer.phase("lto-cleanup");
    }
    // The executable's one-link process uses exit as its bulk reclamation
    // boundary: walking thousands of per-file heap objects before notifying
    // the fork parent is measurable. Embedded/reusable callers select normal
    // scoped storage instead and therefore destroy these structures here.
    if input_context.storage().is_one_shot() {
        let _retained_link = ProcessLifetime::new((files, dsos, resolution, discarded, layout));
    }
    Ok(())
}
/// Prove the aggregate compact-ID bounds once, before GC, ICF, merge
/// processing, and layout start constructing IDs in their hot loops.
///
/// Every ordinary output section originates in an input or script command.
/// Synthetic sections are a fixed family; keep a deliberately generous
/// reserve so additions do not require touching this proof. `--emit-relocs`
/// can add at most one relocation section per pre-existing output section.
fn validate_elf_id_capacities(
    files: &[bald_input_types::FileRef<'_>],
    script: Option<&bald_script_sections::Sections>,
    emit_relocs: bool,
) -> Result<()> {
    let input_sections = files.iter().try_fold(0u64, |total, file| {
        total.checked_add(file.sections.len() as u64)
    });
    let input_sections = input_sections.context("input-section count overflows u64")?;
    let script_commands = script.map_or(0, |script| script.commands.len() as u64);
    validate_elf_id_counts(input_sections, script_commands, emit_relocs)
}
fn validate_elf_id_counts(
    input_sections: u64,
    script_commands: u64,
    emit_relocs: bool,
) -> Result<()> {
    const SYNTHETIC_OUTPUT_SECTION_RESERVE: u64 = 256;
    if u32::try_from(input_sections).is_err() {
        return Err(bald_error::unsupported(
            "aggregate input-section count exceeds u32",
        ));
    }
    let mut output_bound = input_sections
        .checked_add(script_commands)
        .and_then(|count| count.checked_add(SYNTHETIC_OUTPUT_SECTION_RESERVE))
        .ok_or_else(|| bald_error::unsupported("output-section capacity bound overflows u64"))?;
    if emit_relocs {
        output_bound = output_bound.checked_mul(2).ok_or_else(|| {
            bald_error::unsupported("output-section capacity bound overflows u64")
        })?;
    }
    if output_bound > bald_layout_placement::PlacementTarget::OUTPUT_SECTION_CAPACITY {
        return Err(bald_error::unsupported(
            "potential output-section count exceeds compact placement capacity",
        ));
    }
    Ok(())
}
/// ARMv8-M Secure Gateway import libraries, read and written beside the
/// image from its layout: generated local veneers bind as their entries do.
fn cmse_import_library(
    args: &LinkArgs<'_, '_>,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    layout: &bald_layout_types::Layout<'_>,
) -> anyhow::Result<()> {
    let veneers = files
        .iter()
        .position(|file| file.name == bald_arm_cmse::OBJECT_NAME)
        .map(|file| {
            let values = &layout.symbols.values[file];
            let value = |index: usize| values.get(index)?.get();
            let binding = |name: &[u8]| match resolution.lookup(name).map(|global| global.def) {
                Some(bald_resolve_types::Definition::Section(id)) => {
                    files[id.file.index()].symbols[id.sym.index()].st_info >> 4
                }
                _ => bald_elf_types::STB_GLOBAL,
            };
            bald_arm_cmse::veneers(files[file], value, binding)
        })
        .unwrap_or_default();
    let linked = bald_arm_cmse::Linked {
        veneers,
        section: (layout.sections.outsecs.iter())
            .find(|section| &*section.name == b".gnu.sgstubs")
            .map(|section| section.addr),
        flags: layout.target.e_flags,
    };
    let linking = &args.elf.linking;
    let library = bald_arm_cmse::finish(
        &linked,
        linking.in_implib.as_deref(),
        linking.out_implib.as_deref(),
    )?;
    if let (Some(path), Some(library)) = (&linking.out_implib, library) {
        std::fs::write(path, library)
            .map_err(|error| anyhow::anyhow!("cannot write {}: {error}", path.display()))?;
    }
    Ok(())
}
#[cfg(test)]
mod capacity_tests {
    use super::validate_elf_id_counts;
    fn category(error: anyhow::Error) -> bald_error::ErrorKind {
        bald_error::categorize(bald_error::ErrorKind::MalformedInput, error).kind()
    }
    #[test]
    fn aggregate_id_limits_are_fallible() {
        assert!(validate_elf_id_counts(1_000, 100, true).is_ok());
        assert_eq!(
            category(validate_elf_id_counts(u64::from(u32::MAX) + 1, 0, false).unwrap_err()),
            bald_error::ErrorKind::UnsupportedFeature
        );
        assert!(validate_elf_id_counts(u64::from(u32::MAX) / 2, 0, true).is_err());
        assert!(
            validate_elf_id_counts(
                bald_layout_placement::PlacementTarget::OUTPUT_SECTION_CAPACITY,
                0,
                false
            )
            .is_err()
        );
    }
}
