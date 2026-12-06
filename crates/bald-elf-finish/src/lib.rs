use anyhow::{Context, Result};
use bald_args_elf::LinkArgs;
use bald_dso_selection_policy::required::RequiredSymbols;
use bald_elf_diagnostics::{SharedObjectOptions, partial_warnings};
use bald_elf_driver_state::PreparedLink;
use bald_elf_finish_resolution::{post_resolution, resolution};
use bald_elf_link_options::{LinkOptionsInputs, build as build_link_options};
use bald_elf_post::post_process_debug;
use bald_error::implementation::integer_context as int_context;
use bald_layout_common_storage::requires_all_storage;
use bald_layout_dyn_common::binding::BindingPolicy;
use bald_layout_orphan_diagnostics::report_relocatable as report_orphans;
use bald_output_policy::memory::PRODUCTION;
use bald_process_lifetime::{LinkLifetime, ProcessLifetime};
use {bald_elf_memory as memory, bald_output as output};
use {bald_resolve_comdat::dedup_comdats, bald_resolve_shards::resolve_phase1};
pub fn finish_link_expanded<'link>(
    input_context: &bald_input_load::InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &bald_output_io::OutputTransaction,
    args: &LinkArgs<'_, '_>,
    timer: &mut bald_timing::Timer,
    layout_tuning: bald_layout_options::Tuning,
    mut prepared: PreparedLink<'link>,
) -> Result<()> {
    let cross_ref_indices = prepared.cross_refs(args.elf.linking.no_cross_refs_from);
    let PreparedLink {
        mut lld_symbol_names,
        lld_member_names,
        lto_undefined,
        lto_ir,
        lto_definitions,
        lazy_definitions,
        lazy_default_versions,
        mut early_defined,
        undefined,
        archive_counts,
        archive_members,
        unclaimed_ir,
        mut files,
        excluded_lto_symbols,
        mut file_indices,
        mut dsos,
        mut dso_indices,
        load_order,
        needed,
        merge_pipeline,
        gc_pipeline,
        mut lto,
        mut layout_prepopulate,
        write_workers: link_write_workers,
        ..
    } = prepared;
    let (storage, facts) = (input_context.storage(), (early_defined.as_deref(), prepared.script_provided.is_some()));
    let object_only_native = match &unclaimed_ir {
        Some(indices) => {
            bald_input_parse::object_only::native_inputs(storage, &files, &file_indices, indices.as_slice())?
        }
        None => None,
    };
    let wrap_args = bald_elf_provide_facts::adjusted(args, &files, &dsos, facts, &lto_definitions);
    let args = &LinkArgs { common: args.common, elf: wrap_args.as_ref().unwrap_or(args.elf) };
    if !args.elf.linking.ld_lld {
        bald_elf_section_edits::ctf::merge(input_context, &mut files)?;
    }
    let version_args = bald_elf_partial_policy::version_exports(storage, args.elf, &mut files)?;
    let local_args = version_args.as_ref().map(|elf| LinkArgs { common: args.common, elf });
    let args = local_args.as_ref().unwrap_or(args);
    bald_elf_needed::bind_weak(&files, &needed.libraries, &mut dsos, &mut dso_indices);
    let typed = bald_script_page_types::resolve(args.elf, &files, &dsos)?;
    let args = &LinkArgs { common: args.common, elf: typed.as_deref().unwrap_or(args.elf) };
    let script_warnings = bald_elf_diagnostics::script_warnings(args.elf, diagnostics);
    u32::try_from(files.len()).map_err(|e| int_context(e, "too many regular input files"))?;
    u32::try_from(dsos.len()).map_err(|e| int_context(e, "too many shared-object inputs"))?;
    bald_elf_prepare::capacity::validate(
        &files,
        args.elf.script.script_sections.as_deref(),
        args.elf.optimization.emit_relocs,
    )?;
    if args.elf.layout.content.zero_to_bss && !args.elf.output_kind.is_relocatable() {
        bald_elf_section_edits::zero_to_bss(storage, &mut files)?;
    }
    let total_file_bytes = files.iter().fold(0u64, |total, obj| total.saturating_add(obj.data.len() as u64));
    if layout_prepopulate.is_none()
        && !args.elf.layout.gc_sections
        && !args.elf.output_kind.is_relocatable()
        && files.len() >= 1024
        && total_file_bytes >= 2 << 30
    {
        let estimate = (total_file_bytes / 4 + (48 << 20)).min(2 << 30) as usize;
        layout_prepopulate = bald_output_prepopulate::LayoutPrepopulate::start(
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
        && PRODUCTION.sparse_prepopulate_candidate(files.len(), total_file_bytes);
    let sparse_workers = rayon::current_num_threads().div_ceil(2).min(4);
    let serial = rayon::current_num_threads() == 1;
    let ((discarded, phase1), gc_work) = bald_join::join(
        serial,
        || {
            bald_join::join(
                serial,
                || dedup_comdats(storage, &files, args.elf.linking.ld_lld),
                || {
                    let keyed = !args.elf.output_kind.is_shared();
                    resolve_phase1(storage, &files, &args.elf.dynamic.wrap, args.elf.linking.ld_lld, keyed)
                },
            )
        },
        || -> anyhow::Result<resolution::GcWork<'link>> {
            if !args.elf.layout.gc_sections {
                return Ok(resolution::GcWork::Disabled);
            }
            let pre = match gc_pipeline {
                Some(pipeline) => bald_gc_pre::precompute_pipelined(
                    storage,
                    input_context.cache_recorder(),
                    &files,
                    &file_indices,
                    pipeline,
                ),
                None => bald_gc_pre::precompute(storage, input_context.cache_recorder(), &files),
            }?;
            Ok(resolution::GcWork::Ready(pre))
        },
    );
    let bald_resolve_comdat::Discards { masks: mut discarded, dropped_bytes } = discarded?;
    let dropped_bytes = args.elf.layout.content.discard_sections.is_empty().then_some(dropped_bytes);
    if !args.elf.layout.content.discard_sections.is_empty() {
        bald_elf_section_edits::discard_sections(
            &files,
            &args.elf.layout.content.discard_sections,
            args.elf.script.script_sections.as_deref(),
            &mut discarded,
        )?;
    }
    let comdat_discarded = args.elf.diagnostics.print_dependencies.then(|| discarded.clone());
    let (phase1, gc_work) = (phase1?, gc_work?);
    let merge_indices = (merge_pipeline.is_some() && load_order.is_some()).then(|| file_indices.clone());
    let cross_ref_from = args.elf.linking.no_cross_refs_from.zip(cross_ref_indices.as_deref());
    bald_elf_provide_facts::positions(load_order, (&files, &mut file_indices, &mut dso_indices), &mut early_defined);
    let exact_early_liveness = (automatic_sparse_candidate || layout_prepopulate.is_some())
        && !args.elf.output_kind.is_relocatable()
        && !args.elf.layout.gc_sections
        && args.common.icf == bald_args_common::IcfArg::None;
    let target = files.iter().find_map(|f| bald_elf_types::Arch::from_ident(f.e_machine, f.elf32, f.big_endian));
    let omit_pubnames = bald_elf_link_options::omit_gnu_pubnames(args, target.unwrap_or(bald_elf_types::Arch::X86_64));
    let early_live_file_bytes = exact_early_liveness
        .then(|| memory::live_output_bytes(&files, &discarded, omit_pubnames, dropped_bytes.as_deref()));
    let image_lower_bound = args.common.icf == bald_args_common::IcfArg::None
        && args.elf.layout.compress_debug == Default::default()
        && !(args.common.strip_debug || args.common.strip_all)
        && !args.elf.diagnostics.debug_names
        && args.elf.diagnostics.separate_debug_file.is_none();
    let full_symtab = !args.common.discard_locals && args.elf.linking.retain_symbols.is_none();
    let early_bound =
        (layout_prepopulate.is_some() && image_lower_bound).then_some(early_live_file_bytes).flatten().map(|live| {
            let merge: u64 = files.iter().map(|file| file.merge_bytes).sum();
            let unmerged = live.saturating_sub(merge);
            let names: usize = if full_symtab { files.iter().map(|file| file.strtab.len()).sum() } else { 0 };
            usize::try_from(unmerged - unmerged / 16).unwrap_or(0).saturating_add(names / 3)
        });
    if let (Some(prepared), Some(live)) = (&layout_prepopulate, early_live_file_bytes) {
        if let Some(bound) = early_bound {
            prepared.grow_to(|| bound);
        }
        prepared.settle_at(PRODUCTION.prepopulate_after_gc(live));
    }
    let early_sparse_mib = early_live_file_bytes.and_then(|live| {
        PRODUCTION.early_sparse_prepopulate_mib(exact_early_liveness, files.len(), total_file_bytes, live)
    });
    let mut early_sparse_prepopulate = if let Some(mib) = early_sparse_mib.filter(|_| layout_prepopulate.is_none()) {
        bald_output_prepopulate::LayoutPrepopulate::start_sparse(
            output_transaction.staging(),
            &args.common.output,
            mib << 20,
            sparse_workers,
        )?
    } else {
        None
    };
    let rpath_joined = bald_elf_link_options::output_rpath(args);
    let opts = build_link_options(LinkOptionsInputs {
        diagnostics,
        early_defined: early_defined.as_deref(),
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
        merge_strings_checked: false,
    })?;
    let (undefined, mut force_undefined) = bald_input_script::opening::gc_roots(
        &args.elf.script.cli_script_order,
        undefined,
        args.elf.linking.ld_lld && !args.elf.dynamic.wrap.is_empty(),
    );
    let undefined = bald_elf_partial_policy::used_roots(
        args,
        &files,
        bald_script_wrap::roots::wrap_roots(undefined, &args.elf.dynamic.wrap, args.elf.linking.ld_lld),
        &mut force_undefined,
    );
    let arch = opts.target.arch;
    if !args.elf.linking.ld_lld && bald_elf_link_options::ignores_byte_order(args.elf, arch) {
        diagnostics.warn(format_args!("could not find any targets that match endianness requirement"));
    }
    let e_flags = opts.target.e_flags;
    let defsyms: Vec<(String, u64)> = (args.elf.dynamic.defsyms.iter())
        .map(|(name, value)| {
            let value = if arch.is_32bit() { value & u64::from(u32::MAX) } else { *value };
            (name.clone(), value)
        })
        .collect();
    let hook_roots =
        [args.common.init.as_deref().unwrap_or("_init"), args.elf.linking.fini.as_deref().unwrap_or("_fini")];
    let archive_visibility =
        bald_elf_common_policy::ArchiveVisibility::new(&args.elf.dynamic.exclude_libs, &excluded_lto_symbols);
    let required = RequiredSymbols::new(args.elf, &dsos);
    let resolution::ResolutionOutput { mut discarded, mut resolution, mut pre_core } = resolution::run(
        input_context,
        diagnostics,
        resolution::ResolutionRequest {
            resolve: resolution::ResolveOptions {
                lto_undefined: &lto_undefined,
                explicit_undefined: &args.elf.dynamic.undefined,
                lto_ir: lto_ir.as_deref(),
                has_lto: lto.is_some(),
                lazy_definitions: &lazy_definitions,
                lazy_default_versions: &lazy_default_versions,
                synthetic: bald_layout_bin_names::SyntheticPolicy::new(
                    arch,
                    args.elf.output_kind.is_shared() || args.elf.output_kind.is_pie() || !dsos.is_empty(),
                    args.elf.layout.build_id.is_some(),
                )
                .with_eh_frame_hdr(
                    !args.elf.linking.ld_lld && args.elf.layout.eh_frame_hdr && !args.elf.output_kind.is_relocatable(),
                ),
                shared: args.elf.output_kind.is_shared() || args.elf.output_kind.is_relocatable(),
                pic: args.elf.output_kind.is_shared() || args.elf.output_kind.is_pie(),
                relocatable: args.elf.output_kind.is_relocatable(),
                allocate_common: (!args.elf.output_kind.is_relocatable() || args.elf.linking.force_common)
                    && !args.elf.linking.no_define_common,
                archive_visibility: archive_visibility.as_ref(),
                allow_multiple_definitions: args.common.allow_multiple_def,
                noinhibit_exec: args.elf.linking.noinhibit_exec,
                lld_duplicates: args.elf.linking.ld_lld,
                defsyms: &defsyms,
                defsym_aliases: &args.elf.dynamic.defsym_aliases,
                no_undefined: args.elf.linking.no_undefined,
                unresolved: args.elf.linking.unresolved,
                symbols: bald_elf_common_policy::targets::symbol_policy(args.elf.linking.z_flags.symbols, arch),
                moving_got: bald_elf_common_policy::targets::moving_got(arch, opts.dynamic.pack_relative_relocs),
                undef_action: args.elf.linking.undef_action,
                ignore_unresolved: &args.elf.linking.ignore_unresolved,
                require_defined: &required,
                wrap: &args.elf.dynamic.wrap,
                warn_common: args.elf.diagnostics.warn_common,
                just_symbols: &args.elf.linking.just_symbols,
                script: args.elf.script.script_sections.as_deref(),
                layout_control: &args.elf.layout.control,
            },
            gc: bald_elf_common_policy::gc_exports::GcOptions {
                lld: args.elf.linking.ld_lld,
                relocatable: args.elf.output_kind.is_relocatable(),
                enabled: args.elf.layout.gc_sections,
                entry: if args.elf.output_kind.is_relocatable()
                    && !args.common.entry_explicit
                    && !args.common.entry_from_script
                {
                    b"".as_slice()
                } else {
                    args.common.entry_name()
                },
                keep_exported: args.elf.output_kind.is_shared()
                    || args.elf.exports_dynamic(!dsos.is_empty())
                    || args.elf.linking.gc_keep_exported,
                version_script: args.elf.dynamic.version_script.as_ref(),
                dynamic_exports: ((args.elf.dynamic.dynamic_list.is_some() || args.elf.linking.export_dynamic)
                    && !args.elf.output_kind.is_shared()
                    && !args.elf.linking.gc_keep_exported)
                    .then_some(&opts),
                start_stop_gc: args.elf.linking.z_flags.symbols.start_stop_gc,
                collected_sections_file: args.elf.linking.print_gc_sections_file.as_deref(),
                print_collected_sections: args.elf.linking.print_gc_sections && args.elf.layout.gc_sections,
                script: args.elf.script.script_sections.as_deref(),
                roots: &hook_roots,
                needed: &needed.libraries,
            },
            pre_layout: resolution::PreLayoutOptions {
                enabled: !args.elf.output_kind.is_relocatable(),
                strip_debug: bald_layout_bin_names::DebugOutput::new(
                    args.common.strip_debug || args.common.strip_all,
                    bald_elf_link_options::omit_gnu_pubnames(args, arch),
                    args.elf.linking.ld_lld,
                )
                .with_gdb_only(args.common.strip_debug_gdb),
                prescan_merges: args.elf.layout.gc_sections || args.common.icf != bald_args_common::IcfArg::None,
                icf: args.common.icf != bald_args_common::IcfArg::None,
                script: args.elf.script.script_sections.as_deref(),
                keep_text_section_prefix: opts.image.control.keep_text_section_prefix,
            },
            timer,
            files: &files,
            dsos: &dsos,
            undefined: &undefined,
            force_undefined: force_undefined.as_deref().unwrap_or(&undefined),
            file_indices: &file_indices,
            dso_indices: &dso_indices,
            merge_pipeline: merge_pipeline
                .as_ref()
                .map(|pipeline| (merge_indices.as_deref().unwrap_or(&file_indices), pipeline)),
            bin_options: bald_layout_build_options::bin_options(&opts),
            phase1,
            discarded,
            gc_work,
        },
    )?;
    bald_elf_partial_policy::validate(args, &resolution, &undefined, arch)?;
    resolution.lazy_definitions = lazy_definitions;
    resolution.lazy_default_versions = lazy_default_versions;
    lld_symbol_names.materialize_for_link(input_context.storage(), &dsos, &files, &resolution);
    let rank_plan = (args.elf.linking.ld_lld && !lld_symbol_names.parts.is_empty()).then(|| {
        bald_symbol_insertion::plan(
            &resolution,
            (Some(&files[..]), &args.elf.dynamic.wrap),
            (args.elf.diagnostics.trace_symbols.iter().map(|s| s.as_bytes()))
                .chain(undefined.iter().map(|s| s.as_ref())),
            &lld_symbol_names,
            &lld_member_names,
            undefined.iter().map(|s| s.as_ref()),
        )
    });
    let mut replayed = None;
    if let Some(comdat_discarded) = &comdat_discarded {
        bald_elf_reports::dependencies::print_dependencies(bald_elf_reports::dependencies::DependencyInputs {
            files: &files,
            dsos: &dsos,
            resolution: &resolution,
            comdat_discarded,
            diagnostics,
        })?;
    }
    let mut apply_post_resolution = || {
        post_resolution::apply(
            diagnostics,
            post_resolution::PostResolutionRequest {
                options: post_resolution::PostResolutionOptions {
                    no_define_common: args.elf.linking.no_define_common,
                    why_live: post_resolution::WhyLiveOptions {
                        symbols: &args.elf.diagnostics.why_live,
                        gc_sections: args.elf.layout.gc_sections,
                        entry: args.common.entry_name(),
                    },
                    symbol_counts: args.elf.diagnostics.print_symbol_counts.as_deref(),
                    icf: post_resolution::IcfOptions {
                        binding: BindingPolicy::from_args(args.elf, &excluded_lto_symbols),
                        merge_prescan: pre_core.as_ref().and_then(bald_layout_bin_types::PreLayout::merge_prescan),
                        prescan: pre_core.as_ref().and_then(bald_layout_bin_types::PreLayout::class),
                        stats: args.common.stats,
                        mode: args.common.icf,
                        relocatable: args.elf.output_kind.is_relocatable(),
                        keep_unique: &args.elf.layout.keep_unique,
                        keep_text_prefix: args.elf.layout.control.keep_text_section_prefix,
                        ignore_data_address_equality: args.elf.layout.ignore_data_address_equality,
                        exports_all: args.elf.output_kind.is_shared() || args.elf.exports_dynamic(!dsos.is_empty()),
                        version_script: args.elf.dynamic.version_script.as_ref(),
                        dynamic_list: bald_elf_common_policy::dynamic_list(args.elf, !dsos.is_empty()),
                        print_sections: args.elf.layout.print_icf_sections,
                        script: args.elf.script.script_sections.as_deref(),
                    },
                },
                timer,
                output_transaction,
                files: &files,
                dsos: &dsos,
                needed: &needed.libraries,
                archive_counts: &archive_counts,
                arch,
                resolution: &mut resolution,
                discarded: &mut discarded,
            },
        )
    };
    let parallel_replay = args.common.icf == bald_args_common::IcfArg::None;
    let icf_folds = if serial {
        replayed = rank_plan.map(|plan| plan.replay(false));
        apply_post_resolution()
    } else {
        rayon::scope(|scope| {
            if let Some(plan) = rank_plan {
                let replayed = &mut replayed;
                scope.spawn(move |_| *replayed = Some(plan.replay(parallel_replay)));
            }
            apply_post_resolution()
        })
    }?;
    if let Some(replayed) = replayed {
        resolution.lld_symbol_ranks = replayed.finish(&resolution);
    }
    let edit_stabs = args.elf.layout.gc_sections
        && !args.elf.linking.ld_lld
        && !args.elf.output_kind.is_relocatable()
        && bald_elf_section_edits::stabs::needed(&files, &discarded);
    let common_storage = (!args.elf.output_kind.is_relocatable() || args.elf.linking.force_common)
        && !args.elf.linking.no_define_common
        && resolution.has_common
        && requires_all_storage(args.elf.script.script_sections.as_deref(), &files, &resolution);
    let align_icf = args.elf.linking.ld_lld && post_resolution::icf_needs_alignment(&files, &icf_folds);
    let mut opts = if common_storage || edit_stabs || align_icf {
        drop(opts);
        let merge_aligned = post_resolution::align_icf_members(&mut files, &icf_folds, align_icf);
        let edited = edit_stabs && bald_elf_section_edits::stabs::discard(&mut files, &discarded, &resolution)?;
        let added = if common_storage {
            bald_layout_common_storage::materialize_all(
                storage,
                args.elf.script.script_sections.as_deref(),
                &mut files,
                &mut resolution,
                &mut discarded,
                args.elf.linking.sort_common,
            )?
        } else {
            Vec::new()
        };
        let binned = matches!(pre_core, Some(bald_layout_bin_types::PreLayout::Core(_)));
        if edited || !added.is_empty() || merge_aligned || align_icf && binned {
            pre_core = None;
        }
        for owner in added {
            file_indices.push(file_indices[owner]);
        }
        build_link_options(LinkOptionsInputs {
            diagnostics,
            early_defined: early_defined.as_deref(),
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
            merge_strings_checked: true,
        })?
    } else {
        opts
    };
    opts.symbols.parsed_version_classes = input_context.storage().name_classes_current();
    if args.elf.output_kind.is_relocatable() {
        if !dsos.is_empty()
            && (dsos.iter().any(|dso| dso.archive_mode.is_none())
                || bald_elf_common_policy::gc_exports::has_needed_libraries(&opts, &files, &dsos, &resolution)?)
        {
            return Err(bald_error::invalid_invocation("shared libraries cannot appear in a relocatable (-r) link"));
        }
        let mut deletions = if args.elf.layout.gc_sections || !args.elf.linking.ld_lld {
            bald_output_rel_metadata::unwind::deletions(&files, &resolution, &discarded)?
        } else {
            Default::default()
        };
        if !args.elf.linking.ld_lld {
            bald_eh_frame_policy::partial_deletions(&files, &mut deletions)?;
        }
        let mut bin = bald_layout_bin::bin_sections(
            bald_layout_bin::BinInputs {
                storage,
                output_transaction,
                diagnostics,
                cache: input_context.cache_recorder(),
                objects: (&files, &dsos),
                resolution: &resolution,
                core_options: bald_layout_build_options::bin_options(&opts),
                finish_options: bald_layout_build_options::bin_finish_options(&opts),
                folds: &icf_folds,
                deletions: &deletions,
            },
            &discarded,
            None,
        )?;
        let alignment_padding = bald_elf_partial_align::prepare(&files, &mut bin, arch, args.elf.linking.ld_lld)?;
        let script = args.elf.script.script_sections.as_deref();
        let script_reuse = bald_relink_reuse::ReuseStore::ElfPartialScript.open_derived(input_context.cache_read());
        let policy = (arch, args.elf.linking.ld_lld, !args.common.strip_all, args.elf.linking.orphan_handling);
        script.map(|sc| report_orphans(diagnostics, sc, &bin.outsecs.secs, &bin.placements, policy)).transpose()?;
        let script_symbols = match script {
            Some(sc) => Some(bald_layout_script_relocatable::assign_reusing(
                sc,
                &mut bin,
                &resolution,
                &files,
                arch,
                script_reuse.as_deref(),
                early_defined.as_deref(),
            )?),
            None => None,
        };
        bald_elf_partial_align::addresses(&mut bin, &args.elf.layout.section_start, args.elf.linking.ld_lld);
        if let Some(symbols) = &script_symbols {
            symbols.apply_types(script, &files, &mut resolution);
            for message in &symbols.warnings {
                diagnostics.warn(format_args!("{message}"));
            }
        }
        if let Some(session) = script_reuse {
            session.save();
            if args.common.stats {
                session.report_plans();
            }
        }
        bald_elf_cross_refs::partial(
            &files,
            &mut resolution,
            &bin,
            script_symbols.as_ref().map(bald_layout_script_relocatable::Symbols::view),
            bald_elf_cross_refs::PartialPolicy {
                script,
                lld: args.elf.linking.ld_lld,
                page: opts.target.page_size,
                groups: &args.elf.linking.no_cross_refs,
                from: cross_ref_from,
            },
        )?;
        timer.phase("layout");
        bald_elf_gc_report::merge_sections(args, &files, &discarded, &bin.merge_inputs, &bin.merge)?;
        let scheme =
            bald_elf_partial_policy::compression(args.elf.layout.compress_debug, &args.elf.layout.compress_rules);
        let compress = args.elf.layout.compress_debug != bald_args_elf::DebugCompress::None
            || !args.elf.layout.compress_rules.is_empty();
        let mut script_data = if let Some(sc) = script.filter(|_| !bin.script_data.is_empty()) {
            let mut objects = bald_script_object_values::object_symbols(
                Some(sc),
                &resolution,
                &files,
                &bin.placements,
                &bin.merge,
                &bin.script_merge,
            );
            bald_layout_script_state::add_common_symbols(
                Some(sc),
                &resolution,
                bin.common_sec,
                &bin.common_offsets,
                &mut objects,
            );
            bald_layout_script_output::relocatable_data_writes(
                sc,
                &bin.outsecs.secs,
                (script_symbols.as_ref().map(bald_layout_script_relocatable::Symbols::view), &objects),
                &bin.script_data,
                (arch.default_max_page_size(), script_symbols.as_ref().map_or(0, |symbols| symbols.memory_cursor)),
            )?
        } else {
            Vec::new()
        };
        script_warnings.flush();
        let stack = (opts.image.execstack, opts.image.missing_stack_note);
        bald_elf_diagnostics::check_partial_stack(args, &files, stack, diagnostics)?;
        partial_warnings(args, &files, &bin.link_warnings, &resolution, diagnostics)?;
        if let Some(native) = object_only_native {
            bald_elf_partial_policy::object_only::append(
                args,
                native,
                &files,
                &mut bin,
                &mut script_data,
                |args, files| native_object_only(input_context, args, layout_tuning, files),
            )?;
        }
        args.common.map_file.as_deref().map(|path| output_transaction.check_artifact(path)).transpose()?;
        bald_output_rel::write(
            storage,
            bald_output_rel::RelocatableOutput {
                alignment_padding: &alignment_padding,
                entry: (args.common.entry_explicit || args.common.entry_from_script)
                    .then_some((args.common.entry_name(), args.common.thumb_entry)),
                diagnostics,
                script_data: &script_data,
                output_machine: opts.target.output_machine,
                osabi: opts.target.osabi,
                cache: input_context.cache_recorder(),
                stats: args.common.stats,
                compression_reuse: args.elf.linking.incremental,
                path: &args.common.output,
                compress: compress.then_some(&scheme as &bald_output_rel_compress::Scheme<'_>),
                transaction: output_transaction,
                stack_note: args.elf.linking.ld_lld || opts.image.gnu_stack.is_some(),
                deletions: &deletions,
                symbols: bald_elf_partial_policy::symbols(args, arch.is_32bit()),
                script_symbols: script_symbols.as_ref().map(bald_layout_script_relocatable::Symbols::view),
                note_offsets: script_symbols.as_ref().map_or(&[][..], |symbols| symbols.note_offsets.as_slice()),
            },
            &files,
            &resolution,
            &bin,
            arch,
            e_flags,
        )?;
        if args.common.map_file.is_some() || args.elf.diagnostics.print_map {
            let order: Vec<_> = (0..bin.outsecs.secs.len())
                .map(bald_layout_merge_types::OutputSectionId::from_usize_unchecked)
                .collect();
            let mut map = archive_members.clone().unwrap_or_default();
            map.extend(bald_elf_map::render_map(
                &files,
                &resolution,
                bald_elf_map::MapLayout {
                    full: None,
                    order: &order,
                    outsecs: &bin.outsecs.secs,
                    placements: &bin.placements,
                    deletions: None,
                    regions: &[],
                    script: args.elf.script.script_sections.as_deref(),
                },
                (args.elf.linking.ld_lld, diagnostics.demangles()),
            ));
            if let Some(path) = args.common.map_file.as_deref() {
                bald_output_io::write_artifact(path, &map, output_transaction)
                    .with_context(|| format!("cannot write map file {}", path.display()))?;
            }
            if args.elf.diagnostics.print_map {
                std::io::Write::write_all(&mut std::io::stdout().lock(), &map)?;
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
                (input_context.cache_read(), args.common.stats, storage),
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
    if let Some(prepared) = &layout_prepopulate {
        if let Some(bound) = early_bound {
            let merged = pre_core.as_ref().map_or(0, |pre| pre.merged_bytes());
            prepared.grow_to(|| bound.saturating_add(usize::try_from(merged).unwrap_or(0)));
        } else if image_lower_bound {
            let pubnames = args.elf.diagnostics.gdb_index && omit_pubnames;
            let merged = pre_core.as_ref().map_or(0, |pre| pre.merged_bytes());
            prepared.grow_to(|| memory::live_image_lower_bound(&files, &discarded, pubnames, merged));
        }
        let live =
            early_live_file_bytes.unwrap_or_else(|| memory::live_output_bytes(&files, &discarded, omit_pubnames, None));
        prepared.settle_at(PRODUCTION.prepopulate_after_gc(live));
    }
    let price_sparse = layout_prepopulate.is_none() && automatic_sparse_candidate;
    let live_file_bytes: u64 = if price_sparse {
        early_live_file_bytes.unwrap_or_else(|| memory::live_file_section_bytes(&files, &discarded))
    } else {
        0
    };
    let sparse_mib = price_sparse
        .then(|| PRODUCTION.late_sparse_prepopulate_mib(files.len(), total_file_bytes, live_file_bytes))
        .flatten();
    if layout_prepopulate.is_none()
        && let Some(mib) = sparse_mib
    {
        layout_prepopulate = early_sparse_prepopulate.take();
        if layout_prepopulate.is_none() {
            layout_prepopulate = bald_output_prepopulate::LayoutPrepopulate::start_sparse(
                output_transaction.staging(),
                &args.common.output,
                mib << 20,
                sparse_workers,
            )?;
        }
    }
    drop(early_sparse_prepopulate);
    // Under the image bound's conditions nothing shrinks the image after layout sizes it.
    let keeps = !args.common.strip_all && !args.common.discard_locals;
    let symbol_tail = || memory::symbol_tail_lower_bound(keeps, &files, &discarded, &resolution.globals);
    let data_end = layout_prepopulate.as_ref().filter(|_| image_lower_bound).map(|p| p.data_end_hook(symbol_tail()));
    opts.image.data_end = data_end.as_deref();
    opts.dynamic.required_providers = required.providers();
    let mut layout = bald_elf_header_symbols::compute(
        diagnostics,
        input_context.cache_recorder(),
        bald_layout::LayoutInputs {
            storage,
            output_transaction,
            files: &files,
            dsos: &dsos,
            discarded: &discarded,
            options: &opts,
            folds: &icf_folds,
        },
        &mut resolution,
        pre_core,
        args,
    )?;
    required.finish(&resolution, &dsos, diagnostics).map_err(bald_error::resolution)?;
    timer.phase("layout");
    bald_elf_gc_report::merge_sections(args, &files, &discarded, &layout.sections.merge_inputs, &layout.sections.merge)?;
    let effective_interp = bald_elf_link_options::interpreter(args, arch, layout.target.e_flags, opts.dynamic.interp);
    if arch.is_aarch64() {
        bald_gnu_properties::report_dynamic(
            diagnostics,
            dsos.iter().map(|dso| (&*dso.name, dso.aarch64_features)),
            args.elf.linking.z_flags.cet,
            layout.metadata.gnu_property.as_ref().map_or(0, |note| bald_gnu_properties::aarch64_features(&note.value)),
        )?;
    }
    if opts.dynamic.no_copy_reloc {
        bald_elf_diagnostics::weak_objects::no_copy_relocations(diagnostics, &layout, &resolution)?;
    }
    let ir = lto_ir.as_ref();
    let (weak, defs) = ir.map_or((&[][..], &[][..]), |ir| (&ir.weak_undefined[..], &ir.plugin_definitions[..]));
    let ir = (weak, &lto_undefined[..], defs);
    bald_elf_diagnostics::check(
        bald_elf_diagnostics::PostLayoutChecks {
            diagnostics,
            output_transaction,
            post_layout: bald_elf_diagnostics::PostLayoutOptions {
                symbol_uses: bald_elf_diagnostics::SymbolUseOptions {
                    trace: &[],
                    cross_reference: args.elf.diagnostics.cref,
                    demangle: diagnostics.demangles(),
                },
                print_memory_usage: args.elf.optimization.print_memory_usage,
                warning_entry: if opts.image.entry_warning { opts.image.entry } else { &[] },
                exec_stack: bald_elf_diagnostics::ExecStackOptions {
                    requested: args.elf.layout.execstack,
                    missing: opts.image.missing_stack_note,
                    explicit: args.elf.diagnostics.warn_execstack_explicit,
                    warn: args.elf.diagnostics.warn_execstack && !args.elf.linking.z_flags.execstack_if_needed,
                    error: args.elf.diagnostics.error_execstack,
                },
                warn_textrel: args.elf.diagnostics.warn_textrel.unwrap_or(
                    !args.elf.linking.ld_lld
                        && matches!(arch, bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64)
                        && args.elf.linking.z_flags.notext != Some(true),
                ),
                rwx_segments: bald_elf_diagnostics::RwxSegmentOptions {
                    warn: args.elf.diagnostics.warn_rwx_segments
                        && args.elf.optimization.oformat.is_none()
                        && (arch != bald_elf_types::Arch::Sparc64 || args.elf.diagnostics.error_rwx_segments),
                    error: args.elf.diagnostics.error_rwx_segments,
                    output: &args.common.output_name,
                },
                shared_objects: SharedObjectOptions::from_args(args.elf, effective_interp, ir, lto.is_some()),
                no_cross_refs: &args.elf.linking.no_cross_refs,
                no_cross_refs_from: cross_ref_from,
                map: bald_elf_diagnostics::MapOptions {
                    lld: args.elf.linking.ld_lld,
                    path: args.common.map_file.as_deref(),
                    print: args.elf.diagnostics.print_map,
                    archive_members: archive_members.as_deref().unwrap_or_default(),
                },
            },
            files: &files,
            dsos: &dsos,
            needed: &needed,
            resolution: &resolution,
        },
        bald_elf_diagnostics::PostLayoutView {
            symtab: &layout.symbols.symtab,
            script_regions: &layout.script.script_regions,
            stack_exec: layout.image.stack_exec,
            segments: &layout.image.segments,
            script_phdrs: layout.script.script_phdrs.as_deref(),
            dynamic: layout.dynamic.info.as_deref(),
            link_warnings: &layout.sections.link_warnings,
            map: bald_elf_map::MapLayout {
                full: Some(&layout),
                order: &layout.sections.order,
                outsecs: &layout.sections.outsecs,
                placements: &layout.sections.placements,
                deletions: Some(&layout.relocations.deletions),
                regions: &layout.script.script_regions,
                script: args.elf.script.script_sections.as_deref(),
            },
        },
    )?;
    let debug_blobs =
        if opts.sections.compress_debug == Default::default() && opts.sections.compress_sections.is_empty() {
            Vec::new()
        } else {
            let blobs = bald_output_compress::compress_sections(
                storage,
                &files,
                &resolution,
                bald_output_compress::CompressionLayout {
                    jobs: bald_output_build::JobLayout {
                        linker_contents: &[],
                        script_writes: &[],
                        ..bald_output_build::JobLayout::of(&layout)
                    },
                    relocation: bald_output_apply_types::RelocationLayout::from_layout(&layout, &files),
                    merge_inputs: &layout.sections.merge_inputs,
                },
                opts.sections.compress_debug,
                &opts.sections.compress_sections,
                (input_context.cache_recorder(), args.common.stats, args.elf.linking.incremental),
            )?;
            bald_output_compress::apply_compressed_sections(
                &blobs,
                &mut layout.sections.outsecs,
                &layout.sections.order,
                &mut layout.image.file_data_end,
                bald_output_compress::compressed_alignment(layout.target.lld, layout.target.arch.is_32bit()),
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
    bald_pool_topology::TopologySnapshot::enter_output_placement(layout.image.file_data_end);
    let write_workers = output::streaming_write_workers(
        layout.image.file_data_end,
        &layout.sections.merge_writes,
        layout_prepopulate.as_ref().is_some_and(bald_output_prepopulate::LayoutPrepopulate::streaming_supported),
    );
    let retained_build_id = std::sync::OnceLock::new();
    let executable = !args.elf.output_kind.is_shared() || layout.synthetic.interp_phdr.is_some();
    let write = || {
        bald_elf_replan::write(
            output::WriteRequest {
                report_errors: args.elf.linking.noinhibit_exec.then_some((diagnostics, opts.dynamic.text)),
                image_edits: bald_output_image_edits::ImageEdits {
                    record_a53: opts.target.errata.a53_843419 || opts.target.errata.a53_835769,
                    rewrite_endbr: opts.image.cet.rewrite_endbr,
                    arm_exidx: arch.is_arm(),
                    arm_be8: arch == bald_elf_types::Arch::ArmBe,
                },
                apply_dynamic_relocs: bald_elf_link_options::apply_dynamic_relocs(args, arch),
                output_transaction,
                storage,
                cache: input_context.cache_recorder(),
                path: &args.common.output,
                files: &files,
                resolution: &resolution,
                layout: &layout,
                strip_all: args.common.strip_all && !(args.elf.optimization.emit_relocs && !args.elf.linking.ld_lld),
                dynamic_linker: effective_interp,
                debug_blobs: &debug_blobs,
                prepared_output: layout_prepopulate,
                tail_follows: bald_elf_link_options::omit_gnu_pubnames(args, arch),
                retained_build_id: Some(&retained_build_id),
                final_bytes: bald_elf_link_options::output_final_at_write(args),
                defer_close: cfg!(target_os = "macos") && args.common.fork && storage.is_one_shot(),
                teardown_after_release: !cfg!(target_os = "macos") && storage.is_one_shot() && !executable,
            },
            args.common.stats,
        )
    };
    let collect_pubs = || {
        bald_elf_link_options::omit_gnu_pubnames(args, arch)
            .then(|| {
                bald_output_gdb_inputs::collect(
                    &files,
                    &discarded,
                    &layout.symbols.values,
                    &layout.symbols.symbol_flags,
                    arch,
                )
            })
            .transpose()
    };
    let write_workers = write_workers.or(link_write_workers);
    let (written, input_pubs) = if let Some(workers) = write_workers {
        let pool = LinkLifetime::new(memory::build_primed_route_pool(workers, arch.is_riscv())?, storage.is_one_shot());
        rayon::join(|| pool.value().install(write), collect_pubs)
    } else {
        rayon::join(write, collect_pubs)
    };
    let (pending_unmap, input_pubs) = (written?, input_pubs?);
    let staged = output_transaction.resolve(&args.common.output);
    let (outsecs, placements) = (&layout.sections.outsecs, &layout.sections.placements);
    let output_name = args.common.output.to_string_lossy();
    match args.elf.optimization.oformat {
        Some(bald_args_elf_formats::RawFormat::Binary) => bald_output_binary::write_binary_image(&staged, outsecs)?,
        Some(bald_args_elf_formats::RawFormat::Ihex) => {
            bald_output_records::write(&staged, None, &files, outsecs, placements, &layout.script.script_writes)?
        }
        Some(bald_args_elf_formats::RawFormat::Symbolsrec) => {
            bald_output_records::write_symbols(
                (&staged, &output_name),
                &files,
                outsecs,
                placements,
                &layout.symbols.symtab,
                &layout.sections.order,
                layout.synthetic.tls.as_ref(),
                &layout.script.script_writes,
            )?;
        }
        Some(bald_args_elf_formats::RawFormat::Srec) => {
            let name = Some(&*output_name);
            bald_output_records::write(&staged, name, &files, outsecs, placements, &layout.script.script_writes)?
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
            (input_context.cache_read(), args.common.stats, storage),
        )?;
        timer.phase("debug-split");
    }
    // A fork parent is released first: only an output nothing executes may outlive it.
    bald_output_unmap::settle(pending_unmap, storage.is_one_shot() && (!args.common.fork || !executable));
    if args.elf.linking.in_implib.is_some() || args.elf.linking.out_implib.is_some() {
        bald_elf_post::cmse::import_library(&staged, args, &files, &resolution, &layout)?;
    }
    if let Some(plugin) = &mut lto {
        plugin.cleanup()?;
        timer.phase("lto-cleanup");
    }
    if storage.is_one_shot() {
        let _retained_link = ProcessLifetime::new((files, dsos, resolution, discarded, layout));
    }
    Ok(())
}
fn native_object_only<'link>(
    input: &bald_input_load::InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    tuning: bald_layout_options::Tuning,
    files: Vec<bald_input_types::FileRef<'link>>,
) -> Result<Vec<u8>> {
    let cache = bald_input_cache_state::CacheRecorder::disabled();
    let context = bald_input_load::InputContext::new(input.storage(), cache, false, false, None);
    let diagnostics = bald_args_diagnostics::Diagnostics::default();
    diagnostics.silence();
    let transaction = bald_output_io::OutputTransaction::default();
    let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
    finish_link_expanded(&context, &diagnostics, &transaction, args, &mut timer, tuning, PreparedLink::native(files))?;
    std::fs::read(transaction.resolve(&args.common.output)).context("cannot read GNU native-only partial object")
}
