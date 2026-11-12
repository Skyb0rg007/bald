use anyhow::Result;
use bald_args_elf::{SymbolPolicy, UndefAction, Unresolved};
use bald_elf_common_policy::{default_bounds, gc_exports::GcOptions};
use bald_elf_lto_diagnostics::check;
use bald_elf_section_edits::discard_common;
use bald_input_types::FileRef;
use bald_layout_bin_types::{PreLayout, PreLayoutPrescan};
use bald_resolve_types::{self as resolve_types, Resolution};
use {bald_gc_pre::GcPre, bald_resolve_shards::ResolveMid};
use {bald_layout_bin_core::MergePreparation, bald_layout_bin_merge_dedup::prescan_merge_pipelined};
#[derive(Clone, Copy)]
pub struct ResolveOptions<'a> {
    pub lto_undefined: &'a [bald_script_name::Name],
    pub explicit_undefined: &'a [bald_script_name::Name],
    pub lto_ir: Option<&'a bald_lto_abi::IrFacts>,
    pub lazy_definitions: &'a [&'a [u8]],
    pub lazy_default_versions: &'a [&'a [u8]],
    pub shared: bool,
    pub pic: bool,
    pub relocatable: bool,
    pub allocate_common: bool,
    pub archive_visibility: Option<&'a bald_elf_common_policy::ArchiveVisibility<'a>>,
    pub allow_multiple_definitions: bool,
    pub noinhibit_exec: bool,
    pub lld_duplicates: bool,
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub no_undefined: bool,
    pub unresolved: Unresolved,
    pub symbols: SymbolPolicy,
    /// Numeric GNU linker assignments move in GOT slots on this target.
    pub moving_got: bool,
    pub undef_action: UndefAction,
    pub ignore_unresolved: &'a [String],
    pub require_defined: &'a [String],
    pub wrap: &'a [String],
    pub warn_common: bool,
    pub just_symbols: &'a [String],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub layout_control: &'a bald_layout_control::LayoutControl,
    pub synthetic: bald_layout_bin_names::SyntheticPolicy,
}
#[derive(Clone, Copy)]
pub struct PreLayoutOptions<'a> {
    pub enabled: bool,
    pub strip_debug: bald_layout_bin_names::DebugOutput,
    pub prescan_merges: bool,
    pub icf: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub keep_text_section_prefix: bool,
}
pub struct ResolutionRequest<'a, 'link> {
    pub resolve: ResolveOptions<'a>,
    pub gc: GcOptions<'a>,
    pub pre_layout: PreLayoutOptions<'a>,
    pub timer: &'a mut bald_timing::Timer,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub undefined: &'a [bald_script_name::Name],
    pub force_undefined: &'a [bald_script_name::Name],
    pub file_indices: &'a [usize],
    pub dso_indices: &'a [usize],
    pub merge_pipeline: Option<(&'a [usize], &'a bald_layout_bin_merge_scan::MergePipeline<'link>)>,
    pub bin_options: bald_layout_bin_types::options::BinOptions<'a>,
    pub phase1: bald_resolve_shards::Phase1<'link>,
    pub discarded: Vec<Option<Vec<bool>>>,
    pub gc_work: GcWork<'link>,
}
pub enum GcWork<'link> {
    Disabled,
    Ready(GcPre<'link>),
}
enum ResolveArm<'link> {
    WithoutGc(ResolveMid<'link>),
    GcAfterResolve(ResolveMid<'link>, GcPre<'link>),
    GcOverlapped {
        resolution: Box<Resolution<'link>>, // Other arms hold smaller pre-resolution state.
        early: bald_gc_mark::GcEarly<'link>,
    },
}
pub struct ResolutionOutput<'link> {
    pub discarded: Vec<Option<Vec<bool>>>,
    pub resolution: Resolution<'link>,
    pub pre_core: Option<PreLayout<'link>>,
}
pub fn run<'link>(
    input_context: &bald_input_load::InputContext<'link>,
    diag: &bald_args_diagnostics::Diagnostics,
    request: ResolutionRequest<'_, 'link>,
) -> Result<ResolutionOutput<'link>> {
    let record = bald_input_cache_state::incremental_enabled(input_context.cache_recorder().read());
    let ResolutionRequest {
        resolve,
        gc,
        pre_layout,
        timer,
        files,
        dsos,
        undefined,
        force_undefined,
        file_indices,
        dso_indices,
        merge_pipeline,
        bin_options,
        phase1,
        mut discarded,
        gc_work,
    } = request;
    // ThinLTO can emit a weak copy of strong IR: LLD wrappers retain the IR binding.
    let wrapper_roots = if resolve.symbols.ld_lld && !resolve.wrap.is_empty() {
        let mut roots = Vec::new();
        for name in resolve.lto_undefined {
            if let Some(base) = name.as_bytes().strip_prefix(b"__wrap_")
                && resolve.wrap.iter().any(|wrapped| wrapped.as_bytes() == base)
            {
                if roots.is_empty() {
                    roots.extend_from_slice(force_undefined);
                }
                roots.push(name.clone());
            }
        }
        roots
    } else {
        Vec::new()
    };
    let force_undefined = if wrapper_roots.is_empty() { force_undefined } else { &wrapper_roots };
    let late_constraints =
        gc.enabled && resolve.symbols.ld_lld && resolve.script.is_some_and(bald_elf_script_constraints::present);
    if let Some(sections) = resolve.script {
        if let Some(first) = files.first() {
            bald_layout_bin_names::bind_linker_file(sections, first.origin.source(first.name));
        }
        if !late_constraints {
            bald_elf_script_constraints::decide(sections, files, resolve.synthetic, resolve.relocatable, None);
        }
    }
    let overlap_gc = gc.enabled
        && resolve.defsyms.is_empty()
        && resolve.defsym_aliases.is_empty()
        && resolve.just_symbols.is_empty()
        && (resolve.wrap.is_empty() || !resolve.symbols.ld_lld)
        && !files.iter().any(|file| file.versioned_globals);
    let just_symbols = Vec::new();
    let mut script_symbols = resolve.script.map(|sections| sections.symbols()).unwrap_or_default();
    script_symbols.extend(resolve.layout_control.order_symbols().map(|name| (name.as_bytes(), false, false)));
    let mut script_reads = resolve.script.map(bald_script_gc_roots::script_reads).unwrap_or_default();
    if !script_reads.provides.is_empty() {
        script_reads.always.extend(undefined.iter().map(|name| name.as_bytes()));
        script_reads.always.extend(resolve.require_defined.iter().map(String::as_bytes));
        if !resolve.symbols.ld_lld && !gc.entry.is_empty() {
            script_reads.always.push(gc.entry);
        }
    }
    if !resolve.symbols.ld_lld
        && !resolve.relocatable
        && files.first().is_some_and(|f| f.e_machine == bald_elf_types::EM_LOONGARCH)
        && !script_symbols.iter().any(|(name, _, _)| *name == b"_PROCEDURE_LINKAGE_TABLE_")
    {
        script_symbols.push((b"_PROCEDURE_LINKAGE_TABLE_", false, true));
    }
    let mut finish = |mid: ResolveMid<'link>| -> Result<Resolution<'link>> {
        if resolve.synthetic.eh_frame_hdr() {
            bald_elf_reserved_symbols::eh_frame_hdr(
                &mid,
                files,
                resolve.script,
                &mut script_symbols,
                resolve.allow_multiple_definitions,
            )?;
        }
        let rejected = resolve
            .script
            .filter(|script| late_constraints || script.has_dropped())
            .map(|script| {
                if late_constraints {
                    bald_script_rejected::capture_potential(script, &mid)
                } else {
                    bald_script_rejected::capture(script, &mid)
                }
            })
            .unwrap_or_default();
        let mut result = bald_resolve_run::resolve_finish(
            diag,
            mid,
            bald_resolve_run::ResolveInputs {
                storage: input_context.storage(),
                plugin_definitions: resolve.lto_ir.map_or(&[], |ir| ir.plugin_definitions.as_slice()),
                lazy_definitions: resolve.lazy_definitions,
                excluded_libraries: resolve.archive_visibility.map_or(&[], |policy| policy.libraries),
                excluded_lto: resolve.archive_visibility.map(|policy| policy.lto_symbols),
                lazy_default_versions: resolve.lazy_default_versions,
                files,
                discarded: &discarded,
                dsos,
                needed: gc.needed,
                shared: resolve.shared,
                dynamic: resolve.synthetic.is_dynamic(),
                pic: resolve.pic,
                relocatable: resolve.relocatable,
                allocate_common: resolve.allocate_common,
                defsyms: resolve.defsyms,
                defsym_aliases: resolve.defsym_aliases,
                wrap: resolve.wrap,
                undefined: force_undefined,
                explicit_undefined: resolve.explicit_undefined,
                no_undefined: resolve.no_undefined,
                unresolved: resolve.unresolved,
                undef_action: resolve.undef_action,
                symbols: resolve.symbols,
                just_symbols: (&just_symbols, !resolve.lld_duplicates),
                script_layout: resolve.script,
                script_symbols: &script_symbols,
                script_reads: &script_reads,
                phys_start_stop: resolve.layout_control.physical_image_base.is_some(),
                version_script: gc.version_script,
                allow_multiple_definitions: resolve.allow_multiple_definitions,
                noinhibit_exec: resolve.noinhibit_exec,
                lld_duplicates: resolve.lld_duplicates,
                standard_symbols: resolve.script.is_none_or(|sc| sc.insert().is_some()),
            },
        )?;
        if let Some(ir) = resolve.lto_ir {
            for (name, visibility) in &ir.definitions {
                if *visibility != 0
                    && let Some(id) = result.lookup_idx(name)
                {
                    let global = &mut result.globals[id.index()];
                    global.visibility = resolve_types::merge_visibility(global.visibility(), *visibility);
                }
            }
        }
        default_bounds(resolve.script, &mut result, resolve.relocatable);
        if let Some(policy) = resolve.archive_visibility.filter(|_| !resolve.symbols.ld_lld || !resolve.relocatable) {
            bald_elf_common_policy::hide_excluded(
                files,
                &mut result,
                policy.libraries,
                &discarded,
                policy.lto_symbols,
                resolve.symbols.ld_lld,
                bald_elf_common_policy::CommonOwners {
                    dsos,
                    file_positions: file_indices,
                    dso_positions: dso_indices,
                    original: resolve.lto_ir.map_or(&[], |ir| ir.common_exclusions.as_slice()),
                },
            );
        }
        if !dsos.is_empty() && !resolve.relocatable {
            let warning = |text: &str| diag.warn(format_args!("{text}"));
            bald_resolve_dso_types::finish_with_warnings(
                &mut result,
                (files, &discarded),
                (dsos, gc.needed),
                (file_indices, dso_indices, None),
                (resolve.symbols.ld_lld, resolve.shared),
                gc.version_script,
                if diag.silenced() { None } else { Some(&warning) },
                resolve.lto_ir.map_or(&[], |ir| ir.common_bindings.as_slice()),
            )?;
        }
        bald_resolve_dso_types::apply_common_provides(&mut result, &script_symbols, resolve.symbols.ld_lld);
        if resolve.symbols.ld_lld && !resolve.wrap.is_empty() {
            resolve_types::redirect_wrapped_definitions(files, &mut result, resolve.wrap);
        }
        if late_constraints {
            bald_script_rejected::install_potential(rejected, &mut result);
        } else {
            bald_script_rejected::install(rejected, &mut result);
            if resolve.symbols.ld_lld {
                bald_script_rejected::restore_late(&mut result, dsos, resolve.shared && !resolve.relocatable);
            }
        }
        Ok(result)
    };
    let symbol_discarded = (!resolve.relocatable)
        .then(|| bald_elf_section_edits::symbol_discard_masks(files, &discarded, resolve.symbols.ld_lld))
        .flatten();
    let (resolve_arm, pre_core) = bald_join::join(
        rayon::current_num_threads() == 1,
        || -> anyhow::Result<ResolveArm<'link>> {
            let mid = bald_resolve_shards::resolve_mid(
                input_context.storage(),
                files,
                symbol_discarded.as_deref().unwrap_or(&discarded),
                phase1,
                bald_resolve_shards::ResolvePolicy {
                    relocatable: resolve.relocatable,
                    allow_multiple_def: resolve.allow_multiple_definitions,
                    duplicate_warnings: resolve.noinhibit_exec.then_some(diag),
                    lld_duplicates: resolve.lld_duplicates,
                    demangle: diag.demangles(),
                },
            );
            match gc_work {
                GcWork::Ready(gc_pre)
                    if overlap_gc
                        && (resolve.symbols.ld_lld
                            || dsos.is_empty()
                            || !mid.shard_out.iter().any(|shard| shard.saw_common)) =>
                {
                    let mut early = bald_gc_mark::gc_early(
                        input_context.storage(),
                        files,
                        &mid,
                        gc_pre,
                        gc.entry,
                        (
                            resolve.symbols.ld_lld,
                            resolve.script.is_some_and(|script| script.insert().is_none() && !script.default_precedes),
                            resolve.relocatable,
                            record,
                        ),
                        &discarded,
                    );
                    let (resolution, _) = rayon::join(|| finish(mid), || bald_gc_mark::gc_drain(&mut early, files));
                    Ok(ResolveArm::GcOverlapped { resolution: Box::new(resolution?), early })
                }
                GcWork::Ready(gc_pre) => Ok(ResolveArm::GcAfterResolve(mid, gc_pre)),
                GcWork::Disabled => Ok(ResolveArm::WithoutGc(mid)),
            }
        },
        || -> anyhow::Result<Option<PreLayout<'link>>> {
            if !pre_layout.enabled || late_constraints {
                return Ok(None);
            }
            let Some(pre) = bald_layout_bin_classify::classify_all(
                input_context.storage(),
                files,
                &discarded,
                pre_layout.strip_debug,
                (pre_layout.script, bin_options.fragment),
                bald_layout_bin_names::OrphanNaming::of(
                    pre_layout.keep_text_section_prefix,
                    pre_layout.script,
                    resolve.symbols.ld_lld,
                )
                .with_shared(resolve.shared)
                .with_relocatable(resolve.relocatable)
                .with_merge_sections(bin_options.mode.merge_sections()),
                pre_layout.icf
                    && files.iter().any(|file| {
                        file.sections.iter().any(|s| {
                            s.sh_flags & (bald_elf_types::SHF_MERGE | bald_elf_types::SHF_ALLOC)
                                == bald_elf_types::SHF_MERGE | bald_elf_types::SHF_ALLOC
                        })
                    }),
            )?
            else {
                return Ok(None);
            };
            let storage = input_context.storage();
            let cache = input_context.cache_recorder();
            if pre_layout.prescan_merges {
                // Only ICF reads merge strings before GC settles which
                // merge sections live; otherwise binning scans the survivors.
                let merge = pre_layout
                    .icf
                    .then(|| match merge_pipeline {
                        Some((loaded_indices, pipeline)) => {
                            prescan_merge_pipelined(storage, cache, files, &pre, loaded_indices, pipeline)
                        }
                        _ => bald_layout_bin_merge_dedup::prescan_merge(storage, cache, files, &pre),
                    })
                    .transpose()?;
                Ok(Some(PreLayout::Pre(Box::new(PreLayoutPrescan { class: pre, merge }))))
            } else {
                let merge =
                    merge_pipeline.map(|(loaded_indices, scans)| MergePreparation::Pipeline { loaded_indices, scans });
                Ok(Some(PreLayout::Core(Box::new(bald_layout_bin_core::bin_core(
                    Some(diag),
                    input_context.storage(),
                    input_context.cache_recorder(),
                    files,
                    &discarded,
                    bin_options,
                    &bald_layout_placement::Deletions::default(),
                    Some(pre),
                    merge,
                )?))))
            }
        },
    );
    let resolve_arm = resolve_arm?;
    let pre_core = pre_core?;
    let before_gc = gc.print_collected_sections.then(|| discarded.clone());
    let mut with_roots = None;
    let mut exports = bald_elf_common_policy::gc_exports::Roots { keep_exported: gc.keep_exported, dynamic_list: None };
    let mut resolution = match resolve_arm {
        ResolveArm::GcOverlapped { mut resolution, early } => {
            with_roots = bald_script_gc_roots::roots(
                undefined,
                gc.script,
                resolve.defsym_aliases,
                &resolution,
                resolve.symbols.ld_lld,
            );
            let undefined = with_roots.as_deref().unwrap_or(undefined);
            timer.phase("resolve");
            exports = bald_elf_common_policy::gc_exports::roots(
                gc.dynamic_exports,
                files,
                dsos,
                &resolution,
                gc.keep_exported,
            )?;
            let dynamic_globals = bald_gc_start_stop::dynamic_globals(
                &mut resolution,
                dsos,
                gc.needed,
                (gc.lld, gc.enabled, gc.keep_exported),
            );
            let parents = bald_gc_mark::gc_finish(
                early,
                bald_elf_common_policy::gc_exports::mark_inputs(
                    gc,
                    files,
                    &resolution,
                    &mut discarded,
                    undefined,
                    dynamic_globals.roots(),
                    exports,
                ),
            );
            Resolution { dso_name_globals: dynamic_globals.cache, gc_parents: parents, ..*resolution }
        }
        ResolveArm::GcAfterResolve(mid, gc_pre) => {
            let mut resolution = finish(mid)?;
            with_roots = bald_script_gc_roots::roots(
                undefined,
                gc.script,
                resolve.defsym_aliases,
                &resolution,
                resolve.symbols.ld_lld,
            );
            let undefined = with_roots.as_deref().unwrap_or(undefined);
            timer.phase("resolve");
            exports = bald_elf_common_policy::gc_exports::roots(
                gc.dynamic_exports,
                files,
                dsos,
                &resolution,
                gc.keep_exported,
            )?;
            let dynamic_globals = bald_gc_start_stop::dynamic_globals(
                &mut resolution,
                dsos,
                gc.needed,
                (gc.lld, gc.enabled, gc.keep_exported),
            );
            resolution.gc_parents = bald_gc_mark::collect_after_resolve(
                input_context.storage(),
                gc_pre,
                bald_elf_common_policy::gc_exports::mark_inputs(
                    gc,
                    files,
                    &resolution,
                    &mut discarded,
                    undefined,
                    dynamic_globals.roots(),
                    exports,
                ),
                (resolve.symbols.ld_lld, record),
            );
            resolution.dso_name_globals = dynamic_globals.cache;
            resolution
        }
        ResolveArm::WithoutGc(mid) => {
            let resolution = finish(mid)?;
            timer.phase("resolve");
            resolution
        }
    };
    if gc.enabled {
        if !resolve.symbols.ld_lld && !resolve.relocatable {
            bald_resolve_dso_types::after_gc(&mut resolution, files, dsos, &discarded)?;
        }
        bald_gc_start_stop::unbracket_collected(
            files,
            &discarded,
            &mut resolution,
            resolve.symbols.ld_lld && !resolve.relocatable,
            resolve.no_undefined,
            resolve.unresolved,
            resolve.script,
        );
    }
    let undefined = with_roots.as_deref().unwrap_or(undefined);
    bald_script_gc_roots::discarded_alias_values(&mut resolution, files, &discarded, resolve.symbols.ld_lld);
    if !late_constraints && let Some(script) = resolve.script {
        bald_gc_start_stop::unbracket_script(
            files,
            &discarded,
            &mut resolution,
            script,
            resolve.symbols.ld_lld && !resolve.relocatable,
            resolve.no_undefined,
            resolve.unresolved,
        );
    }
    if late_constraints {
        bald_script_rejected::prepare_common(&mut resolution);
    }
    let common_owners = (gc.print_collected_sections && gc.enabled && resolution.has_common)
        .then(|| bald_layout_common_storage::owners(files, &resolution));
    if gc.enabled && resolution.has_common {
        bald_elf_common_policy::collect(
            files,
            &discarded,
            &mut resolution,
            bald_elf_common_policy::Roots {
                lld: resolve.symbols.ld_lld,
                entry: gc.entry,
                undefined,
                header_roots: gc.roots,
                keep_exported: exports.keep_exported,
                dynamic_list: exports.dynamic_list,
                script: gc.script,
                version_script: gc.version_script,
            },
        )?;
    }
    if late_constraints && let Some(script) = resolve.script {
        bald_elf_script_constraints::decide(
            script,
            files,
            resolve.synthetic,
            resolve.relocatable,
            Some((&discarded, &resolution)),
        );
        bald_script_rejected::retain_actual(script, &mut resolution);
        bald_script_rejected::restore_late(&mut resolution, dsos, resolve.shared && !resolve.relocatable);
        bald_gc_start_stop::unbracket_script(
            files,
            &discarded,
            &mut resolution,
            script,
            resolve.symbols.ld_lld && !resolve.relocatable,
            resolve.no_undefined,
            resolve.unresolved,
        );
    }
    if resolve.allocate_common {
        discard_common(diag, resolve.script, files, &discarded, &mut resolution)?;
    }
    bald_elf_section_edits::check_script_discarded_references(
        (diag, resolve.symbols.ld_lld, resolve.relocatable),
        resolve.noinhibit_exec,
        resolve.shared && !resolve.no_undefined,
        (!resolve.relocatable || !resolve.symbols.ld_lld).then_some(resolve.script),
        files,
        &discarded,
        &mut resolution,
    )?;
    bald_elf_reserved_symbols::dynamic::bind(
        &mut resolution,
        files,
        &discarded,
        resolve.script,
        resolve.symbols.ld_lld,
        resolve.relocatable,
    )?;
    if resolve.symbols.ld_lld && !resolve.shared && !resolve.relocatable {
        bald_gc_start_stop::unbind_unprovided_markers(&mut resolution, dsos);
    }
    let policy = bald_elf_lto_diagnostics::Policy {
        lld: resolve.symbols.ld_lld,
        unresolved: resolve.unresolved,
        action: resolve.undef_action,
        shared: resolve.shared,
        no_undefined: resolve.no_undefined,
        ignored: resolve.ignore_unresolved,
    };
    check(diag, &resolution, files, resolve.lto_undefined, gc.enabled.then_some(discarded.as_slice()), policy)?;
    let diagnostic_inputs = bald_resolve_run::UndefinedDiagnosticInputs {
        gc_sections: gc.enabled,
        pic: resolve.pic,
        relocatable: resolve.relocatable,
        script: resolve.script,
        files,
        discarded: &discarded,
        unresolved: resolve.unresolved,
        undef_action: resolve.undef_action,
        ignore_unresolved: resolve.ignore_unresolved,
        require_defined: resolve.require_defined,
        shared: resolve.shared && !resolve.relocatable,
        no_undefined: resolve.no_undefined,
        ld_lld: resolve.symbols.ld_lld,
        debug: pre_layout.strip_debug,
    };
    bald_resolve_run::diagnose_live_undefined(diag, &mut resolution, diagnostic_inputs)?;
    if let Some(before) = before_gc {
        let file = gc.collected_sections_file.map(std::fs::File::create).transpose()?;
        let mut writer: Box<dyn std::io::Write> = match file {
            Some(file) => Box::new(std::io::BufWriter::new(file)),
            None => Box::new(std::io::stdout().lock()),
        };
        bald_gc_state::report::collected_sections(files, &before, &discarded, !gc.lld, &mut writer)?;
        if let Some(owners) = common_owners {
            let mut collected: Vec<_> = owners
                .into_iter()
                .filter(|(id, _)| {
                    matches!(resolution.globals[id.index()].def, bald_resolve_types::Definition::DiscardedCommon { .. })
                })
                .map(|(_, owner)| owner)
                .collect();
            collected.sort_unstable_by_key(|owner| (owner.file.index(), owner.sym.index()));
            let mut previous = None;
            for owner in collected {
                if gc.lld || previous != Some(owner.file) {
                    let file = files[owner.file.index()];
                    use std::io::Write as _;
                    writeln!(writer, "bald: removing unused section 'COMMON' in file '{}'", file.name)?;
                    previous = Some(owner.file);
                }
            }
        }
        writer.flush()?;
    }
    if let Some(script) = resolve.script {
        let kinds =
            bald_elf_absolute_assignments::absolute_assignments(script, files, &resolution, resolve.symbols.ld_lld);
        resolution.moving_absolute_assigned = kinds.moving_absolute(resolve.symbols.ld_lld, resolve.moving_got);
        resolution.absolute_assigned = kinds.absolute;
        resolution.fixed_assigned = kinds.fixed;
        resolution.script_symbols =
            bald_script_symbol_types::script_symbols(script, files, &mut resolution, resolve.symbols.ld_lld);
    }
    bald_elf_absolute_assignments::numeric_assignments(
        resolve.defsyms,
        &mut resolution,
        resolve.symbols.ld_lld,
        resolve.moving_got,
    );
    bald_elf_common_policy::warnings::warn_common(
        diag,
        files,
        &resolution,
        dsos,
        resolve.symbols.ld_lld,
        resolve.warn_common,
    );
    Ok(ResolutionOutput { discarded, resolution, pre_core })
}
