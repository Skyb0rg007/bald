use anyhow::Result;
use bald_args_elf::{SymbolPolicy, UndefAction, Unresolved};
use bald_elf_common_policy::default_bounds;
use bald_elf_driver_inputs::load_just_symbols;
use bald_input_types::FileRef;
use bald_resolve_run as resolve_run;
use bald_resolve_types as resolve_types;
use bald_script_expr::Assign;
use bald_script_sections::{Command, SecCommand, Sections};
use rayon::prelude::*;

#[derive(Clone, Copy)]
pub struct ResolveOptions<'a> {
    pub shared: bool,
    pub pic: bool,
    pub relocatable: bool,
    pub allocate_common: bool,
    pub archive_visibility: Option<&'a bald_elf_common_policy::ArchiveVisibility<'a>>,
    pub allow_multiple_definitions: bool,
    pub lld_duplicates: bool,
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub no_undefined: bool,
    pub unresolved: Unresolved,
    pub symbols: SymbolPolicy,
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
pub struct GcOptions<'a> {
    pub lld: bool,
    pub enabled: bool,
    pub entry: &'a [u8],
    pub keep_exported: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    /// `-z start-stop-gc`: no `__start_`/`__stop_` GC roots.
    pub start_stop_gc: bool,
    pub print_collected_sections: bool,
    pub collected_sections_file: Option<&'a std::path::Path>,
    pub script: Option<&'a bald_script_sections::Sections>,
    /// Symbols named by DT_INIT/DT_FINI, which must survive collection.
    pub roots: &'a [&'a str],
    /// GNU DT_NEEDED closure libraries whose names executables export too.
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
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
    pub file_indices: &'a [usize],
    pub dso_indices: &'a [usize],
    pub merge_pipeline: Option<&'a bald_layout_bin_merge_scan::MergePipeline<'link>>,
    pub bin_options: bald_layout_bin_core::BinOptions<'a>,
    pub phase1: bald_resolve_shards::Phase1<'link>,
    pub discarded: Vec<Option<Vec<bool>>>,
    pub gc_work: GcWork<'link>,
}

/// Prepared GC work, with disabled/ready states making phase order explicit.
pub enum GcWork<'link> {
    Disabled,
    Ready(bald_gc_pre::GcPre<'link>),
}

enum ResolveArm<'link> {
    WithoutGc(bald_resolve_shards::ResolveMid<'link>),
    GcAfterResolve(
        bald_resolve_shards::ResolveMid<'link>,
        bald_gc_pre::GcPre<'link>,
    ),
    GcOverlapped {
        // Boxed: the other arms carry the much smaller pre-resolution state.
        resolution: Box<resolve_types::Resolution<'link>>,
        early: bald_gc_mark::GcEarly<'link>,
    },
}

pub struct ResolutionOutput<'link> {
    pub discarded: Vec<Option<Vec<bool>>>,
    pub resolution: resolve_types::Resolution<'link>,
    pub merge_roots: Option<Vec<bald_layout_merge_types::MergeRoot>>,
    pub pre_core: Option<bald_layout_bin_types::PreLayout<'link>>,
}

pub fn run<'link>(
    input_context: &bald_input_load::InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    request: ResolutionRequest<'_, 'link>,
) -> Result<ResolutionOutput<'link>> {
    let ResolutionRequest {
        resolve,
        gc,
        pre_layout,
        timer,
        files,
        dsos,
        undefined,
        file_indices,
        dso_indices,
        merge_pipeline,
        bin_options,
        phase1,
        mut discarded,
        gc_work,
    } = request;
    // Decide each whole ONLY_IF_RO/ONLY_IF_RW description before placement.
    if let Some(sections) = resolve.script {
        if let Some(first) = files.first() {
            bald_layout_bin_names::bind_linker_file(sections, first.origin.source(first.name));
        }
        decide_constraints(sections, files, resolve);
    }
    let empty_deletions = bald_layout_placement::Deletions::default();
    let overlap_gc = gc.enabled
        && resolve.defsyms.is_empty()
        && resolve.defsym_aliases.is_empty()
        && resolve.just_symbols.is_empty()
        // ld.lld's --wrap redirects definitions' own references after resolution.
        && (resolve.wrap.is_empty() || !resolve.symbols.ld_lld)
        // Version folding can redirect even an already-defined weak symbol. The early graph keeps the old (or no) target: build from the finished resolution.
        && !files.iter().any(|file| file.versioned_globals);
    let just_symbols = load_just_symbols(input_context, resolve.just_symbols)?;
    let mut script_symbols = resolve
        .script
        .map(|sections| sections.symbols())
        .unwrap_or_default();
    // `--section-order`'s `!SYMBOL`s are defined as script assignments are, valued by layout.
    script_symbols.extend(
        resolve
            .layout_control
            .order_symbols()
            .map(|name| (name.as_bytes(), false, false)),
    );
    let mut script_reads = resolve.script.map(script_reads).unwrap_or_default();
    if !script_reads.provides.is_empty() {
        script_reads
            .always
            .extend(undefined.iter().map(|name| name.as_bytes()));
        script_reads
            .always
            .extend(resolve.require_defined.iter().map(String::as_bytes));
        if !resolve.symbols.ld_lld && !gc.entry.is_empty() {
            script_reads.always.push(gc.entry);
        }
    }
    let finish =
        |mid: bald_resolve_shards::ResolveMid<'link>| -> Result<resolve_types::Resolution<'link>> {
            let rejected = resolve
                .script
                .filter(|script| script.has_dropped())
                .map(|script| bald_script_rejected::capture(script, &mid))
                .unwrap_or_default();
            let mut result = resolve_run::resolve_finish(
                diagnostics,
                mid,
                resolve_run::ResolveInputs {
                    storage: input_context.storage(),
                    files,
                    dsos,
                    shared: resolve.shared,
                    dynamic: resolve.synthetic.is_dynamic(),
                    pic: resolve.pic,
                    relocatable: resolve.relocatable,
                    allocate_common: resolve.allocate_common,
                    defsyms: resolve.defsyms,
                    defsym_aliases: resolve.defsym_aliases,
                    wrap: resolve.wrap,
                    undefined,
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
                    lld_duplicates: resolve.lld_duplicates,
                    standard_symbols: resolve.script.is_none_or(|sc| sc.insert().is_some()),
                },
            )?;
            default_bounds(resolve.script, &mut result, resolve.relocatable);
            if result.has_common && !dsos.is_empty() && !resolve.relocatable {
                bald_resolve_dso_commons::bind(
                    &mut result,
                    dsos,
                    files,
                    (file_indices, dso_indices),
                    resolve.symbols.ld_lld,
                )?;
            }
            if resolve.symbols.ld_lld && !resolve.wrap.is_empty() {
                resolve_types::redirect_wrapped_definitions(files, &mut result, resolve.wrap);
            }
            bald_script_rejected::install(rejected, &mut result);
            if let Some(policy) = resolve.archive_visibility {
                bald_elf_common_policy::hide_excluded(
                    files,
                    &mut result,
                    policy.libraries,
                    policy.lto_symbols,
                    resolve.symbols.ld_lld,
                );
            }
            Ok(result)
        };
    let symbol_discarded = (!resolve.relocatable)
        .then(|| {
            bald_elf_section_edits::symbol_discard_masks(files, &discarded, resolve.symbols.ld_lld)
        })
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
                    lld_duplicates: resolve.lld_duplicates,
                    demangle: diagnostics.demangles(),
                },
            );
            // Marking is a linear walk of the precomputed graph. Proving and
            // loading a retained closure hashed every input's symbols and
            // sections, cost several times the marking, and serialized it
            // behind resolution: linking Bald itself spent 44 ms on GC
            // against 6 ms without the cache.
            match gc_work {
                GcWork::Ready(gc_pre) if overlap_gc => {
                    let mut early = bald_gc_mark::gc_early(
                        input_context.storage(),
                        files,
                        &mid,
                        gc_pre,
                        gc.entry,
                    );
                    let (resolution, _) =
                        rayon::join(|| finish(mid), || bald_gc_mark::gc_drain(&mut early, files));
                    Ok(ResolveArm::GcOverlapped {
                        resolution: Box::new(resolution?),
                        early,
                    })
                }
                GcWork::Ready(gc_pre) => Ok(ResolveArm::GcAfterResolve(mid, gc_pre)),
                GcWork::Disabled => Ok(ResolveArm::WithoutGc(mid)),
            }
        },
        || -> anyhow::Result<Option<bald_layout_bin_types::PreLayout<'link>>> {
            if !pre_layout.enabled {
                return Ok(None);
            }
            let Some(pre) = bald_layout_bin_classify::classify_all(
                input_context.storage(),
                files,
                &discarded,
                pre_layout.strip_debug,
                pre_layout.script,
                bald_layout_bin_names::OrphanNaming::of(
                    pre_layout.keep_text_section_prefix,
                    pre_layout.script,
                    resolve.symbols.ld_lld,
                )
                .with_shared(resolve.shared)
                .with_relocatable(resolve.relocatable),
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
            if pre_layout.prescan_merges {
                let merge = match merge_pipeline {
                    Some(pipeline) => bald_layout_bin_merge_dedup::prescan_merge_pipelined(
                        input_context.storage(),
                        input_context.cache_recorder(),
                        files,
                        &pre,
                        file_indices,
                        pipeline,
                    )?,
                    _ => bald_layout_bin_merge_dedup::prescan_merge(
                        input_context.storage(),
                        input_context.cache_recorder(),
                        files,
                        &pre,
                    )?,
                };
                Ok(Some(bald_layout_bin_types::PreLayout::Pre(Box::new(
                    bald_layout_bin_types::PreLayoutPrescan { class: pre, merge },
                ))))
            } else {
                let merge =
                    merge_pipeline.map(|scans| bald_layout_bin_core::MergePreparation::Pipeline {
                        loaded_indices: file_indices,
                        scans,
                    });
                Ok(Some(bald_layout_bin_types::PreLayout::Core(Box::new(
                    bald_layout_bin_core::bin_core(
                        input_context.storage(),
                        input_context.cache_recorder(),
                        files,
                        &discarded,
                        bin_options,
                        &empty_deletions,
                        Some(pre),
                        merge,
                    )?,
                ))))
            }
        },
    );
    let resolve_arm = resolve_arm?;
    let pre_core = pre_core?;
    let before_gc = gc.print_collected_sections.then(|| discarded.clone());
    // What a script expression or a --defsym alias reads stays, as in lld: its value comes from the section that defines it.
    let script_refs = gc.script.map(Sections::symbol_refs).unwrap_or_default();
    let with_roots: Vec<bald_script_name::Name>;
    let undefined = if script_refs.is_empty() && resolve.defsym_aliases.is_empty() {
        undefined
    } else {
        with_roots = undefined
            .iter()
            .map(|name| name.as_bytes())
            .chain(script_refs)
            .chain(
                resolve
                    .defsym_aliases
                    .iter()
                    .map(|(_, target)| target.as_bytes()),
            )
            .map(Into::into)
            .collect();
        &with_roots
    };
    let (mut resolution, merge_roots) = match resolve_arm {
        ResolveArm::GcOverlapped { resolution, early } => {
            timer.phase("resolve");
            let dynamic_globals = gc_dynamic_globals(gc, dsos, &resolution);
            let merge_roots = bald_gc_mark::gc_finish(
                early,
                gc_inputs(
                    gc,
                    files,
                    &resolution,
                    &mut discarded,
                    undefined,
                    &dynamic_globals,
                ),
            );
            let mut resolution = *resolution;
            resolution.dso_name_globals = dynamic_globals;
            (resolution, merge_roots)
        }
        ResolveArm::GcAfterResolve(mid, gc_pre) => {
            let mut resolution = finish(mid)?;
            timer.phase("resolve");
            let dynamic_globals = gc_dynamic_globals(gc, dsos, &resolution);
            let merge_roots = bald_gc_mark::collect_after_resolve(
                input_context.storage(),
                gc_pre,
                gc_inputs(
                    gc,
                    files,
                    &resolution,
                    &mut discarded,
                    undefined,
                    &dynamic_globals,
                ),
            );
            resolution.dso_name_globals = dynamic_globals;
            (resolution, merge_roots)
        }
        ResolveArm::WithoutGc(mid) => {
            let resolution = finish(mid)?;
            timer.phase("resolve");
            (resolution, None)
        }
    };
    if gc.enabled {
        bald_gc_start_stop::unbracket_collected(
            files,
            &discarded,
            &mut resolution,
            resolve.symbols.ld_lld && resolve.shared && !resolve.relocatable,
            resolve.no_undefined,
            resolve.unresolved,
        );
    }
    if let Some(script) = resolve.script {
        bald_gc_start_stop::unbracket_script(
            files,
            &discarded,
            &mut resolution,
            script,
            resolve.symbols.ld_lld && resolve.shared && !resolve.relocatable,
            resolve.no_undefined,
            resolve.unresolved,
        );
    }
    if gc.enabled && resolution.has_common {
        bald_elf_common_policy::collect(
            files,
            &discarded,
            &mut resolution,
            bald_elf_common_policy::Roots {
                entry: gc.entry,
                undefined,
                header_roots: gc.roots,
                keep_exported: gc.keep_exported,
                dynamic_list: gc.dynamic_list,
                script: gc.script,
                version_script: gc.version_script,
            },
        )?;
    }
    if resolve.allocate_common {
        bald_elf_section_edits::discard_common(
            diagnostics,
            resolve.script,
            files,
            &discarded,
            &mut resolution,
        )?;
    }
    bald_elf_section_edits::check_script_discarded_references(
        (diagnostics, resolve.symbols.ld_lld, resolve.relocatable),
        resolve.undef_action == UndefAction::ReportOnly,
        resolve.shared && !resolve.no_undefined,
        (!resolve.relocatable || !resolve.symbols.ld_lld).then_some(resolve.script),
        files,
        &discarded,
        &mut resolution,
    )?;
    resolve_run::diagnose_live_undefined(
        diagnostics,
        &mut resolution,
        resolve_run::UndefinedDiagnosticInputs {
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
        },
    )?;
    if let Some(before) = before_gc {
        let file = gc
            .collected_sections_file
            .map(std::fs::File::create)
            .transpose()?;
        let mut writer: Box<dyn std::io::Write> = match file {
            Some(file) => Box::new(std::io::BufWriter::new(file)),
            None => Box::new(std::io::stdout().lock()),
        };
        report_collected_sections(files, &before, &discarded, &mut writer)?;
        writer.flush()?;
    }
    if let Some(script) = resolve.script {
        resolution.absolute_assigned =
            bald_elf_absolute_assignments::absolute_assignments(script, files, &resolution);
        resolution.script_symbols = bald_script_symbol_types::script_symbols(
            script,
            files,
            &mut resolution,
            resolve.symbols.ld_lld,
        );
    }
    if resolve.warn_common {
        bald_elf_common_policy::warnings::warn_common(diagnostics, files, &resolution);
    }
    Ok(ResolutionOutput {
        discarded,
        resolution,
        merge_roots,
        pre_core,
    })
}

/// `-z start-stop-gc`: a `__start_`/`__stop_` whose sections were all
/// collected names nothing, as in GNU ld: undefined, so a strong reference
/// is an error and a weak one is zero.
fn decide_constraints(sections: &Sections, files: &[FileRef<'_>], options: ResolveOptions<'_>) {
    if !sections
        .commands()
        .iter()
        .any(|c| matches!(c, Command::Output(os) if os.only_if_write.is_some()))
    {
        return;
    }
    let mut met: Vec<(bool, Vec<u32>)> = files
        .par_iter()
        .flat_map_iter(|file| {
            file.sections.iter().filter_map(move |shdr| {
                sections
                    .constrained_matches(
                        file.origin.source(file.name),
                        file.section_name(shdr),
                        shdr.sh_flags,
                    )
                    .map(|met| (shdr.sh_flags & bald_elf_types::SHF_WRITE != 0, met))
            })
        })
        .collect();
    met.extend(bald_layout_common_storage::constrained_inputs(
        sections, files,
    ));
    met.extend(bald_layout_bin_names::synthetic_constraints(
        sections,
        options.synthetic,
        options.relocatable,
    ));
    sections.decide_constraints(&met);
}

/// The names a script's expressions read, apart by whether a `PROVIDE`'s
/// expression reads them. `DEFINED()` is not a read.
fn script_reads(sections: &Sections) -> resolve_run::ScriptReads<'_> {
    fn assignment<'a>(a: &'a Assign, reads: &mut resolve_run::ScriptReads<'a>) {
        if a.provide && !a.is_dot() {
            let mut read = Vec::new();
            a.expr.value_refs(&mut read);
            reads.provides.push((a.name.as_bytes(), read));
        } else {
            a.expr.value_refs(&mut reads.always);
        }
    }
    let mut reads = resolve_run::ScriptReads::default();
    for command in sections.commands().iter() {
        match command {
            Command::Assign(a) => assignment(a, &mut reads),
            Command::Assert(e, _) => e.value_refs(&mut reads.always),
            Command::Output(os) => {
                let exprs = [&os.addr, &os.align, &os.subalign, &os.at];
                for e in exprs.into_iter().flatten() {
                    e.value_refs(&mut reads.always);
                }
                for c in &os.body {
                    match c {
                        SecCommand::Assign(a) => assignment(a, &mut reads),
                        SecCommand::Data(d) => d.expr.value_refs(&mut reads.always),
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) => {}
        }
    }
    reads
}

/// The global each name input shared libraries reference or define
/// resolves to: their regular definitions an executable exports, and so
/// keeps. Empty when the link keeps every export anyway or has no shared
/// library. The dynamic export scan later reuses the lookups.
fn gc_dynamic_globals(
    gc: GcOptions<'_>,
    dsos: &[bald_dynamic::SharedObject<'_>],
    resolution: &resolve_types::Resolution<'_>,
) -> Vec<Option<bald_input_types::GlobalId>> {
    if !gc.enabled || gc.keep_exported || dsos.is_empty() {
        return Vec::new();
    }
    bald_dynamic::export_candidate_names(dsos, gc.needed)
        .par_iter()
        .map(|name| resolution.lookup_idx(name))
        .collect()
}

fn gc_inputs<'a, 'link>(
    options: GcOptions<'a>,
    files: &'a [FileRef<'link>],
    resolution: &'a resolve_types::Resolution<'link>,
    discarded: &'a mut [Option<Vec<bool>>],
    undefined: &'a [bald_script_name::Name],
    dynamic_globals: &'a [Option<bald_input_types::GlobalId>],
) -> bald_gc_mark::GcInputs<'a, 'link> {
    bald_gc_mark::GcInputs {
        lld: options.lld,
        files,
        resolution,
        discarded,
        entry: options.entry,
        undefined,
        header_roots: options.roots,
        keep_exported: options.keep_exported,
        dynamic_globals,
        version_script: options.version_script,
        dynamic_list: options.dynamic_list,
        start_stop_gc: options.start_stop_gc,
        script: options.script,
    }
}

fn report_collected_sections(
    files: &[FileRef<'_>],
    before: &[Option<Vec<bool>>],
    after: &[Option<Vec<bool>>],
    writer: &mut dyn std::io::Write,
) -> Result<()> {
    for (file_index, object) in files.iter().enumerate() {
        let Some(now) = &after[file_index] else {
            continue;
        };
        let was = before[file_index].as_deref().unwrap_or(&[]);
        for (shndx, section) in object.sections.iter().enumerate() {
            if now.get(shndx) == Some(&true) && was.get(shndx) != Some(&true) {
                writeln!(
                    writer,
                    "bald: removing unused section '{}' in file '{}'",
                    String::from_utf8_lossy(object.section_name(section)),
                    object.name
                )?;
            }
        }
    }
    Ok(())
}
