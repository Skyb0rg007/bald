//! Parallel final ELF symbol resolution.
use anyhow::{Context, Result};
use bald_args_diagnostics::{ResolveError, ResolveErrorKind};
use bald_args_elf::{UndefAction, Unresolved};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_parallel_write::UninitVec;
use bald_resolve_section_names as section_names;
use bald_resolve_shard_state::{JustSymbols, MergedResolution, ShardOut, ShardedGlobalId, UndefinedClassification};
use bald_resolve_shards::ResolveMid;
use bald_resolve_types::{
    Definition, DynamicSource, Global, NSHARDS, PositionalHistory, RANK_UNDEF, Resolution, StrongReference,
    intern_extra, lookup_gidx, visibility_name,
};
use bald_script_gc_roots::ScriptReads;
use rayon::prelude::*;
/// Inputs consumed by the merge-and-classify tail of symbol resolution.
#[derive(Clone, Copy)]
pub struct ResolveInputs<'a, 'link> {
    /// Plain-name version bindings, for folding `foo` into `foo@V`.
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub storage: &'link LinkStorage,
    pub lto_ir: Option<&'a bald_lto_abi::IrFacts>,
    pub has_lto: bool,
    pub excluded_libraries: &'a [String],
    pub excluded_lto: Option<&'a rustc_hash::FxHashSet<Vec<u8>>>,
    pub lazy_definitions: &'a [&'a [u8]],
    pub lazy_default_versions: &'a [&'a [u8]],
    pub files: &'a [FileRef<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub shared: bool,
    pub dynamic: bool,
    pub pic: bool,
    pub relocatable: bool,
    /// Commons get their slots in this link (`-d` under `-r`).
    pub allocate_common: bool,
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub undefined: &'a [bald_script_name::Name],
    pub explicit_undefined: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub no_undefined: bool,
    pub unresolved: Unresolved,
    pub undef_action: UndefAction,
    pub symbols: bald_args_elf::SymbolPolicy,
    /// Borrowed `--just-symbols` addresses and GNU collision policy.
    pub just_symbols: JustSymbols<'a>,
    pub script_layout: Option<&'a bald_script_sections::Sections>,
    pub script_symbols: &'a [(&'a [u8], bool, bool)],
    pub script_reads: &'a ScriptReads<'a>,
    /// `--physical-image-base` defines `__phys_start_X`/`__phys_stop_X`.
    pub phys_start_stop: bool,
    pub allow_multiple_definitions: bool,
    pub noinhibit_exec: bool,
    pub lld_duplicates: bool,
    /// No replacing SECTIONS script: define the standard image bounds.
    pub standard_symbols: bool,
}

/// Script expression reads are references that take up `PROVIDE` definitions.
#[derive(Clone, Copy)]
pub struct UndefinedDiagnosticInputs<'a, 'link> {
    pub gc_sections: bool,
    pub pic: bool,
    pub relocatable: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub discarded: &'a [Option<Vec<bool>>],
    pub files: &'a [FileRef<'link>],
    pub unresolved: Unresolved,
    pub undef_action: UndefAction,
    pub ignore_unresolved: &'a [String],
    /// `--require-defined` names; a forced reference outside this list is a
    /// plain `-u`, which may stay undefined.
    pub require_defined: &'a [String],
    /// A shared library (not `-r`) cannot import an unprovided
    /// `name@VERSION`, so no unresolved-symbols policy waives it.
    pub shared: bool,
    pub no_undefined: bool,
    /// ld.lld's personality: a symbol named only by R_*_NONE is no reference.
    pub ld_lld: bool,
    pub debug: bald_layout_bin_names::DebugOutput,
}
/// Concatenate the shard-local tables and rebase every encoded global index.
fn merge_mid<'link>(mid: ResolveMid<'link>, spare: usize) -> Result<MergedResolution<'link>> {
    let ResolveMid { name_hash_keys, shard_out, mut file_globals, mut errors } = mid;
    // This may conservatively remain true when a later strong definition overrides every COMMON, which is harmless.
    let has_common = shard_out.iter().any(|out| out.saw_common);
    let mut shard_base = [0u32; NSHARDS];
    let mut acc = 0u32;
    for (shard, out) in shard_out.iter().enumerate() {
        shard_base[shard] = acc;
        acc = u32::try_from(out.globals.len())
            .ok()
            .and_then(|len| acc.checked_add(len))
            .context("global-symbol count exceeds u32")?;
    }
    let mut globals = UninitVec::<Global<'link>>::with_spare(acc as usize, spare);
    let globals_out = globals.writer();
    let serial = rayon::current_num_threads() == 1;
    let merge_shard = |(shard, out): (usize, ShardOut<'link>)| {
        let base = shard_base[shard];
        let ShardOut {
            mut map,
            globals: mut shard_globals,
            errors,
            saw_common: _,
            positional_history,
            undefined,
            tls_candidates,
        } = out;
        // SAFETY: this shard owns [base, base + len), every Global is moved exactly once, and the source is forgotten before drop.
        unsafe {
            globals_out.copy_from_nonoverlapping(base as usize, shard_globals.as_ptr(), shard_globals.len());
            shard_globals.set_len(0);
        }
        for entry in map.iter_mut() {
            entry.rebase(base);
        }
        let positional_history: Vec<PositionalHistory> =
            positional_history.into_iter().map(|history| history.rebase(base)).collect();
        let rebase = |locals: Vec<u32>| -> Vec<GlobalId> {
            (locals.into_iter()).map(|local| GlobalId::from_usize_unchecked((base + local) as usize)).collect()
        };
        let undefined = rebase(undefined);
        let tls_candidates = rebase(tls_candidates);
        (map, errors, positional_history, undefined, tls_candidates)
    };
    let merged_shards: Vec<_> = if serial {
        shard_out.into_iter().enumerate().map(merge_shard).collect()
    } else {
        shard_out.into_par_iter().enumerate().map(merge_shard).collect()
    };
    let mut positional_history = Vec::new();
    let mut undefined = Vec::new();
    let mut tls_candidates = Vec::new();
    let shards = merged_shards
        .into_iter()
        .map(|(map, shard_errors, history, shard_undefined, shard_tls)| {
            errors.extend(shard_errors);
            positional_history.extend(history);
            undefined.extend(shard_undefined);
            tls_candidates.extend(shard_tls);
            map
        })
        .collect();
    // SAFETY: shard prefix sums partition [0, acc), each shard moved its full local vector into its assigned range, and all workers have joined.
    let globals = unsafe { globals.assume_init() };
    let rebase_file = |symbols: &mut &'link mut [ShardedGlobalId]| {
        for value in symbols.iter_mut() {
            value.rebase_in_place(&shard_base);
        }
    };
    if serial {
        file_globals.iter_mut().for_each(rebase_file);
    } else {
        file_globals.par_iter_mut().for_each(rebase_file);
    }
    let file_globals = file_globals.into_iter().map(bytemuck::cast_slice_mut).collect();
    Ok(MergedResolution {
        name_hash_keys,
        globals,
        file_globals,
        shards,
        errors,
        positional_history,
        has_common,
        undefined,
        tls_candidates,
    })
}
/// Confirm unresolved candidates are actually relocation-referenced, then
/// apply the requested ignore/warn/report/fail policy.
fn diagnose_undefined<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    candidates: Vec<(GlobalId, Option<StrongReference>, u8)>,
    globals: &[Global<'link>],
    file_globals: &[&'link mut [GlobalId]],
    inputs: UndefinedDiagnosticInputs<'_, 'link>,
    strong_dynamic_references: &mut Vec<GlobalId>,
    errors: &mut Vec<bald_args_diagnostics::ResolveError>,
) {
    if candidates.is_empty() {
        return;
    }
    // Only candidate globals matter. Mark them, then find their live and discarded
    // references with one parallel pass over each file's relocations.
    // 2 marks a weak definition lost with a discarded COMDAT copy: only
    // references through the losing file's own definition count.
    let mut candidate = vec![0u8; globals.len()];
    for &(index, reference, _) in &candidates {
        let global = &globals[index.index()];
        candidate[index.index()] =
            if reference.is_none() && global.lost_copy == bald_resolve_types::LostCopy::Weak { 2 } else { 1 };
    }
    let (referenced, discarded_references, locations) =
        bald_undefined_references::collect(bald_undefined_references::Inputs {
            files: inputs.files,
            file_globals,
            globals,
            discarded: inputs.discarded,
            candidate: &candidate,
            script: inputs.script,
            ld_lld: inputs.ld_lld,
            need_dead: candidates.iter().any(|&(_, _, visibility)| visibility != 0),
            debug: inputs.debug,
        });
    let mut warnings = Vec::new();
    let mut reports = Vec::new();
    let mut gnu_pending = Vec::new();
    let lines = bald_undefined_references::lines::LineCache::default();
    for (index, reference, visibility) in candidates {
        let global = &globals[index.index()];
        // A --defsym alias may have defined this name after classification.
        if global.rank != RANK_UNDEF {
            continue;
        }
        let Some(reference) = reference else {
            if let Some(&file) = referenced.get(&index) {
                errors.push(ResolveError::other(format!(
                    "undefined symbol: {}\n>>> referenced by {}",
                    diagnostics.symbol(global.name()),
                    inputs.files[file].name
                )));
            }
            continue;
        };
        // A plain -u only roots extraction and collection; ld and mold leave
        // an unsatisfied one undefined without complaint. A live reference
        // from an object is still one, as in ld and lld.
        let reference = match (reference, referenced.get(&index)) {
            (StrongReference::Forced, _)
                if inputs.require_defined.iter().any(|name| name.as_bytes() == global.name()) =>
            {
                reference
            }
            (StrongReference::Forced, Some(&file)) => StrongReference::File(FileId::from_usize_unchecked(file)),
            (StrongReference::Forced, None) => continue,
            (reference, _) => reference,
        };
        if matches!(reference, StrongReference::File(_))
            && !referenced.contains_key(&index)
            && (visibility == 0 || inputs.ld_lld || inputs.gc_sections || discarded_references.contains(&index))
        {
            strong_dynamic_references.extend(matches!(global.def, Definition::WeakUndef).then_some(index));
            continue;
        }
        if visibility != 0 {
            // lld: "undefined hidden symbol: p" and who refers to it; GNU ld:
            // "hidden symbol `p' isn't defined".
            let (kind, name) = (visibility_name(visibility), diagnostics.symbol(global.name()));
            let text = if !inputs.ld_lld {
                format!("{kind} symbol `{name}' isn't defined")
            } else if let StrongReference::File(file) = reference {
                format!("undefined {kind} symbol: {name}\n>>> referenced by {}", inputs.files[file.index()].name)
            } else {
                format!("undefined {kind} symbol: {name}")
            };
            if inputs.ld_lld && inputs.undef_action == UndefAction::ReportOnly {
                warnings.push(text);
            } else {
                errors.push(ResolveError::other(text));
            }
            continue;
        }
        let referenced_by = match reference {
            StrongReference::Forced => "--require-defined",
            StrongReference::Expression => "linker script expression",
            StrongReference::File(file) => inputs.files[file.index()].name,
        };
        // Like ld and lld: a shared library has no version requirement to record an
        // unprovided `name@VERSION` against, and GNU ld's `required symbol not defined`
        // is an error, whatever the policy; only a Forced reference left here is one.
        let unwaivable = matches!(reference, StrongReference::Forced)
            || (inputs.shared && bald_byte_search::find(b'@', global.name()).is_some());
        let ignored = match inputs.unresolved {
            Unresolved::IgnoreAll => true,
            Unresolved::IgnoreInObjectFiles => {
                matches!(reference, StrongReference::File(_))
            }
            Unresolved::Default | Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs => false,
        } || inputs.ignore_unresolved.iter().any(|name| name.as_bytes() == global.name());
        if ignored && !unwaivable {
            continue;
        }
        let text = match (inputs.ld_lld, reference, locations.get(&index)) {
            (true, StrongReference::File(_), Some(sites)) => format!(
                "undefined symbol: {}{}",
                diagnostics.symbol(global.name()),
                bald_undefined_references::lld_references(inputs.files, (sites, &lines), |name| {
                    diagnostics.symbol(name).into()
                })
            ),
            (false, StrongReference::File(_), Some(sites)) => {
                let bucket = match inputs.undef_action {
                    _ if unwaivable => 0,
                    UndefAction::Fail => 0,
                    UndefAction::Warn => 1,
                    UndefAction::ReportOnly => 2,
                };
                // Every reference GNU ld prints, the sixth saying more follow.
                gnu_pending.extend(sites.sites.iter().enumerate().map(|(n, &site)| (site, n, index, bucket)));
                continue;
            }
            _ => {
                format!("undefined symbol: {}\n>>> referenced by {}", diagnostics.symbol(global.name()), referenced_by)
            }
        };
        match inputs.undef_action {
            _ if unwaivable => errors.push(ResolveError::other(text)),
            UndefAction::Fail => errors.push(ResolveError::other(text)),
            UndefAction::Warn => warnings.push(text),
            UndefAction::ReportOnly => reports.push(text),
        }
    }
    warnings.sort();
    reports.sort();
    // GNU ld reports in reference order, with an `in function` line only
    // when the function changes from the last reference it reported.
    gnu_pending.sort_unstable_by_key(|&(site, ordinal, ..)| (site, ordinal));
    let mut last = None;
    for (site, ordinal, index, bucket) in gnu_pending {
        let symbol = |name: &[u8]| diagnostics.symbol(name).into_owned();
        let name = symbol(globals[index.index()].name());
        let line = (site, ordinal);
        let text = bald_undefined_references::gnu_reference(
            (inputs.files, &lines),
            line,
            (&name, bucket == 1),
            symbol,
            &mut last,
        );
        match bucket {
            0 => errors.push(ResolveError::other(text)),
            1 => warnings.push(text),
            _ => reports.push(text),
        }
    }
    for text in warnings {
        diagnostics.warn(format_args!("{text}"));
    }
    for text in reports {
        if inputs.ld_lld {
            diagnostics.warn(format_args!("{text}"));
            continue;
        }
        // GNU ld reports it as it would an error, and writes the output.
        diagnostics.recovered_error(format_args!("{text}"));
    }
}
/// Merge shards, rebase file indices, install explicit definitions and classify imports.
pub fn resolve_finish<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    mid: ResolveMid<'link>,
    inputs: ResolveInputs<'_, 'link>,
) -> Result<Resolution<'link>> {
    let ResolveInputs {
        storage,
        lto_ir,
        has_lto,
        excluded_libraries,
        excluded_lto,
        files,
        discarded,
        dsos,
        needed,
        shared,
        dynamic,
        pic,
        relocatable,
        allocate_common,
        defsyms,
        defsym_aliases,
        undefined: undefined_names,
        explicit_undefined,
        no_undefined,
        unresolved,
        undef_action,
        symbols,
        just_symbols,
        script_symbols,
        script_layout,
        script_reads,
        lazy_definitions,
        lazy_default_versions,
        phys_start_stop,
        version_script,
        wrap,
        allow_multiple_definitions,
        noinhibit_exec,
        lld_duplicates,
        standard_symbols,
    } = inputs;
    let version_nodes = version_script
        .filter(|_| dynamic && !relocatable && !symbols.ld_lld)
        .map_or(&[][..], |script| script.nodes.as_slice());
    let gnu_bounds = !relocatable
        && !shared
        && !symbols.ld_lld
        && (standard_symbols || script_layout.is_some_and(|script| script.default_overrides(b"_end")));
    let executable_start = standard_symbols
        && !relocatable
        && !shared
        && !symbols.ld_lld
        && dsos.iter().any(|dso| dso.refs.iter().any(|r| r.name == b"__executable_start"));
    let dynamic_spare = if standard_symbols && !relocatable && !dsos.is_empty() {
        bald_resolve_types::STANDARD_LINKER_SYMBOLS
            .iter()
            .filter(|&&name| mid.lookup_def(name).is_none() && dsos.iter().any(|dso| dso.defs.contains_key(name)))
            .count()
    } else {
        0
    };
    // Bound pending insertions before filling the final global table.
    let spare = [
        usize::from(executable_start),
        defsyms.len(),
        just_symbols.0.len(),
        script_symbols.len(),
        script_reads.provides.len(),
        undefined_names.len(),
        defsym_aliases.len(),
        if gnu_bounds { 3 } else { 0 },
        version_nodes.iter().filter(|node| node.name.is_some()).count(),
    ]
    .into_iter()
    .fold(dynamic_spare, usize::saturating_add);
    let MergedResolution {
        name_hash_keys,
        mut globals,
        mut file_globals,
        mut shards,
        mut errors,
        mut positional_history,
        has_common,
        mut undefined,
        mut tls_candidates,
    } = merge_mid(mid, spare)?;
    let merged_len = globals.len();
    if lld_duplicates && !wrap.is_empty() {
        bald_resolve_wrap_metadata::apply(files, wrap, &file_globals, &mut shards, name_hash_keys, &mut globals);
    }
    let default_bounds = gnu_bounds.then(|| {
        bald_resolve_defsym::default_bounds(
            &mut shards,
            &mut globals,
            name_hash_keys,
            files.first().map_or(0, |file| file.e_machine),
        )
    });
    let merged_len = if symbols.ld_lld { merged_len } else { globals.len() };
    if symbols.ld_lld {
        bald_resolve_wrappers::intern(
            storage,
            name_hash_keys,
            &mut shards,
            &mut globals,
            wrap,
            lto_ir.map_or(&[], |ir| ir.strong_wrapped_definitions.as_slice()),
        );
    }
    let literal_roots = undefined_names;
    let real_roots = symbols
        .ld_lld
        .then(|| {
            bald_resolve_wrappers::roots::real(&shards, name_hash_keys, &mut globals, files, undefined_names, wrap)
        })
        .flatten();
    let undefined_names = real_roots.as_deref().unwrap_or(undefined_names);
    // Explicit definitions and versioned input names need version folding.
    let may_version = !defsyms.is_empty()
        || !just_symbols.0.is_empty()
        || script_symbols.iter().any(|(name, ..)| name.contains(&b'@'))
        || files.iter().any(|file| file.versioned_globals)
        || symbols.ld_lld && !lazy_default_versions.is_empty();
    // Sparse guard probes are sufficient only after ordinary input selection.
    // Keep DSO demand and later command/linker definitions conservative.
    let assigned_symbols = std::cell::OnceCell::<rustc_hash::FxHashSet<&[u8]>>::new();
    let refined_reads = script_layout
        .filter(|_| {
            !symbols.ld_lld
                && !script_reads.provides.is_empty()
                && !may_version
                && !has_lto
                && lto_ir.is_none()
                && lazy_definitions.is_empty()
                && lazy_default_versions.is_empty()
                && dsos.is_empty()
                && needed.is_empty()
                && defsyms.is_empty()
                && defsym_aliases.is_empty()
                && just_symbols.0.is_empty()
                && version_nodes.is_empty()
                && wrap.is_empty()
                && !standard_symbols
                && !phys_start_stop
        })
        .and_then(|script| {
            bald_script_gc_roots::without_absent(script, script_reads, &|name| {
                // Reserved families can be synthesized after this table probe.
                !name.starts_with(b"_")
                    && !bald_resolve_types::STANDARD_LINKER_SYMBOLS.contains(&name)
                    && bald_resolve_types::lookup_gidx(&shards, name_hash_keys, name).is_none()
                    && !assigned_symbols
                        .get_or_init(|| {
                            let numeric_cli = bald_script_gc_roots::cli::numeric_names(script);
                            let mut remaining = rustc_hash::FxHashMap::<&[u8], usize>::default();
                            for assignment in script.symbol_assignments() {
                                let name = assignment.name.as_bytes();
                                if numeric_cli.contains(name) {
                                    *remaining.entry(name).or_default() += 1;
                                }
                            }
                            script_symbols
                                .iter()
                                .filter_map(|(name, ..)| {
                                    if let Some(count) = remaining.get_mut(*name)
                                        && *count != 0
                                    {
                                        *count -= 1;
                                        None
                                    } else {
                                        Some(*name)
                                    }
                                })
                                .collect()
                        })
                        .contains(name)
            })
        });
    let script_reads = refined_reads.as_ref().unwrap_or(script_reads);
    let injected = bald_resolve_defsym::explicit::inject(
        &mut shards,
        &mut globals,
        name_hash_keys,
        bald_resolve_defsym::explicit::Inputs {
            duplicate_warnings: noinhibit_exec.then_some(diagnostics),
            lld: symbols.ld_lld,
            aliases: defsym_aliases,
            dsos,
            needed,
            storage,
            defsyms,
            just_symbols,
            files,
            script_symbols,
            script: (!symbols.ld_lld).then_some(script_layout).flatten(),
            script_reads,
            lazy_definitions,
            undefined: undefined_names,
            version_nodes,
        },
        &mut errors,
        &mut tls_candidates,
    );
    // Aliases demand their targets, including linker-created bounds.
    storage.with_arena(|arena| {
        for (_, target) in defsym_aliases {
            let target = arena.aligned_copy(target.as_bytes());
            intern_extra(&mut shards, &mut globals, name_hash_keys, target);
        }
    });
    // GNU's default script PROVIDEs this even when only a DSO references it.
    if executable_start {
        intern_extra(&mut shards, &mut globals, name_hash_keys, b"__executable_start");
    }
    // Define DSO-provided standard bounds and DSO-referenced section markers.
    if !relocatable {
        let standard = (bald_resolve_types::STANDARD_LINKER_SYMBOLS.iter()).filter(|&&name| {
            standard_symbols
                && lookup_gidx(&shards, name_hash_keys, name).is_none()
                && dsos.iter().any(|dso| dso.defs.contains_key(name))
        });
        let dso_names = bald_dynamic::export_candidate_names(dsos, needed);
        let markers = section_names::dso_markers(files, dso_names.into_iter());
        for name in standard.copied().chain(markers).collect::<Vec<_>>() {
            storage.with_arena(|arena| {
                intern_extra(&mut shards, &mut globals, name_hash_keys, arena.aligned_copy(name));
            });
        }
    }
    for dso in dsos.iter().filter(|dso| dso.has_variant_cc) {
        let definitions = dso.defs.iter().filter_map(|(&name, symbol)| symbol.variant_cc().then_some(name));
        let references = dso.refs.iter().filter_map(|symbol| symbol.variant_cc.then_some(symbol.name));
        for name in definitions.chain(references) {
            if let Some(global) = lookup_gidx(&shards, name_hash_keys, name) {
                globals[global.index()].variant_cc = true;
            }
        }
    }

    undefined.extend((merged_len..globals.len()).map(GlobalId::from_usize_unchecked));
    // `-r` preserves spellings for the final link, as GNU ld does.
    let dynamic_defaults = if may_version && !relocatable {
        bald_resolve_symver::fold_versions(
            &mut globals,
            &mut file_globals,
            bald_resolve_symver::SymverInputs {
                storage,
                lazy_definitions: lazy_default_versions,
                excluded_libraries,
                excluded_lto,
                dsos,
                needed,
                duplicate_warnings: noinhibit_exec.then_some(diagnostics),
                files,
                shards: &mut shards,
                name_hash_keys,
                version_script,
                allow_multiple_definitions,
                lld_duplicates,
                defsym_aliases,
                defsyms,
                tls_candidates: &mut tls_candidates,
                positional_history: &mut positional_history,
            },
            &mut errors,
        )
    } else {
        bald_resolve_symver::dynamic_defaults::Pending::default()
    };
    // Elect definitions and diagnose versioned duplicates with their input
    // binding before transferring __real_ reference binding to the result.
    if symbols.ld_lld && !wrap.is_empty() {
        bald_resolve_wrap_metadata::transfer(
            files,
            dsos.iter().flat_map(|dso| &dso.refs).map(|r| (r.name, r.kind == bald_dynamic::DsoRefKind::Strong)),
            wrap,
            literal_roots.iter().map(|name| name.as_bytes()),
            &shards,
            name_hash_keys,
            &mut globals,
        );
    }
    // Explicit LLD aliases retain input visibility, not the automatic anchor's
    // provisional hidden visibility assigned during undefined classification.
    let header_alias_visibility = (symbols.ld_lld
        && defsym_aliases.iter().any(|(name, _)| name.as_bytes() == b"__ehdr_start"))
    .then(|| lookup_gidx(&shards, name_hash_keys, b"__ehdr_start"))
    .flatten()
    .map(|index| (index, globals[index.index()].visibility));
    let UndefinedClassification {
        mut start_stop_defined,
        mut strong_dynamic_references,
        start_stop_renamed,
        tls_candidates: dynamic_tls_candidates,
    } = bald_resolve_bind_undefined::classify::<true>(
        &mut globals,
        &undefined,
        bald_resolve_bind_undefined::Inputs {
            script_layout,
            script_symbols,
            explicit_undefined: &|name| explicit_undefined.iter().any(|root| root.as_bytes() == name),
            files,
            discarded,
            dsos,
            shared,
            dynamic,
            pic,
            relocatable,
            no_undefined,
            unresolved,
            undef_action,
            symbols,
            phys_start_stop,
            standard_symbols,
        },
    );
    if let Some((index, visibility)) = header_alias_visibility {
        globals[index.index()].visibility = visibility;
    }
    let (mut linker_aliases, alias_globals) = bald_resolve_defsym::resolve_defsym_aliases(
        storage,
        name_hash_keys,
        bald_resolve_defsym::DefsymAliases {
            aliases: defsym_aliases,
            relocatable,
            allocate_common,
            inherit_visibility: !symbols.ld_lld,
        },
        &mut shards,
        &mut globals,
        &mut start_stop_defined,
        &mut errors,
    );
    if let Some(bounds) = default_bounds {
        bounds.restore(&mut globals, &mut linker_aliases);
    }
    tls_candidates.extend(dynamic_tls_candidates);
    dynamic_defaults.apply(bald_resolve_symver::dynamic_defaults::BoundInputs {
        globals: &mut globals,
        file_globals: &mut file_globals,
        files,
        dsos,
        shards: &mut shards,
        name_hash_keys,
        tls_candidates: &mut tls_candidates,
        dynamic_references: &mut strong_dynamic_references,
    });
    if !tls_candidates.is_empty() {
        bald_resolve_tls::diagnose_tls_mismatches(
            (files, dsos),
            &globals,
            &file_globals,
            &tls_candidates,
            (symbols.ld_lld, lto_ir.map_or(&[], |ir| ir.plugin_definitions.as_slice())),
            diagnostics,
            &mut errors,
        );
    }
    if !errors.is_empty() {
        // Shards resolve in parallel, so duplicate-symbol diagnostics can be
        // produced in any order; sort for a stable, reproducible message.
        errors.sort();
        if noinhibit_exec {
            errors.retain(|error| {
                if error.kind == ResolveErrorKind::Duplicate
                    || symbols.ld_lld && error.kind == ResolveErrorKind::TlsMismatch
                {
                    let _ = bald_elf_error_policy::report(
                        Some(diagnostics),
                        symbols.ld_lld,
                        anyhow::anyhow!("{}", error.message),
                    );
                    false
                } else {
                    true
                }
            });
        }
        if !errors.is_empty() {
            return Err(bald_error::resolution(
                diagnostics.apply_error_limit(errors.into_iter().map(|error| error.message).collect()).join("\n"),
            ));
        }
    }

    Ok(Resolution {
        lld_symbol_ranks: Vec::new(),
        original_script_defs: injected.originals,
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: None,
        gc_parents: None,
        active_script_provides: injected.provides,
        inherited_version_nodes: None,
        rejected_symbols: bald_resolve_types::RejectedSymbols::default(),
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        name_hash_keys,
        file_globals,
        shards,
        start_stop_defined,
        start_stop_renamed,
        linker_aliases,
        defsym_aliases: alias_globals,
        has_common,
        undefined_tail: globals.len(),
        undefined,
        positional_history,
        strong_dynamic_references,
        absolute_assigned: Vec::new(),
        fixed_assigned: Vec::new(),
        moving_absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        globals,
    })
}

/// Diagnose references only after COMDAT selection and section garbage collection.
pub fn diagnose_live_undefined<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    resolution: &mut Resolution<'link>,
    inputs: UndefinedDiagnosticInputs<'_, 'link>,
) -> Result<()> {
    let indices = (resolution.undefined.iter().map(|global| global.index()))
        .chain(resolution.undefined_tail..resolution.globals.len());
    let warn = inputs.shared && inputs.undef_action != UndefAction::Fail;
    let refused = [Unresolved::ReportAll, Unresolved::IgnoreInSharedLibs].contains(&inputs.unresolved);
    let warn = warn && (inputs.no_undefined || refused);
    let candidates = indices
        .filter_map(|index| {
            let global = &resolution.globals[index];
            if inputs.relocatable && resolution.start_stop_defined.contains(&GlobalId::from_usize_unchecked(index)) {
                return None;
            }
            if global.lost_copy == bald_resolve_types::LostCopy::Weak
                && (inputs.ld_lld || global.strong_ref().is_none())
            {
                return None;
            }
            // A shared link leaves a missing name to the loader, but not a
            // `--require-defined` one.
            let import = matches!(global.def,
                Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED);
            // A required import, or one kept as its refusal is only a warning, is reported.
            let reported_import = import
                && ((warn && global.strong_ref().is_some())
                    || (matches!(global.strong_ref(), Some(StrongReference::Forced))
                        && (inputs.require_defined.iter()).any(|n| n.as_bytes() == global.name())));
            if global.rank != RANK_UNDEF || !(matches!(global.def, Definition::WeakUndef) || reported_import) {
                return None;
            }
            // GNU non-PIE executables may resolve an unprovided weak version to zero.
            // Other output personalities require a version provider.
            let reference = match global.strong_ref() {
                Some(reference) => Some(reference),
                None if bald_byte_search::find(b'@', global.name()).is_some()
                    && (inputs.ld_lld || inputs.pic || inputs.shared) =>
                {
                    None
                }
                // Only the lost copy's own references: the relocation scan
                // counts just those made through a defined symbol.
                None if !inputs.ld_lld && global.lost_copy == bald_resolve_types::LostCopy::Weak => None,
                None => return None,
            };
            Some((GlobalId::from_usize_unchecked(index), reference, global.visibility))
        })
        .collect();
    let mut errors = Vec::new();
    let inputs_ld_lld = inputs.ld_lld;
    diagnose_undefined(
        diagnostics,
        candidates,
        &resolution.globals,
        &resolution.file_globals,
        inputs,
        &mut resolution.strong_dynamic_references,
        &mut errors,
    );
    if !errors.is_empty() {
        // GNU's are already in reference order.
        if inputs_ld_lld {
            errors.sort();
        }
        // lld parts multi-line messages with a blank line.
        return Err(bald_error::resolution(
            diagnostics
                .apply_error_limit(errors.into_iter().map(|error| error.message).collect())
                .join(if inputs_ld_lld { "\n\n" } else { "\n" }),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
