use crate::Options;
use anyhow::{Context, Result};
use hashbrown::{HashMap, HashSet};
use std::collections::BTreeMap;

// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
use crate::definitions::Definitions;

use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_inputs::inputs::PARSE_MIN_BYTES;
use bald_wasm_select::select::definitions;
use bald_wasm_select::select::record_definition;
use bald_wasm_select::select::select_comdats;
pub struct ResolvedInputs<'ctx, 'a> {
    pub archive_pool: Option<ArchivePool>,
    pub diagnostics: &'ctx bald_args_diagnostics::Diagnostics,
    pub environment: bald_env::WorkerConfig,
    pub extraction_rows: Vec<(String, String, String)>,
    pub input_names: Vec<std::borrow::Cow<'ctx, str>>,
    pub lazy: Vec<bald_wasm_archive::archive::Lazy<'a>>,
    pub lto: bald_wasm_lto::lto::Lto<'a>,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub opts: &'ctx Options,
    pub shared_definitions: hashbrown::HashMap<String, usize>,
    pub storage: &'a bald_input_storage::LinkStorage,
    pub stubs: hashbrown::HashMap<String, Vec<String>>,
    pub timer: &'ctx mut bald_timing::Timer,
}
pub struct Resolved<'a> {
    pub stubs: HashMap<String, Vec<String>>,
    pub active: Vec<bool>,
    pub archive_pool: Option<ArchivePool>,
    pub defs: Definitions<'a>,
    pub duplicate_warnings: Vec<String>,
    pub extraction_rows: Vec<(String, String, String)>,
    pub lazy: Vec<bald_wasm_archive::archive::Lazy<'a>>,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub roots: Vec<String>,
    pub shared_definitions: hashbrown::HashMap<String, usize>,
    pub variants: BTreeMap<String, bald_wasm_variants::variants::Resolution>,
}

pub fn run<'ctx, 'a>(input: ResolvedInputs<'ctx, 'a>) -> Result<Option<Resolved<'a>>> {
    let ResolvedInputs {
        archive_pool,
        diagnostics,
        environment,
        mut extraction_rows,
        input_names,
        mut lazy,
        mut lto,
        mut objects,
        opts,
        shared_definitions,
        storage,
        mut stubs,
        timer,
    } = input;
    let mut active = vec![true; objects.len()];
    let mut names = crate::names::Names::default();
    // Native provider metadata already supplies a checked upper bound. Avoid
    // growing and copying both interner arrays repeatedly on large archives.
    let provider_names: usize = lazy.iter().map(|member| member.definitions.len()).sum();
    let parallel_names = archive_pool.as_deref().filter(|pool| {
        pool.current_num_threads() > 1
            && provider_names >= 4 * 1024
            // Medium tables repay parallel hashing only when spellings carry
            // enough bytes. Many short archive names keep the serial path.
            && (provider_names >= 32 * 1024
                || lazy.iter().flat_map(|member| &member.definitions)
                    .map(|name| name.len()).sum::<usize>() >= PARSE_MIN_BYTES)
            && lazy.iter().all(|member| member.bitcode_metadata.is_none())
    });
    let mut member_lengths = Vec::with_capacity(lazy.len());
    let member_ids = if let Some(pool) = parallel_names {
        let inputs = lazy
            .iter()
            .flat_map(|member| member.definitions.iter().copied());
        let (built, ids) = crate::names::Names::parallel_inputs(inputs, provider_names, pool);
        names = built;
        member_lengths.extend(lazy.iter().map(|member| member.definitions.len()));
        ids
    } else {
        if provider_names >= 4 * 1024 {
            names.reserve(provider_names);
        }
        let mut ids = Vec::with_capacity(provider_names);
        for member in &lazy {
            let start = ids.len();
            if member.bitcode_metadata.is_none() {
                ids.extend(
                    member
                        .definitions
                        .iter()
                        .map(|&name| names.intern_input(name)),
                );
            } else {
                ids.extend(member.definitions().map(|name| names.intern(name)));
            }
            member_lengths.push(ids.len() - start);
        }
        ids
    };
    // The interner already returned IDs in member/input order. Keep that
    // allocation and lend each member its slice instead of copying every ID
    // into a separate allocation before constructing the extraction index.
    let mut remaining = member_ids.as_slice();
    let member_definitions: Vec<_> = member_lengths
        .into_iter()
        .map(|len| {
            let (member, rest) = remaining.split_at(len);
            remaining = rest;
            member
        })
        .collect();
    debug_assert!(remaining.is_empty());
    // Native interning proves global uniqueness when every provider received
    // a distinct ID. Reuse that fact instead of recounting every definition.
    let mut extraction = if provider_names == names.symbol_count()
        && lazy.iter().all(|member| member.bitcode_metadata.is_none())
    {
        bald_archive_providers::IdMemberOrder::new_unique(
            names.symbol_count(),
            &member_definitions,
        )?
    } else {
        bald_archive_providers::IdMemberOrder::new(names.symbol_count(), &member_definitions)?
    };
    // Original input order is immutable across generated-object replacement.
    // Native/COMDAT winners are not: those must still be rebuilt on retirement.
    let input_order: hashbrown::HashMap<String, usize> =
        if lto.dirty || lazy.iter().any(|m| bald_llvm_lto::is_bitcode(m.bytes)) {
            let mut order = hashbrown::HashMap::new();
            for (index, name) in input_names.iter().enumerate() {
                order.entry(name.to_string()).or_insert(index);
            }
            order
        } else {
            hashbrown::HashMap::new()
        };
    timer.phase("wasm-inputs");
    let mut roots = opts.exports.clone();
    if let Some(entry) = &opts.entry {
        roots.push(entry.clone());
    }
    // Conditional exports select lazy definitions just like -u, but absent
    // symbols must not become required exports (or activate unrelated stubs).
    let optional_roots: Vec<_> = opts
        .export_if_defined
        .iter()
        .map(|name| names.intern(name))
        .filter(|id| extraction.first_unselected_provider(id).is_some())
        .collect();
    // Appending an archive member cannot displace an earlier COMDAT. Track
    // symbol presence for extraction incrementally; full resolution (including
    // duplicate and signature diagnostics) still runs at closure and before LTO.
    let mut processed = 0;
    let mut comdats = HashSet::new();
    let mut native = bald_archive_extract::IdState::new(0)?;
    let mut preinterned_object = None;
    let mut preinterned_member = None;
    let mut retained_definitions = (!opts.relocatable
        && opts.wrap.is_empty()
        && lto.input_count() == 0
        && lazy.iter().all(|member| member.bitcode_metadata.is_none()))
    .then(|| Vec::with_capacity(names.symbol_count()));
    let mut referenced = Vec::new();
    // Before code generation, unwrapped definitions only accumulate until closure.
    // Preserve the unresolved frontier instead of rebuilding it from every
    // historical reference after each single-member archive extraction. LTO
    // retirement and wrapping keep their full recomputation policy.
    let mut incremental_needed = opts.wrap.is_empty();
    let mut needed = HashSet::new();
    let mut referenced_cursor = 0;
    let mut roots_cursor = 0;
    let mut runtime_needed = HashSet::new();
    let mut runtime_preselected = false;
    let mut runtime_candidates = Vec::new();
    let mut runtime_hint_cursor = 0;
    if incremental_needed {
        needed.extend(opts.undefined.iter().map(|n| names.intern(n)));
        needed.extend(optional_roots.iter().copied());
    }
    // Native, unwrapped extraction only accumulates references/definitions.
    // Parse a bounded batch from its current frontier on the existing pool,
    // but keep selection, diagnostics and reports in their serial order.
    let parse_pool = archive_pool.as_ref().filter(|pool| {
        pool.current_num_threads() > 1
            && opts.wrap.is_empty()
            && lto.input_count() == 0
            && lazy.iter().all(|m| !bald_llvm_lto::is_bitcode(m.bytes))
            // If even a batch of the largest member cannot meet the byte
            // threshold, do not repeatedly collect and sort a tiny frontier.
            && lazy
                .iter()
                .map(|m| m.bytes.len())
                .max()
                .unwrap_or(0)
                .saturating_mul(pool.current_num_threads().saturating_mul(2))
                >= PARSE_MIN_BYTES
    });
    let mut parsed_members = crate::archive::pending::Pending::new(
        parse_pool.map_or(0, |pool| pool.current_num_threads().saturating_mul(2)),
    );
    let mut frontier_seen = Vec::new();

    let resolved = crate::archive::pending::scoped(parse_pool.map(|pool| &**pool), |scope| {
        // Keep resolution on the caller while scoped jobs fill ordered slots.
        // Scope completion joins unused speculative work on every return path.
        let resolved = loop {
            select_comdats(
                &mut objects[processed..],
                &active[processed..],
                &mut comdats,
            );
            // Eager-only native links have no extraction fixpoint to compute.
            // Resolve their definitions directly instead of interning every symbol
            // into a second table used solely to discover additional inputs. Stub
            // dependencies and LTO still need the normal closure below.
            if lazy.is_empty() && !lto.dirty && stubs.is_empty() {
                let mut duplicate_warnings = Vec::new();
                let (defs, variants) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut duplicate_warnings,
                    &lto,
                    archive_pool.as_deref(),
                )?;
                break (defs, variants, duplicate_warnings);
            }
            for (i, o) in objects
                .iter()
                .enumerate()
                .skip(processed)
                .filter(|(i, _)| active[*i])
            {
                let preinterned = preinterned_object == Some(i);
                let mut provider_ids = preinterned_member
                    .filter(|_| preinterned)
                    .map(|index: usize| member_definitions[index].iter().copied());
                for (si, s) in o.symbols.iter().enumerate() {
                    if s.undefined() && !s.weak() {
                        let id = names.intern(s.name);
                        if native.reference(id)? {
                            referenced.push(id);
                        }
                    } else if !s.undefined() && !s.local() && s.kind != 3 && !o.discarded(s) {
                        let id = if preinterned {
                            if retained_definitions.is_none() {
                                continue;
                            }
                            provider_ids
                                .as_mut()
                                .unwrap()
                                .next()
                                .expect("validated provider definition")
                        } else {
                            let id = names.intern_input(s.name);
                            native.add_definitions([id])?;
                            id
                        };
                        if let Some(slots) = &mut retained_definitions
                            && record_definition(slots, id, &objects, opts, &lto, (i, si)).is_none()
                        {
                            retained_definitions = None;
                        }
                    }
                }
            }
            processed = objects.len();
            preinterned_object = None;
            preinterned_member = None;
            if incremental_needed {
                needed.extend(referenced[referenced_cursor..].iter().copied());
                referenced_cursor = referenced.len();
                needed.extend(roots[roots_cursor..].iter().map(|n| names.intern(n)));
                roots_cursor = roots.len();
            } else {
                needed.clear();
                needed.extend(referenced.iter().copied());
                needed.extend(roots.iter().chain(&opts.undefined).map(|n| names.intern(n)));
                needed.extend(optional_roots.iter().copied());
            }
            needed.extend(runtime_needed.iter().copied());
            lto.extend_needed(&mut names, &mut needed, !incremental_needed)?;
            if !incremental_needed {
                crate::wrap::needed(opts, &objects, &active, &lto, &mut names, &mut needed);
            }
            if shared_definitions.is_empty() {
                needed.retain(|n| !native.is_defined(*n));
            } else {
                needed.retain(|n| {
                    !native.is_defined(*n) && !shared_definitions.contains_key(names.get(*n))
                });
            }
            // Empty stub tables cannot activate dependencies. Do not rescan the
            // unresolved frontier merely to repeat unsuccessful spelling lookups.
            while !stubs.is_empty() {
                let mut dependencies = Vec::new();
                for name in &needed {
                    if let Some(pending) = stubs.get_mut(names.get(*name)) {
                        // Dependencies become permanent roots below, including
                        // across LTO retirement. Activate each list only once;
                        // retain its key to keep allowing the corresponding import.
                        dependencies.append(pending);
                    }
                }
                let mut changed = false;
                for name in dependencies {
                    if !roots.contains(&name) {
                        roots.push(name.clone());
                    }
                    let id = names.intern(&name);
                    if !native.is_defined(id) {
                        changed |= needed.insert(id);
                    }
                }
                if !changed {
                    break;
                }
            }
            // A speculative member can stop being needed after an earlier member
            // supplies its symbols. Refill for the next selected member instead of
            // letting that unused cached result disable all later parallel parses.
            let selected_member = extraction.select(&needed);
            if let Some(pool) = parse_pool.filter(|pool| {
                parsed_members.available() > 1
                    && selected_member.is_some_and(|index| {
                        !parsed_members.contains_key(&index)
                            || parsed_members.len() <= pool.current_num_threads()
                    })
            }) {
                // Several unresolved names can point to the same member. Reject
                // duplicate IDs before the parsed-result lookup and ordering work.
                frontier_seen.resize(lazy.len(), false);
                frontier_seen.fill(false);
                let mut frontier = Vec::with_capacity((needed.len() + 1).min(lazy.len()));
                for index in needed
                    .iter()
                    .filter_map(|id| extraction.first_unselected_provider(id))
                    .chain(selected_member)
                {
                    if !std::mem::replace(&mut frontier_seen[index], true)
                        && !parsed_members.contains_key(&index)
                    {
                        frontier.push(index);
                    }
                }
                let limit = parsed_members
                    .available()
                    .min(pool.current_num_threads().saturating_mul(2));
                if frontier.len() > limit {
                    frontier.select_nth_unstable(limit);
                    frontier.truncate(limit);
                }
                // Preserve the same earliest member batch and its input ordering.
                frontier.sort_unstable();
                let bytes: usize = frontier.iter().map(|&i| lazy[i].bytes.len()).sum();
                if frontier.len() > 1 && bytes >= PARSE_MIN_BYTES {
                    // Run larger members first within this bounded frontier.
                    // Only serial selection consumes a result or its error.
                    frontier
                        .sort_unstable_by_key(|&index| std::cmp::Reverse(lazy[index].bytes.len()));
                    let scope = scope.expect("parallel archive scope");
                    for i in frontier {
                        let name = lazy[i].name;
                        let bytes = lazy[i].bytes;
                        let inserted = parsed_members.insert(scope, i, move || {
                            crate::parse::parse_for_link(opts, name.to_owned(), bytes)
                        });
                        debug_assert!(inserted, "bounded unique parse job");
                    }
                }
            }
            if let Some(index) = selected_member {
                let member = &mut lazy[index];
                if opts.why_extract.is_some() {
                    let symbol = member
                        .definitions()
                        .find(|n| needed.contains(&names.intern(n)))
                        .unwrap()
                        .to_owned();
                    let reference = objects
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| active[*i])
                        .find(|(_, o)| o.symbols.iter().any(|s| s.undefined() && s.name == symbol))
                        .map(|(_, o)| o.name.clone())
                        .unwrap_or_else(|| "<internal>".into());
                    extraction_rows.push((reference, member.name.to_owned(), symbol));
                }
                if bald_llvm_lto::is_bitcode(member.bytes) {
                    lto.add_metadata(
                        member.name,
                        member.bytes,
                        member
                            .bitcode_metadata
                            .take()
                            .expect("unselected bitcode metadata"),
                        opts,
                    )?;
                } else {
                    // A selected member can introduce an earlier dependency than
                    // another cached member. Consume errors only when selected.
                    let object = parsed_members
                        .remove(&index)
                        .unwrap_or_else(|| {
                            crate::parse::parse_for_link(opts, member.name.to_owned(), member.bytes)
                        })
                        .with_context(|| member.name.to_owned())?;
                    crate::reports::parsed(opts, &object);
                    if object.comdats.is_empty() && opts.wrap.is_empty() {
                        // The provider scan already interned these exact native
                        // definitions. Full parsing has now validated the member;
                        // no COMDAT can discard or change its definition set.
                        native.add_definitions(member_definitions[index].iter().copied())?;
                        preinterned_object = Some(objects.len());
                        preinterned_member = Some(index);
                    }
                    objects.push(object);
                    active.push(true);
                    if !lto.generated.is_empty()
                        && objects
                            .last()
                            .unwrap()
                            .symbols
                            .iter()
                            // A new native reference/definition can change the
                            // visibility or winner of an IR definition. Merely
                            // satisfying an IR declaration does not invalidate
                            // the generated code.
                            .any(|s| !s.local() && lto.has_definition(s.name))
                    {
                        lto.dirty = true;
                    }
                }
            } else if lto.dirty {
                if !runtime_preselected {
                    runtime_preselected = true;
                    // Codegen can introduce runtime calls absent from IR's symbol
                    // table. Select their bitcode providers before compiling, or a
                    // single libcall can make us optimize the entire program twice.
                    // Native providers stay lazy; never jump over an earlier native
                    // archive member to select a later bitcode definition.
                    for name in lto.runtime_libcalls(None)? {
                        let id = names.intern(&name);
                        if !native.is_defined(id)
                            && !shared_definitions.contains_key(&name)
                            && extraction
                                .first_unselected_provider(&id)
                                .is_some_and(|i| bald_llvm_lto::is_bitcode(lazy[i].bytes))
                        {
                            runtime_needed.insert(id);
                        }
                    }
                    let providers: HashSet<_> = runtime_needed
                        .iter()
                        .filter_map(|id| extraction.first_unselected_provider(id))
                        .collect();
                    let bytes: usize = providers.iter().map(|&i| lazy[i].bytes.len()).sum();
                    let preselect = crate::lto::preselect_runtime(lto.input_bytes(), bytes);
                    if opts.verbose {
                        eprintln!(
                            "bald-wasm: {} runtime bitcode candidates, {bytes} bytes, {} selected IR bytes; preselect={preselect}",
                            providers.len(),
                            lto.input_bytes()
                        );
                    }
                    if preselect {
                        // Freeze the original budget and providers. New hints may
                        // activate these members, never alternate native providers
                        // or a larger speculative closure admitted after filtering.
                        runtime_candidates.extend(runtime_needed.iter().filter_map(|&id| {
                            extraction
                                .first_unselected_provider(&id)
                                .map(|member| (id, member))
                        }));
                    }
                }
                runtime_needed.clear();
                if !runtime_candidates.is_empty() && runtime_hint_cursor < lto.input_count() {
                    // A newly selected helper can itself lower to another helper
                    // (e.g. atan2 IR contains llvm.atan). Reuse the input frontier:
                    // inspect each module's intrinsic hints only once before LTO.
                    let hints: HashSet<_> = lto
                        .runtime_libcalls(Some(runtime_hint_cursor))?
                        .iter()
                        .map(|name| names.intern(name))
                        .collect();
                    runtime_hint_cursor = lto.input_count();
                    runtime_candidates.retain(|&(id, member)| {
                        !extraction.is_selected(member)
                            && !native.is_defined(id)
                            && !lto.has_extraction_definition(id)
                    });
                    runtime_needed.extend(
                        runtime_candidates
                            .iter()
                            .filter_map(|&(id, _)| hints.contains(&id).then_some(id)),
                    );
                    if !runtime_needed.is_empty() {
                        continue;
                    }
                }
                runtime_candidates.clear();
                // These were extraction hints, not user roots. Once closure is
                // reached, let LLVM discard unused helpers and do not use stale
                // hints to pull alternate providers after generated-object changes.
                runtime_needed.clear();
                for index in lto.generated.drain(..) {
                    active[index] = false;
                }
                // Retirement can make an earlier discarded native COMDAT eligible.
                // Rebuild both COMDAT selection and the extraction cache.
                processed = 0;
                comdats.clear();
                native.clear();
                referenced.clear();
                select_comdats(&mut objects, &active, &mut HashSet::new());
                // Recompute after retiring generated objects: the previous merged
                // symbol table can hide a native definition behind an LTO winner.
                let (native_defs, _) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut Vec::new(),
                    &lto,
                    archive_pool.as_deref(),
                )?;
                let native = native_defs
                    .iter()
                    .filter(|(_, (oi, _))| active[*oi])
                    .map(|(name, &(oi, si))| {
                        let symbol = &objects[oi].symbols[si];
                        (
                            (*name).to_owned(),
                            crate::lto::NativeDefinition {
                                rank: if symbol.weak() {
                                    0
                                } else if symbol.common() {
                                    1
                                } else {
                                    2
                                },
                                order: input_order[&objects[oi].name],
                            },
                        )
                    })
                    .collect();
                let skipped = lazy
                    .iter()
                    .enumerate()
                    .filter(|(i, m)| {
                        !extraction.is_selected(*i) && bald_llvm_lto::is_bitcode(m.bytes)
                    })
                    .map(|(_, m)| m.name.to_owned())
                    .collect::<Vec<_>>();
                let visible = roots
                    .iter()
                    .chain(&opts.undefined)
                    .chain(&opts.export_if_defined)
                    .cloned()
                    .chain(
                        objects
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| active[*i])
                            .flat_map(|(_, o)| {
                                o.symbols
                                    .iter()
                                    .filter(|s| !s.local())
                                    .map(|s| s.name.to_owned())
                            }),
                    )
                    .collect();
                timer.phase("wasm-lto-prepare");
                let generated = lto.compile(
                    opts,
                    // Reuse this link's bounded archive-pool policy, including its
                    // environment override. Direct-only links use the common
                    // topology policy; LLVM starts workers only for available tasks.
                    archive_pool.as_ref().map_or_else(
                        || bald_pool::threads(environment, opts.threads),
                        |pool| pool.current_num_threads(),
                    ),
                    crate::lto::Resolution {
                        native: &native,
                        input_order: &input_order,
                        visible: &visible,
                    },
                    &skipped,
                    diagnostics,
                )?;
                timer.phase("wasm-lto-adapter");
                // Generated definitions can retire or disappear on later rounds.
                // Rebuild from authoritative native/IR state after the first LTO;
                // never retain speculative roots or pre-codegen references here.
                incremental_needed = false;
                if opts.lto_adapter.index_only {
                    return Ok(None);
                }
                for (index, bytes) in generated.into_iter().enumerate() {
                    let bytes = storage.retain(bytes);
                    lto.generated.push(objects.len());
                    objects.push(crate::reports::parse(
                        opts,
                        format!("<LTO object {index}>"),
                        bytes,
                    )?);
                    active.push(true);
                }
            } else {
                let mut duplicate_warnings = Vec::new();
                if let Some(slots) = retained_definitions {
                    break (
                        Definitions::Interned { names, slots },
                        BTreeMap::new(),
                        duplicate_warnings,
                    );
                }
                let (defs, variants) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut duplicate_warnings,
                    &lto,
                    archive_pool.as_deref(),
                )?;
                break (defs, variants, duplicate_warnings);
            }
        };
        Ok::<_, anyhow::Error>(Some(resolved))
    })?;
    let Some((defs, variants, duplicate_warnings)) = resolved else {
        return Ok(None);
    };
    drop(member_definitions);
    drop(member_ids);
    drop(parsed_members);

    Ok(Some(Resolved {
        stubs,
        active,
        archive_pool,
        defs,
        duplicate_warnings,
        extraction_rows,
        lazy,
        objects,
        roots,
        shared_definitions,
        variants,
    }))
}
