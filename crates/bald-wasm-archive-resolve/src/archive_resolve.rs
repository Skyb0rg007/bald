use anyhow::Result;
use bald_wasm_archive::archive::Lazy;
use bald_wasm_archive::archive::pending::{Pending, scoped};
use bald_wasm_archive_lto::order::{extract_as_wasm_ld, replay_definitions};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_inputs::inputs::{ArchivePool, PARSE_MIN_BYTES};
use bald_wasm_load_order::load_order;
use bald_wasm_object::object::GotModule;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use bald_wasm_parse::parse;
use bald_wasm_reports::reports;
use bald_wasm_select::select::{definitions, keep_first_definitions, record_definition, select_comdats};
use bald_wasm_wrap::wrap;
use hashbrown::{HashMap, HashSet};
use std::collections::BTreeMap;
pub struct ResolvedInputs<'ctx, 'a> {
    pub archive_pool: Option<ArchivePool>,
    pub diagnostics: &'ctx bald_args_diagnostics::Diagnostics,
    pub environment: bald_env::WorkerConfig,
    pub input_names: Vec<std::borrow::Cow<'ctx, str>>,
    pub lazy: Vec<Lazy<'a>>,
    pub lazy_positions: Vec<usize>,
    pub bitcode_positions: Vec<(usize, usize)>,
    pub library_positions: Vec<(usize, usize, usize)>,
    pub lto: bald_wasm_lto::lto::Lto<'a>,
    pub objects: Vec<Object<'a>>,
    pub opts: &'ctx Options,
    pub shared_definitions: HashMap<String, usize>,
    pub storage: &'a bald_input_storage::LinkStorage,
    pub stubs: HashMap<String, Vec<String>>,
    pub timer: &'ctx mut bald_timing::Timer,
}
pub struct Resolved<'a> {
    /// Weak data names that remain lazy after archive closure, not undefined.
    pub lazy_data: HashSet<&'a str>,
    pub stubs: HashMap<String, Vec<String>>,
    pub active: Vec<bool>,
    pub archive_pool: Option<ArchivePool>,
    pub defs: Definitions<'a>,
    pub duplicate_warnings: Vec<String>,
    pub extraction_rows: Vec<(String, String, String)>,
    pub lazy: Vec<Lazy<'a>>,
    pub lto_rounds: Vec<bald_wasm_lto::replay::Round>,
    /// What chose the compiler, when LTO ran.
    pub lto_toolchain: Option<bald_wasm_lto::lto::Toolchain>,
    pub objects: Vec<Object<'a>>,
    pub roots: Vec<String>,
    pub shared_definitions: HashMap<String, usize>,
    pub variants: BTreeMap<String, bald_wasm_variants::variants::Resolution>,
    /// The --wrap names wasm-ld wraps, in command-line order.
    pub wrapped: Vec<String>,
}
pub fn run<'ctx, 'a>(input: ResolvedInputs<'ctx, 'a>) -> Result<Option<Resolved<'a>>> {
    let ResolvedInputs {
        archive_pool,
        diagnostics,
        environment,
        input_names: _,
        mut lazy,
        lazy_positions,
        bitcode_positions,
        library_positions,
        mut lto,
        mut objects,
        opts,
        shared_definitions,
        storage,
        mut stubs,
        timer,
    } = input;
    let mut extraction_rows = Vec::new();
    let mut report_order = Vec::new();
    let mut referrers = reports::Referrers::default();
    let mut active = vec![true; objects.len()];
    let eager = objects.len();
    let mut symbol_ids = load_order::Symbols::default();
    let mut member_objects = vec![None; lazy.len()];
    let mut member_bitcode = vec![None; lazy.len()];
    let bald_wasm_archive_index::Providers {
        mut names,
        ids: member_ids,
        lengths: member_lengths,
        count: provider_names,
    } = bald_wasm_archive_index::intern(&lazy, archive_pool.as_ref());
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
    let mut extraction = bald_wasm_archive_index::order(&names, provider_names, &lazy, &member_definitions)?;
    // The interned prefix includes bitcode metadata; the native definition
    // count above is only an allocation/unique-provider fast-path estimate.
    let lazy_names = names.symbol_count();
    timer.phase("wasm-inputs");
    let mut roots = opts.exports.clone();
    if let Some(entry) = &opts.entry {
        roots.push(entry.clone());
    }
    let optional_roots: Vec<_> = opts
        .export_if_defined
        .iter()
        .map(|name| names.intern(name))
        .filter(|id| extraction.first_unselected_provider(id).is_some())
        .collect();
    let mut processed = 0;
    let mut comdats = HashSet::new();
    let mut native = bald_archive_extract::IdState::new(0)?;
    // The object just loaded from an archive member whose definitions the
    // provider scan already interned, and that member.
    let mut preinterned: Option<(usize, usize)> = None;
    let mut retained_definitions = (!opts.relocatable()
        && opts.wrap.is_empty()
        && lto.input_count() == 0
        && lazy.iter().all(|member| member.bitcode_metadata.is_none()))
    .then(|| Vec::with_capacity(names.symbol_count()));
    let mut duplicate_definitions = false;
    let mut ordered_exports = opts.export_all
        || opts.export_dynamic
        || opts.shared()
        || !opts.exports.is_empty()
        || !opts.export_if_defined.is_empty();
    let mut lazy_symbol_order = false;
    let mut referenced = Vec::new();
    let mut weak_stubs = HashSet::new();
    let record_lazy_data = !lazy.is_empty() && opts.import_dynamic() && !opts.pic();
    let mut weak_data = Vec::new();
    let mut ctors_used = false;
    let mut dtors_checked = false;
    // Before code generation, definitions only accumulate until closure. Keep
    // the unresolved frontier instead of rebuilding it from every historical
    // reference after each member, adding each wrap's names when it is
    // decided. LTO retirement keeps its full recomputation policy.
    let mut incremental_needed = true;
    let mut wrappers = wrap::Wrappers::default();
    let mut needed: HashSet<_> = opts.undefined.iter().map(|n| names.intern(n)).collect();
    needed.extend(optional_roots.iter().copied());
    let mut queue = bald_archive_providers::IdProviderQueue::default();
    let mut referenced_cursor = 0;
    let mut roots_cursor = 0;
    let mut runtime = bald_wasm_archive_lto::Runtime::default();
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
    let mut parsed_members = Pending::new(parse_pool.map_or(0, |pool| pool.current_num_threads().saturating_mul(2)));
    let mut unselected: Vec<(usize, usize)> = Vec::new();
    let mut selected_for = vec![None; lazy.len()];
    let mut wraps = wrap::Wraps::default();
    let resolved = scoped(parse_pool.map(|pool| &**pool), |parallel| {
        // Keep resolution on the caller while scoped jobs fill ordered slots.
        // Scope completion joins unused speculative work on every return path.
        let resolved = loop {
            if !lto.winning_comdats.is_empty() {
                for (index, object) in objects.iter_mut().enumerate().skip(processed) {
                    if lto.generated.contains(&index) {
                        continue;
                    }
                    object.rejected_comdats.extend(
                        object
                            .comdats
                            .iter()
                            .filter(|group| lto.winning_comdats.contains(group.name))
                            .map(|group| group.name.to_owned()),
                    );
                }
            }
            select_comdats(&mut objects[processed..], &active[processed..], &mut comdats);
            // Eager-only native links have no extraction fixpoint to compute.
            // Resolve their definitions directly instead of interning every symbol
            // into a second table used solely to discover additional inputs. Stub
            // dependencies and LTO still need the normal closure below.
            if lazy.is_empty() && lto.input_count() == 0 && !lto.dirty() && stubs.is_empty() {
                while wraps.next(opts, |name| {
                    wrap::in_objects(&objects, &active, name) || shared_definitions.contains_key(name)
                }) {}
                let mut duplicate_warnings = Vec::new();
                let (defs, variants) =
                    definitions(&objects, &active, opts, &mut duplicate_warnings, &lto, archive_pool.as_deref(), &[])?;
                break (defs, variants, duplicate_warnings, HashSet::new());
            }
            for (i, o) in objects.iter().enumerate().skip(processed).filter(|(i, _)| active[*i]) {
                bald_wasm_archive_lto::stubs::inherit(&mut stubs, o);
                let mut provider_ids = (preinterned.filter(|&(object, _)| object == i))
                    .map(|(_, member)| member_definitions[member].iter().copied());
                let mut file_ids = symbol_ids.start(i);
                for (si, s) in o.symbols.iter().enumerate() {
                    ctors_used |= !s.local() && s.name == "__wasm_call_ctors";
                    if s.undefined() && s.weak() && stubs.contains_key(s.name) {
                        weak_stubs.insert(names.intern(s.name));
                    }
                    if s.undefined() && s.weak() {
                        let id = names.intern(s.name);
                        if record_lazy_data && s.kind == 1 {
                            weak_data.push((id, s.name));
                        }
                        file_ids.push(load_order::Symbol::new(id, si, false).with_weak(true));
                    }
                    if s.undefined() && !s.weak() {
                        let id = names.intern(s.name);
                        file_ids.push(load_order::Symbol::new(id, si, false));
                        if native.reference(id)? {
                            referenced.push(id);
                        }
                    } else if !s.undefined() && !s.local() && s.kind != 3 {
                        // Parse-order replay can make a currently discarded
                        // COMDAT prevail. Retain its definition in the replay
                        // catalog without letting it satisfy today's demands.
                        if o.discarded(s) {
                            let id = names.intern_input(s.name);
                            file_ids.push(load_order::Symbol::new(id, si, true).with_weak(s.weak()));
                            continue;
                        }
                        let id = if let Some(provider_ids) = &mut provider_ids {
                            let id = provider_ids.next().expect("validated provider definition");
                            file_ids.push(load_order::Symbol::new(id, si, true).with_weak(s.weak()));
                            if retained_definitions.is_none() {
                                continue;
                            }
                            id
                        } else {
                            let id = names.intern_input(s.name);
                            ordered_exports |= s.flags & 0x20 != 0;
                            // An unextracted lazy name keeps its insertion
                            // position when this later native file defines it.
                            if !lazy_symbol_order && i < eager && id < lazy_names {
                                lazy_symbol_order = extraction
                                    .first_unselected_provider(&id)
                                    .is_some_and(|member| lazy_positions[member] <= i);
                            }
                            file_ids.push(load_order::Symbol::new(id, si, true).with_weak(s.weak()));
                            native.add_definitions([id])?;
                            needed.remove(&id);
                            id
                        };
                        if let Some(slots) = &mut retained_definitions {
                            duplicate_definitions |= slots.get(id).is_some_and(Option::is_some);
                            if record_definition(slots, id, &objects, opts, &lto, (i, si)).is_none() {
                                retained_definitions = None;
                            }
                        }
                    }
                }
            }
            processed = objects.len();
            preinterned = None;
            let unresolved = |n: usize, names: &bald_wasm_names::names::Names<'_>| {
                !native.is_defined(n)
                    && (shared_definitions.is_empty() || !shared_definitions.contains_key(names.get(n)))
            };
            if incremental_needed && queue.exact() && runtime.needed.is_empty() && !lto.dirty() {
                // Definitions leave the frontier as they are added. Admit only
                // new references, and select without rescanning the frontier.
                let fresh: Vec<_> = roots[roots_cursor..].iter().map(|n| names.intern(n)).collect();
                roots_cursor = roots.len();
                for &id in referenced[referenced_cursor..].iter().chain(&fresh) {
                    if unresolved(id, &names) && needed.insert(id) {
                        queue.push(&extraction, id);
                    }
                }
                referenced_cursor = referenced.len();
            } else {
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
                needed.extend(runtime.needed.iter().copied());
                lto.extend_needed(&mut names, &mut needed, !incremental_needed)?;
                if !incremental_needed {
                    wrap::needed(&wraps.wrapped, &mut names, &mut needed);
                }
                // Selected bitcode can define what wrapping references, as it
                // can any other name above; no member is selected for it.
                let wrapping = !wraps.wrapped.is_empty();
                needed.retain(|&n| unresolved(n, &names) && !(wrapping && lto.has_extraction_definition(n)));
                queue.rebuild(&extraction, &needed);
            }
            bald_wasm_archive_lto::stubs::activate(
                &mut stubs,
                &wraps.wrapped,
                &weak_stubs,
                &mut roots,
                &mut names,
                &native,
                &mut needed,
                &extraction,
                &mut queue,
            );
            let forced = std::iter::from_fn(|| unselected.pop()).find(|&(member, _)| extraction.select_member(member));
            let selected_member = match forced {
                Some((member, id)) => {
                    selected_for[member] = Some(id);
                    Some(member)
                }
                None => (queue.select(&mut extraction, |id| needed.contains(&id))).inspect(|&member| {
                    selected_for[member] = (member_definitions[member].iter().copied()).find(|id| needed.contains(id));
                }),
            };
            bald_wasm_archive_prefetch::prefetch(bald_wasm_archive_prefetch::Prefetch {
                parallel,
                opts,
                lazy: &lazy,
                needed: &needed,
                extraction: &extraction,
                selected_member,
                parsed_members: &mut parsed_members,
                queue: &mut queue,
            });
            if let Some(index) = selected_member {
                let member = &mut lazy[index];
                if opts.why_extract.is_some() {
                    let symbol = match forced {
                        Some((_, id)) => names.get(id),
                        None => member.definitions().find(|n| needed.contains(&names.intern(n))).unwrap(),
                    }
                    .to_owned();
                    let (inputs, positions) = (lto.named_inputs(), &bitcode_positions);
                    let reference = referrers.first(&objects, &active, &inputs, positions, opts, &symbol);
                    extraction_rows.push((index, (reference, member.name.to_owned(), symbol)));
                }
                if bald_llvm_lto::is_bitcode(member.bytes) {
                    member_bitcode[index] = Some(lto.input_count());
                    lto.add_lazy_metadata(
                        member.name,
                        member.bytes,
                        member.bitcode_metadata.take().expect("unselected bitcode metadata"),
                        opts,
                    )?;
                } else {
                    // A selected member can introduce an earlier dependency than
                    // another cached member. Consume errors only when selected.
                    // The parse error already names the member.
                    let mut object = parsed_members
                        .remove(&index)
                        .unwrap_or_else(|| parse::parse_for_link(opts, member.name.to_owned(), member.bytes))?;
                    object.lazy = true;

                    if object.comdats.is_empty() && opts.wrap.is_empty() {
                        // The provider scan already interned these exact native
                        // definitions. Full parsing has now validated the member;
                        // no COMDAT can discard or change its definition set.
                        native.add_definitions(member_definitions[index].iter().copied())?;
                        member_definitions[index].iter().for_each(|id| _ = needed.remove(id));
                        preinterned = Some((objects.len(), index));
                    }
                    member_objects[index] = Some(objects.len());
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
                        lto.invalidate();
                    }
                }
                reports::record(opts, &mut report_order, index, selected_for[index]);
            } else if !dtors_checked {
                dtors_checked = true;
                if opts.command_dtors(ctors_used || lto.has_symbol("__wasm_call_ctors"))
                    && names.find("__wasm_call_dtors").is_some()
                {
                    roots.push("__wasm_call_dtors".into());
                }
            } else if wraps.next(opts, |name| {
                names
                    .find(name)
                    .is_some_and(|id| needed.contains(&id) || extraction.first_unselected_provider(&id).is_some())
                    || lto.has_symbol(name)
                    || shared_definitions.contains_key(name)
                    || wrap::in_objects(&objects, &active, name)
            }) {
                for id in wrappers.decide(&wraps.wrapped, &mut names, &mut needed, unresolved) {
                    queue.push(&extraction, id);
                }
            } else if lto.dirty() {
                if bald_wasm_archive_lto::stubs::preserve_runtime(&lto, &mut stubs, &mut roots)? {
                    continue;
                }
                use bald_wasm_archive_lto::{Action, Round};
                let (first_met, shared_weak, order) = first_met(Sources {
                    opts,
                    active: &active,
                    names: &names,
                    eager,
                    positions: &lazy_positions,
                    definitions: &member_definitions,
                    providers: &extraction,
                    members: &member_objects,
                    symbols: &symbol_ids,
                    bitcode_positions: &bitcode_positions,
                    bitcode_members: &member_bitcode,
                    selected_for: &selected_for,
                    lto: &lto,
                    shared: (&shared_definitions, &library_positions),
                    runtime_roots: &runtime.selected_roots,
                    wrapped: &wraps.wrapped,
                });
                if !order.unselected.is_empty() {
                    unselected.extend(order.unselected.into_iter().rev());
                    continue;
                }
                // Include runtime IR and post-codegen native providers that
                // replay could not reach from pre-LTO references.
                let parsed_order = bald_wasm_archive_lto::order::parse_ranks(&objects, &lto, &order.file_parse);
                let unreached = order.unreached;
                extract_as_wasm_ld(&mut active, &member_objects, &unreached);
                extraction_rows.retain(|(member, _)| !unreached.contains(member));
                // Return unreached bitcode members to their archives, last
                // input first, and replay without them.
                let mut returned = (unreached.iter())
                    .filter_map(|&member| Some((member_bitcode[member]?, member)))
                    .collect::<Vec<_>>();
                returned.sort_unstable_by(|a, b| b.cmp(a));
                for &(input, member) in &returned {
                    lazy[member].bitcode_metadata = Some(lto.remove(input));
                    member_bitcode[member] = None;
                    for later in member_bitcode.iter_mut().flatten() {
                        *later -= usize::from(*later > input);
                    }
                    extraction.deselect(member);
                    queue.invalidate();
                }
                if !returned.is_empty() {
                    if lto.input_count() == 0 {
                        // Nothing is left to compile.
                        for object in lto.retire_generated() {
                            active[object] = false;
                        }
                    }
                    continue;
                }
                match bald_wasm_archive_lto::compile(Round {
                    opts,
                    environment,
                    diagnostics,
                    storage,
                    timer,
                    archive_pool: &archive_pool,
                    objects: &mut objects,
                    active: &mut active,
                    lazy: &lazy,
                    lto: &mut lto,
                    names: &mut names,
                    native: &mut native,
                    referenced: &mut referenced,
                    processed: &mut processed,
                    comdats: &mut comdats,
                    extraction: &extraction,
                    shared_definitions: &shared_definitions,
                    input_order: &parsed_order,
                    first_met: &first_met,
                    shared_weak: &shared_weak,
                    file_parse: &order.file_parse,
                    bitcode_parse: &order.bitcode_parse,
                    roots: &roots,
                    runtime: &mut runtime,
                })? {
                    Action::SelectMore => continue,
                    Action::IndexOnly => return Ok(None),
                    Action::Generated => incremental_needed = false,
                }
            } else {
                let mut first_definitions = Vec::new();
                let mut unreached = Vec::new();
                // wasm-ld extracts a member for a reference it meets before
                // another file defines the name, which selection skips: replay
                // when a referenced name defined here is also lazy.
                let contested = || {
                    lto.input_count() > 0
                        || (referenced.iter()).any(|&id| {
                            (native.is_defined(id) || shared_definitions.contains_key(names.get(id)))
                                && extraction.first_unselected_provider(&id).is_some()
                        })
                };
                if (!shared_definitions.is_empty()
                    || member_objects.iter().any(Option::is_some)
                    || (ordered_exports && lazy_symbol_order)
                    || contested()
                    || !opts.trace_symbols.is_empty())
                    && let Some(order) = wasm_ld_order(Reorder {
                        report_order: &mut report_order,
                        extraction_rows: &mut extraction_rows,
                        lazy: &lazy,
                        opts,
                        objects: &mut objects,
                        active: &mut active,
                        names: &names,
                        eager,
                        positions: &lazy_positions,
                        definitions: &member_definitions,
                        providers: &extraction,
                        members: &member_objects,
                        symbols: &symbol_ids,
                        bitcode_positions: &bitcode_positions,
                        bitcode_members: &member_bitcode,
                        selected_for: &selected_for,
                        lto: &mut lto,
                        shared: (&shared_definitions, &library_positions),
                        first_definitions: &mut first_definitions,
                        unselected: &mut unselected,
                        unreached: &mut unreached,
                        runtime_roots: &runtime.selected_roots,
                        wrapped: &wraps.wrapped,
                    })
                    && let Some(slots) = &mut retained_definitions
                    && replay_definitions(
                        slots,
                        &order,
                        duplicate_definitions,
                        &symbol_ids,
                        &objects,
                        &active,
                        opts,
                        &lto,
                    )
                    .is_none()
                {
                    retained_definitions = None;
                }
                if !unselected.is_empty() {
                    unselected.reverse();
                    continue;
                }
                if !unreached.is_empty() {
                    extraction_rows.retain(|(member, _)| !unreached.contains(member));
                    retained_definitions = None;
                }
                let mut lazy_data: HashSet<_> = weak_data
                    .iter()
                    .filter(|(id, _)| extraction.first_unselected_provider(id).is_some())
                    .map(|&(_, name)| name)
                    .collect();
                // PIC inputs still require their existing loader-supplied GOT
                // globals, even when the final output is not itself PIC.
                if !lazy_data.is_empty() {
                    for (object, _) in objects.iter().zip(&active).filter(|(_, active)| **active) {
                        for global in &object.globals {
                            if GotModule::of(global.module) == Some(GotModule::Mem) {
                                lazy_data.remove(global.name);
                            }
                        }
                        if lazy_data.is_empty() {
                            break;
                        }
                    }
                }
                let mut duplicate_warnings = Vec::new();
                if let Some(slots) = retained_definitions {
                    let mut defs = Definitions::Interned { names, slots };
                    keep_first_definitions(&objects, &lto, &mut defs, &first_definitions);
                    break (defs, BTreeMap::new(), duplicate_warnings, lazy_data);
                }
                let (mut defs, variants) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut duplicate_warnings,
                    &lto,
                    archive_pool.as_deref(),
                    &first_definitions,
                )?;
                keep_first_definitions(&objects, &lto, &mut defs, &first_definitions);
                break (defs, variants, duplicate_warnings, lazy_data);
            }
        };
        Ok::<_, anyhow::Error>(Some(resolved))
    })
    .inspect_err(|_| {
        reports::archives(opts, &report_order, &lazy, &objects, &lto.named_inputs(), &mut extraction_rows)
    })?;
    let Some((mut defs, variants, duplicate_warnings, lazy_data)) = resolved else {
        return Ok(None);
    };
    bald_wasm_archive_lto::shared::resolve(&mut objects, &mut active, &mut defs)?;
    reports::archives(opts, &report_order, &lazy, &objects, &lto.named_inputs(), &mut extraction_rows);
    Ok(Some(Resolved {
        lazy_data,
        lto_toolchain: lto.toolchain(),
        lto_rounds: lto.rounds,
        stubs,
        active,
        archive_pool,
        defs,
        duplicate_warnings,
        extraction_rows: extraction_rows.into_iter().map(|(_, row)| row).collect(),
        lazy,
        objects,
        roots,
        shared_definitions,
        variants,
        wrapped: wraps.wrapped,
    }))
}
struct Reorder<'x, 'a> {
    extraction_rows: &'x mut Vec<bald_wasm_why_replay::Row>,
    report_order: &'x mut Vec<(usize, Option<usize>)>,
    lazy: &'x [Lazy<'a>],
    opts: &'x Options,
    objects: &'x mut Vec<Object<'a>>,
    active: &'x mut Vec<bool>,
    names: &'x bald_wasm_names::names::Names<'a>,
    eager: usize,
    positions: &'x [usize],
    definitions: &'x [&'x [usize]],
    providers: &'x bald_archive_providers::IdMemberOrder,
    members: &'x [Option<usize>],
    symbols: &'x load_order::Symbols,
    bitcode_positions: &'x [(usize, usize)],
    bitcode_members: &'x [Option<usize>],
    selected_for: &'x [Option<usize>],
    lto: &'x mut bald_wasm_lto::lto::Lto<'a>,
    shared: Shared<'x>,
    /// Set to the definitions wasm-ld met first although another definition
    /// of their name is listed before them, at the new object indices.
    first_definitions: &'x mut Vec<(usize, usize)>,
    /// Set to Order::unselected, leaving the objects unchanged, when wasm-ld
    /// extracts members the link has not selected.
    unselected: &'x mut Vec<(usize, usize)>,
    /// Set to Order::unreached, whose objects are deactivated.
    unreached: &'x mut Vec<usize>,
    runtime_roots: &'x [usize],
    wrapped: &'x [String],
}
/// Names shared libraries define, each with the first library to define it,
/// and where each library is among the inputs.
type Shared<'x> = (&'x HashMap<String, usize>, &'x [(usize, usize, usize)]);
/// What wasm-ld's load order replays, as archive resolution has it.
struct Sources<'x, 'a> {
    opts: &'x Options,
    active: &'x [bool],
    names: &'x bald_wasm_names::names::Names<'a>,
    eager: usize,
    positions: &'x [usize],
    definitions: &'x [&'x [usize]],
    providers: &'x bald_archive_providers::IdMemberOrder,
    members: &'x [Option<usize>],
    symbols: &'x load_order::Symbols,
    bitcode_positions: &'x [(usize, usize)],
    bitcode_members: &'x [Option<usize>],
    selected_for: &'x [Option<usize>],
    lto: &'x bald_wasm_lto::lto::Lto<'a>,
    shared: Shared<'x>,
    runtime_roots: &'x [usize],
    wrapped: &'x [String],
}
/// Replay wasm-ld's load order, with `generated` LTO objects last.
fn replay(sources: &Sources<'_, '_>, generated: &[usize], mut spelled: Option<&mut Vec<String>>) -> load_order::Order {
    let &Sources {
        opts,
        active,
        names,
        eager,
        positions,
        definitions,
        providers,
        members,
        symbols,
        bitcode_positions,
        bitcode_members,
        selected_for,
        lto,
        shared,
        runtime_roots,
        wrapped,
    } = sources;
    // Replay post-input roots before wrapping, in wasm-ld order.
    let ctors = "__wasm_call_ctors";
    let exports = load_order::string_set_order(opts.export_if_defined.iter().chain(&opts.exports).map(String::as_str));
    let mut roots: Vec<&str> = opts.undefined.iter().map(String::as_str).collect();
    roots.extend(&exports);
    if !opts.relocatable() {
        roots.extend(opts.entry.as_deref());
        let ctors_used =
            names.find(ctors).is_some_and(|id| symbols.all().iter().any(|symbol| symbol.id as usize == id));
        if !opts.shared() && !ctors_used && opts.entry.as_deref() != Some(ctors) && !exports.contains(&ctors) {
            roots.push("__wasm_call_dtors");
        }
    }
    let wrapped: Vec<_> =
        wrapped.iter().flat_map(|name| [format!("__real_{name}"), format!("__wrap_{name}")]).collect();
    roots.extend(wrapped.iter().map(String::as_str));
    let mut roots: Vec<_> = roots.into_iter().filter_map(|name| names.find(name)).collect();
    // Speculative runtime IR is loaded before codegen discovers references.
    // Replay those roots here so all definitions in their selected members
    // precede generated references to sibling libcalls.
    roots.extend_from_slice(runtime_roots);
    // Bitcode symbols in libLTO's order; names nothing else spells cannot
    // extract a member. `spelled` collects bitcode definitions of such names,
    // given IDs after the interned ones, when asked.
    let mut bitcode = load_order::Symbols::default();
    let mut spelled_ids = HashMap::new();
    for (file, symbols) in lto.input_symbols().enumerate() {
        let mut file_symbols = bitcode.start(file);
        for (index, (name, flags)) in symbols.iter().enumerate() {
            let weak = matches!(flags & 0x700, 0x300 | 0x500);
            let definition = !matches!(flags & 0x700, 0x400 | 0x500);
            let id = match std::str::from_utf8(name).ok().and_then(|name| names.find(name)) {
                Some(id) => id,
                None if definition && let Some(spelled) = spelled.as_deref_mut() => {
                    let next = names.symbol_count() + spelled.len();
                    *spelled_ids.entry(name.as_ref()).or_insert_with(|| {
                        spelled.push(String::from_utf8_lossy(name).into_owned());
                        next
                    })
                }
                None => continue,
            };
            file_symbols.push(load_order::Symbol::new(id, index, definition).with_weak(weak));
        }
    }
    // A library defines, at its position, the names no earlier one does.
    let mut libraries: Vec<_> = (shared.1.iter()).map(|&at| (at, Vec::new())).collect();
    for (name, &library) in shared.0 {
        libraries[library].1.extend(names.find(name));
    }
    bald_wasm_load_order::reuse::order(
        &load_order::Input {
            trace: opts.input_trace.is_some() || opts.why_extract.is_some(),
            eager,
            positions,
            definitions,
            provider: &|id| match &providers.providers {
                bald_archive_providers::IdProviders::Single(providers) => {
                    providers.get(id).copied().filter(|&member| member != usize::MAX)
                }
                bald_archive_providers::IdProviders::Multiple(providers) => {
                    providers.get(id).and_then(|row| row.first().copied())
                }
            },
            members,
            symbols,
            bitcode: &bitcode,
            bitcode_positions,
            bitcode_members,
            selected_for,
            roots: &roots,
            generated,
            active,
            names: names.symbol_count() + spelled.map_or(0, |spelled| spelled.len()),
            libraries: &libraries,
        },
        opts.archive_order_reuse.as_deref(),
    )
}
/// For each name that wasm-ld meets defined more than once, a bitcode file
/// taking part, the file defining it first: an LTO input, or None for an
/// object. Between equally weak definitions LTO keeps that one, as wasm-ld
/// does. Also the replayed order, for its unselected and unreached members.
fn first_met(sources: Sources<'_, '_>) -> (HashMap<String, Option<usize>>, HashSet<String>, load_order::Order) {
    let mut spelled = Vec::new();
    let mut order = replay(&sources, &[], Some(&mut spelled));
    let objects = sources.active.len();
    let interned = sources.names.symbol_count();
    let mut first = (std::mem::take(&mut order.contested).into_iter())
        .filter(|&(_, first)| first < objects + sources.lto.input_count())
        .map(|(id, first)| {
            let name = match id.checked_sub(interned) {
                Some(index) => spelled[index].clone(),
                None => sources.names.get(id).to_owned(),
            };
            (name, first.checked_sub(objects))
        })
        .collect();
    bald_wasm_archive_lto::stubs::comdat_order(sources.lto, &order.bitcode_parse, &mut first);
    let mut shared_weak = HashSet::new();
    if !sources.shared.0.is_empty() {
        let inputs: Vec<_> = sources.lto.input_symbols().collect();
        for &(file, symbol) in &order.shared_weak {
            if let Some(input) = file.checked_sub(objects) {
                shared_weak.insert(String::from_utf8_lossy(&inputs[input][symbol].0).into_owned());
            }
        }
    }
    (first, shared_weak, order)
}
/// Put the objects in the order wasm-ld lists them, with COMDATs selected in
/// its parse order. Returns the old index of each object when the order
/// changed.
fn wasm_ld_order(input: Reorder<'_, '_>) -> Option<Vec<usize>> {
    let Reorder {
        extraction_rows,
        report_order,
        lazy,
        opts,
        objects,
        active,
        names,
        eager,
        positions,
        definitions,
        providers,
        members,
        symbols,
        bitcode_positions,
        bitcode_members,
        selected_for,
        lto,
        shared,
        first_definitions,
        unselected,
        unreached,
        runtime_roots,
        wrapped,
    } = input;
    let order = replay(
        &Sources {
            opts,
            active,
            names,
            eager,
            positions,
            definitions,
            providers,
            members,
            symbols,
            bitcode_positions,
            bitcode_members,
            selected_for,
            lto,
            shared,
            runtime_roots,
            wrapped,
        },
        &lto.generated,
        None,
    );
    if !order.unselected.is_empty() {
        *unselected = order.unselected;
        return None;
    }
    // Symbol insertion order differs from object layout order: lazy offers
    // and bitcode metadata have already inserted names before their bodies.
    // Scanning recorded most symbols' name IDs; reuse them rather than hashing
    // every name again, and look up only the rest (generated objects). No
    // ordering reads a defined local's rank: emit and exports skip locals, and
    // import ordering ranks only symbols whose index is an import's.
    let mut recorded = Vec::new();
    for (oi, object) in objects.iter_mut().enumerate() {
        object.symbol_end_rank = order.object_end_ranks.get(oi).copied().filter(|&rank| rank != usize::MAX);
        recorded.clear();
        recorded.resize(object.symbols.len(), usize::MAX);
        for symbol in symbols.get(oi) {
            if let Some(slot) = recorded.get_mut(symbol.index as usize) {
                *slot = symbol.id as usize;
            }
        }
        object.symbol_ranks = (object.symbols.iter().zip(&recorded))
            .map(|(symbol, &id)| {
                let same = |name: &str| std::ptr::eq(name, symbol.name) || name == symbol.name;
                let id = if id != usize::MAX && same(names.get(id)) {
                    Some(id)
                } else if symbol.local() && !symbol.undefined() {
                    None
                } else {
                    names.find(symbol.name)
                };
                id.and_then(|id| order.symbol_ranks.get(id).copied()).unwrap_or(usize::MAX)
            })
            .collect();
    }
    for object in objects.iter_mut() {
        object.shared_weak.clear();
    }
    for &(oi, si) in &order.shared_weak {
        if oi < objects.len() {
            objects[oi].shared_weak.push(si);
        }
    }
    bald_wasm_reports::trace::replay(opts, &order.trace, objects, &lto.named_inputs(), lazy);
    if opts.why_extract.is_some() {
        bald_wasm_why_replay::rewrite(
            bald_wasm_why_replay::Input {
                opts,
                events: &order.trace,
                selected: &order.extractions,
                symbol: &|id| names.get(id),
                objects,
                bitcode: &lto.named_inputs(),
                lazy,
                members,
                bitcode_members,
            },
            extraction_rows,
        );
    }
    *report_order = order.extractions;
    // Bitcode is compiled by now, its generated objects defining its names.
    *unreached = (order.unreached.into_iter()).filter(|&member| members[member].is_some()).collect();
    extract_as_wasm_ld(active, members, unreached);
    let first = |position: &dyn Fn(usize) -> usize| {
        (order.first_definitions.iter())
            .filter_map(|&(id, object)| {
                let symbol =
                    (symbols.get(object).iter()).find(|symbol| symbol.definition && symbol.id as usize == id)?;
                Some((position(object), symbol.index as usize))
            })
            .collect()
    };
    if order.list.iter().enumerate().all(|(i, &object)| i == object) {
        *first_definitions = first(&|object| object);
        return None;
    }
    let mut position = vec![0; objects.len()];
    for (index, &object) in order.list.iter().enumerate() {
        position[object] = index;
    }
    *first_definitions = first(&|object| position[object]);
    // Follow each cycle of the permutation with swaps, in place.
    let mut done = vec![false; objects.len()];
    for start in 0..objects.len() {
        let mut index = start;
        while !done[index] {
            done[index] = true;
            let source = order.list[index];
            if source == start {
                break;
            }
            objects.swap(index, source);
            active.swap(index, source);
            index = source;
        }
    }
    for object in &mut lto.generated {
        *object = position[*object];
    }
    // Select COMDATs in wasm-ld's parse order. Only objects whose selection
    // changes are revisited; a selected group's first entry is kept.
    let mut selected = HashSet::new();
    let mut changed = Vec::new();
    for &object in &order.parse {
        let index = position[object];
        let o = &objects[index];
        if !active[index] {
            continue;
        }
        let mut discarded = HashSet::new();
        let mut differs = false;
        for group in &o.comdats {
            let discard = o.rejected_comdats.contains(group.name) || !selected.insert(group.name);
            if discard {
                discarded.insert(group.name);
            }
            differs |= o.comdat_discarded(group).is_some_and(|old| old != discard);
        }
        if differs {
            changed.push((index, discarded));
        }
    }
    for (index, mut discarded) in changed {
        select_comdats(&mut objects[index..=index], &active[index..=index], &mut discarded);
    }
    Some(order.list)
}
