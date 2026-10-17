use anyhow::Result;
use bald_wasm_archive::archive::Lazy;
use bald_wasm_archive::archive::pending::{Pending, scoped};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_inputs::inputs::{ArchivePool, PARSE_MIN_BYTES};
use bald_wasm_load_order::load_order;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use bald_wasm_parse::parse;
use bald_wasm_reports::reports;
use bald_wasm_select::select::{
    definitions, keep_first_definitions, record_definition, select_comdats,
};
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
    pub stubs: HashMap<String, Vec<String>>,
    pub active: Vec<bool>,
    pub archive_pool: Option<ArchivePool>,
    pub defs: Definitions<'a>,
    pub duplicate_warnings: Vec<String>,
    pub extraction_rows: Vec<(String, String, String)>,
    pub lazy: Vec<Lazy<'a>>,
    pub lto_rounds: Vec<bald_wasm_lto::replay::Round>,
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
        input_names,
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
    // --why-extract rows, each with its member.
    let mut extraction_rows = Vec::new();
    let mut referrers = reports::Referrers::default();
    let mut active = vec![true; objects.len()];
    // What wasm-ld's load order replays: each object's global symbols, and
    // the object each selected member became.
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
    let mut extraction =
        bald_wasm_archive_index::order(&names, provider_names, &lazy, &member_definitions)?;
    // Original input order is immutable across generated-object replacement.
    // Native/COMDAT winners are not: those must still be rebuilt on retirement.
    let input_order: HashMap<String, usize> =
        if lto.dirty || lazy.iter().any(|m| bald_llvm_lto::is_bitcode(m.bytes)) {
            let mut order = HashMap::new();
            for (index, name) in input_names.iter().enumerate() {
                order.entry(name.to_string()).or_insert(index);
            }
            order
        } else {
            HashMap::new()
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
    // Whether a name was defined twice, so that its winner can depend on order.
    let mut duplicate_definitions = false;
    let mut referenced = Vec::new();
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
    let mut parsed_members =
        Pending::new(parse_pool.map_or(0, |pool| pool.current_num_threads().saturating_mul(2)));
    // Members wasm-ld extracts that selection missed, last first, each with
    // the name that extracts it; they are selected before any other.
    let mut unselected: Vec<(usize, usize)> = Vec::new();
    // The name each selected member was selected for.
    let mut selected_for = vec![None; lazy.len()];
    let mut wraps = wrap::Wraps::default();
    let resolved = scoped(parse_pool.map(|pool| &**pool), |scope| {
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
                while wraps.next(opts, |name| {
                    wrap::in_objects(&objects, &active, name)
                        || shared_definitions.contains_key(name)
                }) {}
                let mut duplicate_warnings = Vec::new();
                let (defs, variants) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut duplicate_warnings,
                    &lto,
                    archive_pool.as_deref(),
                    &[],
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
                symbol_ids.start(i);
                for (si, s) in o.symbols.iter().enumerate() {
                    if s.undefined() && !s.weak() {
                        let id = names.intern(s.name);
                        symbol_ids.push(i, load_order::Symbol::new(id, si, false));
                        if native.reference(id)? {
                            referenced.push(id);
                        }
                    } else if !s.undefined() && !s.local() && s.kind != 3 && !o.discarded(s) {
                        let id = if preinterned {
                            let id = provider_ids
                                .as_mut()
                                .unwrap()
                                .next()
                                .expect("validated provider definition");
                            symbol_ids.push(i, load_order::Symbol::new(id, si, true));
                            if retained_definitions.is_none() {
                                continue;
                            }
                            id
                        } else {
                            let id = names.intern_input(s.name);
                            symbol_ids.push(i, load_order::Symbol::new(id, si, true));
                            native.add_definitions([id])?;
                            needed.remove(&id);
                            id
                        };
                        if let Some(slots) = &mut retained_definitions {
                            duplicate_definitions |= slots.get(id).is_some_and(Option::is_some);
                            if record_definition(slots, id, &objects, opts, &lto, (i, si)).is_none()
                            {
                                retained_definitions = None;
                            }
                        }
                    }
                }
            }
            processed = objects.len();
            preinterned_object = None;
            preinterned_member = None;
            let unresolved = |n: usize, names: &bald_wasm_names::names::Names<'_>| {
                !native.is_defined(n)
                    && (shared_definitions.is_empty()
                        || !shared_definitions.contains_key(names.get(n)))
            };
            if incremental_needed && queue.exact() && runtime.needed.is_empty() && !lto.dirty {
                // Definitions leave the frontier as they are added. Admit only
                // new references, and select without rescanning the frontier.
                let fresh: Vec<_> = roots[roots_cursor..]
                    .iter()
                    .map(|n| names.intern(n))
                    .collect();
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
                needed.retain(|&n| {
                    unresolved(n, &names) && !(wrapping && lto.has_extraction_definition(n))
                });
                queue.rebuild(&extraction, &needed);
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
                    if !native.is_defined(id) && needed.insert(id) {
                        queue.push(&extraction, id);
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
            // A speculative member can stop being needed after an earlier member
            // supplies its symbols. Refill for the next selected member instead of
            // letting that unused cached result disable all later parallel parses.
            let forced = std::iter::from_fn(|| unselected.pop())
                .find(|&(member, _)| extraction.select_member(member));
            let selected_member = match forced {
                Some((member, id)) => {
                    selected_for[member] = Some(id);
                    Some(member)
                }
                None => {
                    (queue.select(&mut extraction, |id| needed.contains(&id))).inspect(|&member| {
                        selected_for[member] = (member_definitions[member].iter().copied())
                            .find(|id| needed.contains(id));
                    })
                }
            };
            bald_wasm_archive_prefetch::prefetch(bald_wasm_archive_prefetch::Prefetch {
                pool: parse_pool.map(|pool| &**pool),
                scope,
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
                        None => member
                            .definitions()
                            .find(|n| needed.contains(&names.intern(n)))
                            .unwrap(),
                    }
                    .to_owned();
                    let (inputs, positions) = (lto.named_inputs(), &bitcode_positions);
                    let reference =
                        referrers.first(&objects, &active, &inputs, positions, opts, &symbol);
                    extraction_rows.push((index, (reference, member.name.to_owned(), symbol)));
                }
                if bald_llvm_lto::is_bitcode(member.bytes) {
                    member_bitcode[index] = Some(lto.input_count());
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
                    // The parse error already names the member.
                    let mut object = parsed_members.remove(&index).unwrap_or_else(|| {
                        parse::parse_for_link(opts, member.name.to_owned(), member.bytes)
                    })?;
                    object.lazy = true;
                    reports::parsed(opts, &object);
                    if object.comdats.is_empty() && opts.wrap.is_empty() {
                        // The provider scan already interned these exact native
                        // definitions. Full parsing has now validated the member;
                        // no COMDAT can discard or change its definition set.
                        native.add_definitions(member_definitions[index].iter().copied())?;
                        member_definitions[index]
                            .iter()
                            .for_each(|id| _ = needed.remove(id));
                        preinterned_object = Some(objects.len());
                        preinterned_member = Some(index);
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
                        lto.dirty = true;
                    }
                }
            } else if wraps.next(opts, |name| {
                names.find(name).is_some_and(|id| {
                    needed.contains(&id) || extraction.first_unselected_provider(&id).is_some()
                }) || lto.has_symbol(name)
                    || shared_definitions.contains_key(name)
                    || wrap::in_objects(&objects, &active, name)
            }) {
                for id in wrappers.decide(&wraps.wrapped, &mut names, &mut needed, unresolved) {
                    queue.push(&extraction, id);
                }
            } else if lto.dirty {
                use bald_wasm_archive_lto::{Action, Round};
                let (first_met, order) = first_met(Sources {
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
                    wrapped: &wraps.wrapped,
                });
                if !order.unselected.is_empty() {
                    unselected.extend(order.unselected.into_iter().rev());
                    continue;
                }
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
                        for object in lto.generated.drain(..) {
                            active[object] = false;
                        }
                        lto.dirty = false;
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
                    input_order: &input_order,
                    first_met: &first_met,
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
                            (native.is_defined(id)
                                || shared_definitions.contains_key(names.get(id)))
                                && extraction.first_unselected_provider(&id).is_some()
                        })
                };
                if (member_objects.iter().any(Option::is_some) || contested())
                    && let Some(order) = wasm_ld_order(Reorder {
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
                let mut duplicate_warnings = Vec::new();
                if let Some(slots) = retained_definitions {
                    let mut defs = Definitions::Interned { names, slots };
                    keep_first_definitions(&objects, &lto, &mut defs, &first_definitions);
                    break (defs, BTreeMap::new(), duplicate_warnings);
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
                break (defs, variants, duplicate_warnings);
            }
        };
        Ok::<_, anyhow::Error>(Some(resolved))
    })?;
    let Some((defs, variants, duplicate_warnings)) = resolved else {
        return Ok(None);
    };
    Ok(Some(Resolved {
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
    wrapped: &'x [String],
}
/// Replay wasm-ld's load order, with `generated` LTO objects last.
fn replay(
    sources: &Sources<'_, '_>,
    generated: &[usize],
    mut spelled: Option<&mut Vec<String>>,
) -> load_order::Order {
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
        wrapped,
    } = sources;
    // wasm-ld's references after the inputs: -u, --export-if-defined and
    // --export through a string set, the entry, the destructor dispatcher
    // when nothing uses the constructors, then wrapping, in command-line
    // order.
    let ctors = "__wasm_call_ctors";
    let exports = load_order::string_set_order(
        opts.export_if_defined
            .iter()
            .chain(&opts.exports)
            .map(String::as_str),
    );
    let mut roots: Vec<&str> = opts.undefined.iter().map(String::as_str).collect();
    roots.extend(&exports);
    if !opts.relocatable {
        roots.extend(opts.entry.as_deref());
        let ctors_used = names
            .find(ctors)
            .is_some_and(|id| symbols.all().iter().any(|symbol| symbol.id as usize == id));
        if !opts.shared
            && !ctors_used
            && opts.entry.as_deref() != Some(ctors)
            && !exports.contains(&ctors)
        {
            roots.push("__wasm_call_dtors");
        }
    }
    let wrapped: Vec<_> = wrapped
        .iter()
        .flat_map(|name| [format!("__real_{name}"), format!("__wrap_{name}")])
        .collect();
    roots.extend(wrapped.iter().map(String::as_str));
    let roots: Vec<_> = roots
        .into_iter()
        .filter_map(|name| names.find(name))
        .collect();
    // Bitcode symbols in libLTO's order; names nothing else spells cannot
    // extract a member. `spelled` collects bitcode definitions of such names,
    // given IDs after the interned ones, when asked.
    let mut bitcode = load_order::Symbols::default();
    let mut spelled_ids = HashMap::new();
    for (file, symbols) in lto.input_symbols().enumerate() {
        bitcode.start(file);
        for (name, flags) in symbols.iter().filter(|(_, flags)| flags & 0x700 != 0x500) {
            let definition = flags & 0x700 != 0x400;
            let id = match std::str::from_utf8(name)
                .ok()
                .and_then(|name| names.find(name))
            {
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
            bitcode.push(file, load_order::Symbol::new(id, 0, definition));
        }
    }
    // A library defines, at its position, the names no earlier one does.
    let mut libraries: Vec<_> = (shared.1.iter()).map(|&at| (at, Vec::new())).collect();
    for (name, &library) in shared.0 {
        libraries[library].1.extend(names.find(name));
    }
    bald_wasm_load_order::reuse::order(
        &load_order::Input {
            eager,
            positions,
            definitions,
            provider: &|id| match &providers.providers {
                bald_archive_providers::IdProviders::Single(providers) => providers
                    .get(id)
                    .copied()
                    .filter(|&member| member != usize::MAX),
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
fn first_met(sources: Sources<'_, '_>) -> (HashMap<String, Option<usize>>, load_order::Order) {
    let mut spelled = Vec::new();
    let mut order = replay(&sources, &[], Some(&mut spelled));
    let objects = sources.active.len();
    let interned = sources.names.symbol_count();
    let first = (std::mem::take(&mut order.contested).into_iter())
        .filter(|&(_, first)| first < objects + sources.lto.input_count())
        .map(|(id, first)| {
            let name = match id.checked_sub(interned) {
                Some(index) => spelled[index].clone(),
                None => sources.names.get(id).to_owned(),
            };
            (name, first.checked_sub(objects))
        })
        .collect();
    (first, order)
}
/// Activate the selected members' objects wasm-ld extracts and deactivate
/// the others.
fn extract_as_wasm_ld(active: &mut [bool], members: &[Option<usize>], unreached: &[usize]) {
    for &object in members.iter().flatten() {
        active[object] = true;
    }
    for &member in unreached {
        if let Some(object) = members[member] {
            active[object] = false;
        }
    }
}
/// Put the objects in the order wasm-ld lists them, with COMDATs selected in
/// its parse order. Returns the old index of each object when the order
/// changed.
fn wasm_ld_order(input: Reorder<'_, '_>) -> Option<Vec<usize>> {
    let Reorder {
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
            wrapped,
        },
        &lto.generated,
        None,
    );
    if !order.unselected.is_empty() {
        *unselected = order.unselected;
        return None;
    }
    // Bitcode is compiled by now, its generated objects defining its names.
    *unreached = (order.unreached.into_iter())
        .filter(|&member| members[member].is_some())
        .collect();
    extract_as_wasm_ld(active, members, unreached);
    let first = |position: &dyn Fn(usize) -> usize| {
        (order.first_definitions.iter())
            .filter_map(|&(id, object)| {
                let symbol = (symbols.get(object).iter())
                    .find(|symbol| symbol.definition && symbol.id as usize == id)?;
                Some((position(object), symbol.index as usize))
            })
            .collect()
    };
    if order
        .list
        .iter()
        .enumerate()
        .all(|(i, &object)| i == object)
    {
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
            let discard = !selected.insert(group.name);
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
        select_comdats(
            &mut objects[index..=index],
            &active[index..=index],
            &mut discarded,
        );
    }
    Some(order.list)
}
/// Move the recorded definitions to the new object indices. When a name was
/// defined twice, record them again in the new order instead, where equally
/// strong ones keep the first; the recorded IDs make that a cheap replay.
#[allow(clippy::too_many_arguments)]
fn replay_definitions<'a>(
    slots: &mut Vec<Option<(&'a str, (usize, usize))>>,
    order: &[usize],
    duplicates: bool,
    symbols: &load_order::Symbols,
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    lto: &bald_wasm_lto::lto::Lto,
) -> Option<()> {
    if !duplicates {
        // Each name has one definition: follow the moved objects' own.
        for (index, &old) in order
            .iter()
            .enumerate()
            .filter(|(index, old)| index != *old)
        {
            for symbol in symbols.get(old).iter() {
                if symbol.definition
                    && let Some((_, definition)) = &mut slots[symbol.id as usize]
                    && *definition == (old, symbol.index as usize)
                {
                    definition.0 = index;
                }
            }
        }
        return Some(());
    }
    // Clear only the recorded names, then record them again.
    for symbol in symbols.all().iter().filter(|symbol| symbol.definition) {
        slots[symbol.id as usize] = None;
    }
    for (index, &old) in order.iter().enumerate() {
        if !active[index] {
            continue;
        }
        for symbol in symbols.get(old).iter() {
            if symbol.definition {
                record_definition(
                    slots,
                    symbol.id as usize,
                    objects,
                    opts,
                    lto,
                    (index, symbol.index as usize),
                )?;
            }
        }
    }
    Some(())
}
