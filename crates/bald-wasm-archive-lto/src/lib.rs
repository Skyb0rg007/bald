#![forbid(unsafe_code)]
pub mod imports;
pub mod order;
pub mod shared;
pub mod stubs;
use anyhow::Result;
use bald_wasm_archive::archive::Lazy;
use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_lto::lto::Lto;
use bald_wasm_names::names::Names;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use bald_wasm_select::select::{definitions, select_comdats};
use hashbrown::{HashMap, HashSet};
#[derive(Default)]
pub struct Runtime {
    libcalls: Option<std::vec::IntoIter<usize>>,
    /// Runtime extraction roots, replayed after inputs and before generated code.
    pub selected_roots: Vec<usize>,
    pub needed: HashSet<usize>,
}
pub enum Action {
    SelectMore,
    IndexOnly,
    Generated,
}
pub struct Round<'view, 'ctx, 'a> {
    pub opts: &'ctx Options,
    pub environment: bald_env::WorkerConfig,
    pub diagnostics: &'ctx bald_args_diagnostics::Diagnostics,
    pub storage: &'a bald_input_storage::LinkStorage,
    pub timer: &'view mut bald_timing::Timer,
    pub archive_pool: &'view Option<ArchivePool>,
    pub objects: &'view mut Vec<Object<'a>>,
    pub active: &'view mut Vec<bool>,
    pub lazy: &'view [Lazy<'a>],
    pub lto: &'view mut Lto<'a>,
    pub names: &'view mut Names<'a>,
    pub native: &'view mut bald_archive_extract::IdState,
    pub referenced: &'view mut Vec<usize>,
    pub processed: &'view mut usize,
    pub comdats: &'view mut HashSet<&'a str>,
    pub extraction: &'view bald_archive_providers::IdMemberOrder,
    pub shared_definitions: &'view HashMap<String, usize>,
    pub input_order: &'view HashMap<String, usize>,
    /// See bald_wasm_lto::lto::Resolution::first_met.
    pub first_met: &'view HashMap<String, Option<usize>>,
    pub shared_weak: &'view HashSet<String>,
    pub file_parse: &'view [usize],
    pub bitcode_parse: &'view [usize],
    pub roots: &'view [String],
    pub runtime: &'view mut Runtime,
}
pub fn compile(round: Round<'_, '_, '_>) -> Result<Action> {
    let Round {
        opts,
        environment,
        diagnostics,
        storage,
        timer,
        archive_pool,
        objects,
        active,
        lazy,
        lto,
        names,
        native,
        referenced,
        processed,
        comdats,
        extraction,
        shared_definitions,
        input_order,
        first_met,
        shared_weak,
        file_parse,
        bitcode_parse,
        roots,
        runtime,
    } = round;
    runtime.needed.clear();
    if runtime.libcalls.is_none() {
        // Native providers follow ordinary archive extraction after codegen.
        // Without lazy IR, no speculative runtime query can select a member.
        let pending = lazy
            .iter()
            .enumerate()
            .any(|(i, member)| !extraction.is_selected(i) && bald_llvm_lto::is_bitcode(member.bytes));
        let mut candidates: Vec<_> = if pending { lto.runtime_libcalls(None)? } else { Vec::new() }
            .into_iter()
            .filter_map(|name| {
                let id = names.find(&name)?;
                extraction
                    .first_unselected_provider(&id)
                    .is_some_and(|i| bald_llvm_lto::is_bitcode(lazy[i].bytes))
                    .then_some((name, id))
            })
            .collect();
        // LLD 23 visits its runtime-name set lexically. Sort only names
        // backed by lazy IR, without interning the other compiler libcalls.
        candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        runtime.libcalls = Some(candidates.into_iter().map(|(_, id)| id).collect::<Vec<_>>().into_iter());
    }
    // Visit runtime candidates in LLD order, resolving each extracted member
    // before considering the next name: it can define several libcalls.
    // Native and already defined providers retain ordinary archive rules.
    for id in runtime.libcalls.as_mut().unwrap() {
        if !native.is_defined(id)
            && !lto.has_extraction_definition(id)
            && !shared_definitions.contains_key(names.get(id))
            && extraction.first_unselected_provider(&id).is_some_and(|i| bald_llvm_lto::is_bitcode(lazy[i].bytes))
        {
            runtime.needed.insert(id);
            runtime.selected_roots.push(id);
            return Ok(Action::SelectMore);
        }
    }
    for index in lto.generated.drain(..) {
        active[index] = false;
    }
    // Retirement can make an earlier discarded native COMDAT eligible.
    // Rebuild both COMDAT selection and the extraction cache.
    *processed = 0;
    comdats.clear();
    native.clear();
    referenced.clear();
    for object in objects.iter_mut() {
        object.rejected_comdats.clear();
        // Wrapping is applied after archive/LTO closure. Refresh original IR
        // binding history here when a later round changes the selected inputs.
        object.redirected_imports.clear();
    }
    // Claim native groups when their file begins parsing, before any
    // archive member its references extract. Physical layout order can differ.
    let mut native_groups = HashSet::new();
    for &file in file_parse {
        if file < objects.len() && active[file] {
            objects[file].rejected_comdats = objects[file]
                .comdats
                .iter()
                .filter(|group| !native_groups.insert(group.name))
                .map(|group| group.name.to_owned())
                .collect();
        }
    }
    select_comdats(objects, active, &mut HashSet::new());
    // Recompute after retiring generated objects: the previous merged
    // symbol table can hide a native definition behind an LTO winner.
    let (native_defs, _) = definitions(objects, active, opts, &mut Vec::new(), lto, archive_pool.as_deref(), &[])?;
    let symbol_groups: Vec<HashMap<_, _>> = objects
        .iter()
        .map(|object| {
            object
                .comdats
                .iter()
                .flat_map(|group| {
                    group.entries.iter().map(|&(kind, index)| {
                        (
                            (
                                match kind {
                                    0 => 1,
                                    1 => 0,
                                    2 => 2,
                                    3 => 4,
                                    _ => 255,
                                },
                                index,
                            ),
                            group.name,
                        )
                    })
                })
                .collect()
        })
        .collect();
    let native = native_defs
        .iter()
        .filter(|(_, (oi, _))| active[*oi])
        .map(|(name, &(oi, si))| {
            let symbol = &objects[oi].symbols[si];
            (
                (*name).to_owned(),
                bald_wasm_lto::lto::NativeDefinition {
                    comdat: symbol_groups[oi].get(&(symbol.kind, symbol.index)).map(|name| (*name).to_owned()),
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
        .filter(|(i, m)| !extraction.is_selected(*i) && bald_llvm_lto::is_bitcode(m.bytes))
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
                .flat_map(|(_, o)| o.symbols.iter().filter(|s| !s.local()).map(|s| s.name.to_owned())),
        )
        .collect();
    imports::defined_before_constraints(objects, active, lto, input_order);
    timer.phase("wasm-lto-prepare");
    let mut parse_rank = vec![usize::MAX; objects.len() + lto.input_count()];
    for (rank, &file) in file_parse.iter().enumerate() {
        parse_rank[file] = rank;
    }
    let native_comdats = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(oi, object)| {
            let rank = parse_rank[oi];
            object
                .comdats
                .iter()
                .filter(|group| object.comdat_discarded(group) != Some(true))
                .map(move |group| (group.name.to_owned(), rank))
        })
        .collect();
    // LLVM may retain an earlier extern_weak declaration after merging IR.
    // Linker binding still includes every strong reference seen before LTO.
    let mut strong_references: HashSet<_> = lto
        .input_symbols()
        .flatten()
        .filter(|(_, flags)| flags & 0x700 == 0x400)
        .map(|(name, _)| name.to_vec())
        .collect();
    for object in objects.iter().zip(active.iter()).filter_map(|(o, &a)| a.then_some(o)) {
        strong_references.extend(
            object
                .symbols
                .iter()
                .filter(|s| s.undefined() && !s.weak() && !s.local())
                .map(|s| s.name.as_bytes().to_vec()),
        );
    }
    let generated = lto.compile(
        opts,
        // Reuse this link's bounded archive-pool policy, including its
        // environment override. Direct-only links use the common
        // topology policy; LLVM starts workers only for available tasks.
        archive_pool
            .as_ref()
            .map_or_else(|| bald_pool::threads(environment, opts.threads), |pool| pool.current_num_threads()),
        bald_wasm_lto::lto::Resolution {
            native: &native,
            native_comdats: &native_comdats,
            input_order,
            first_met,
            shared_weak,
            module_order: bitcode_parse,
            comdat_order: &parse_rank[objects.len()..],
            visible: &visible,
        },
        &skipped,
        diagnostics,
    )?;
    timer.phase("wasm-lto-adapter");
    for (object, active) in objects.iter_mut().zip(active.iter()) {
        if *active {
            object.rejected_comdats.extend(
                object
                    .comdats
                    .iter()
                    .filter(|group| lto.winning_comdats.contains(group.name))
                    .map(|group| group.name.to_owned()),
            );
        }
    }

    // Generated definitions can retire or disappear on later rounds.
    // Rebuild from authoritative native/IR state after the first LTO;
    // never retain speculative roots or pre-codegen references here.

    if opts.lto_adapter.index_only {
        return Ok(Action::IndexOnly);
    }
    for (index, bytes) in generated.into_iter().enumerate() {
        let bytes = storage.retain(bytes);
        lto.generated.push(objects.len());
        let mut object = bald_wasm_reports::reports::parse(opts, format!("<LTO object {index}>"), bytes)?;
        for symbol in &mut object.symbols {
            if symbol.undefined() && symbol.weak() && strong_references.contains(symbol.name.as_bytes()) {
                symbol.flags &= !1;
            }
        }
        objects.push(object);
        active.push(true);
    }
    for object in stubs::strong_references(lto, objects, active) {
        lto.generated.push(objects.len());
        objects.push(object);
        active.push(true);
    }
    Ok(Action::Generated)
}
