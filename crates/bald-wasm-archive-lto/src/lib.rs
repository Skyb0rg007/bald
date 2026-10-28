#![forbid(unsafe_code)]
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
    preselected: bool,
    pub needed: HashSet<usize>,
    candidates: Vec<(usize, usize)>,
    hint_cursor: usize,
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
        roots,
        runtime,
    } = round;
    if !runtime.preselected {
        runtime.preselected = true;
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
                runtime.needed.insert(id);
            }
        }
        let providers: HashSet<_> = runtime
            .needed
            .iter()
            .filter_map(|id| extraction.first_unselected_provider(id))
            .collect();
        let bytes: usize = providers.iter().map(|&i| lazy[i].bytes.len()).sum();
        let preselect = bald_wasm_lto::lto::preselect_runtime(lto.input_bytes(), bytes);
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
            runtime
                .candidates
                .extend(runtime.needed.iter().filter_map(|&id| {
                    extraction
                        .first_unselected_provider(&id)
                        .map(|member| (id, member))
                }));
        }
    }
    runtime.needed.clear();
    if !runtime.candidates.is_empty() && runtime.hint_cursor < lto.input_count() {
        // A newly selected helper can itself lower to another helper
        // (e.g. atan2 IR contains llvm.atan). Reuse the input frontier:
        // inspect each module's intrinsic hints only once before LTO.
        let hints: HashSet<_> = lto
            .runtime_libcalls(Some(runtime.hint_cursor))?
            .iter()
            .map(|name| names.intern(name))
            .collect();
        runtime.hint_cursor = lto.input_count();
        runtime.candidates.retain(|&(id, member)| {
            !extraction.is_selected(member)
                && !native.is_defined(id)
                && !lto.has_extraction_definition(id)
        });
        runtime.needed.extend(
            runtime
                .candidates
                .iter()
                .filter_map(|&(id, _)| hints.contains(&id).then_some(id)),
        );
        if !runtime.needed.is_empty() {
            return Ok(Action::SelectMore);
        }
    }
    // These were extraction hints, not user roots. Once closure is
    // reached, let LLVM discard unused helpers and do not use stale
    // hints to pull alternate providers after generated-object changes.
    runtime.candidates.clear();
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
    }
    select_comdats(objects, active, &mut HashSet::new());
    // Recompute after retiring generated objects: the previous merged
    // symbol table can hide a native definition behind an LTO winner.
    let (native_defs, _) = definitions(
        objects,
        active,
        opts,
        &mut Vec::new(),
        lto,
        archive_pool.as_deref(),
        &[],
    )?;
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
                    comdat: symbol_groups[oi]
                        .get(&(symbol.kind, symbol.index))
                        .map(|name| (*name).to_owned()),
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
                .flat_map(|(_, o)| {
                    o.symbols
                        .iter()
                        .filter(|s| !s.local())
                        .map(|s| s.name.to_owned())
                }),
        )
        .collect();
    timer.phase("wasm-lto-prepare");
    let native_comdats = objects
        .iter()
        .zip(active.iter())
        .filter(|(_, active)| **active)
        .flat_map(|(object, _)| {
            object
                .comdats
                .iter()
                .filter(|group| object.comdat_discarded(group) != Some(true))
                .map(|group| (group.name.to_owned(), input_order[&object.name]))
        })
        .collect();
    let generated = lto.compile(
        opts,
        // Reuse this link's bounded archive-pool policy, including its
        // environment override. Direct-only links use the common
        // topology policy; LLVM starts workers only for available tasks.
        archive_pool.as_ref().map_or_else(
            || bald_pool::threads(environment, opts.threads),
            |pool| pool.current_num_threads(),
        ),
        bald_wasm_lto::lto::Resolution {
            native: &native,
            native_comdats: &native_comdats,
            input_order,
            first_met,
            visible: &visible,
        },
        &skipped,
        diagnostics,
    )?;
    timer.phase("wasm-lto-adapter");
    for (object, active) in objects.iter_mut().zip(active.iter()) {
        if *active {
            object.rejected_comdats = object
                .comdats
                .iter()
                .filter(|group| lto.winning_comdats.contains(group.name))
                .map(|group| group.name.to_owned())
                .collect();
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
        objects.push(bald_wasm_reports::reports::parse(
            opts,
            format!("<LTO object {index}>"),
            bytes,
        )?);
        active.push(true);
    }
    Ok(Action::Generated)
}
