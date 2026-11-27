use crate::{Options, object::Import};
use anyhow::{Context, Result, ensure};
use bald_input_archive::display_name as member;
use bald_ragged_table::RaggedTable;
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{uint, uint_len};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_resolution::link::function_type_index;
use hashbrown::{HashMap, HashSet};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

pub struct Image<'ctx, 'a> {
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub commons: BTreeMap<(usize, usize), (u64, u64)>,
    pub constructors: Vec<(u32, (usize, usize))>,
    /// Where memory layout provisionally put `__wasm_call_ctors`; the
    /// final index, if it is emitted, is [`Layout::ctors_id`].
    pub ctors_id: u32,
    pub data: Vec<(usize, usize)>,
    pub data_addrs: RaggedTable<Option<u64>>,
    pub data_end: u64,
    pub defs: Definitions<'a>,
    pub dtors: Option<(usize, usize)>,
    pub dynamic_got: BTreeMap<(usize, usize), u32>,
    pub element_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub features: BTreeSet<String>,
    pub function_ids: RaggedTable<Option<u32>>,
    pub functions: Vec<(usize, usize)>,
    pub global_imports: Vec<Import<'a>>,
    pub imports: Vec<(Import<'a>, u32)>,
    pub init_flag: u64,
    pub initial: u64,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub live_globals: Vec<(usize, usize)>,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub maximum: Option<u64>,
    pub memory64: bool,
    pub objects: &'ctx Vec<bald_wasm_object::object::Object<'a>>,
    pub opts: &'ctx Options,
    pub passive_data: Vec<(usize, usize)>,
    pub passive_elements: Vec<(usize, usize, &'ctx bald_wasm_const_expr::Element)>,
    pub passive_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub pointer_type: u8,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub retained_dwarf: Vec<bool>,
    pub runtime_exports: BTreeSet<String>,
    pub signature_stubs: hashbrown::HashSet<(usize, usize)>,
    pub stack_top: u64,
    pub strings: bald_wasm_strings::strings::Strings,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_global_ids: hashbrown::HashMap<bald_wasm_options::SyntheticGlobal, u32>,
    pub synthetic_globals: Vec<(bald_wasm_options::SyntheticGlobal, bool)>,
    pub synthetic_object: usize,
    pub table64: bool,
    pub tag_imports: Vec<(Import<'a>, u32)>,
    pub timer: &'ctx mut bald_timing::Timer,
    pub tls_alignment: u32,
    pub tls_base: u64,
    pub tls_id: Option<u32>,
    pub tls_size: u64,
    pub tls_type: u32,
    pub type_maps: Vec<Vec<u32>>,
    pub types: bald_wasm_types::types::Types,
    pub values: bald_wasm_values::values::SymbolValues,
    pub void_type: u32,
    pub want_ctors: bool,
    pub weak_functions: Vec<bald_wasm_object::object::Stub>,
    pub weak_start: u32,
}

pub struct Layout<'a> {
    pub initialize_imported_bss: bool,
    pub signature_stub_ids: HashSet<u64>,
    pub table_functions: Vec<u64>,
    pub got: BTreeMap<Ref, u32>,
    pub local_got_count: u32,
    pub table_size: u64,
    pub import_table: bool,
    pub tables: bald_wasm_tables::tables::Tables<'a>,
    pub table_ids: bald_wasm_values::values::TableIndices,
    /// Each synthetic function's index, present only when it is emitted.
    pub ctors_id: Option<u32>,
    pub wrappers: Vec<(u32, Vec<u8>)>,
    pub wrapper_ids: HashMap<Ref, u32>,
    pub synthetic_wrapper_ids: HashMap<bald_wasm_options::SyntheticFunction, u32>,
    pub init_memory_id: Option<u32>,
    pub data_relocs_id: Option<u32>,
    pub global_relocs_id: Option<u32>,
    pub start_id: Option<u32>,
    pub function_count: u32,
    pub code_offsets: bald_wasm_compress::compress::locations::Locations,
    pub code_offset: u32,
    pub custom_strings: bald_wasm_strings::strings::Strings,
    pub custom_offsets: HashMap<Ref, u32>,
    pub custom_sizes: BTreeMap<String, u32>,
}
pub fn prepare<'ctx, 'a>(mut input: Image<'ctx, 'a>) -> Result<(Image<'ctx, 'a>, Layout<'a>)> {
    let Image {
        ref active,
        ref commons,
        ref constructors,
        mut ctors_id,
        ref data,
        ref defs,
        dtors,
        ref dynamic_got,
        ref element_ids,
        ref exports,
        ref features,
        ref mut functions,
        ref mut function_ids,
        ref global_imports,
        ref live_globals,
        ref libraries,
        objects,
        opts,
        ref passive_ids,
        ref resolution_cache,
        ref retained_dwarf,
        ref signature_stubs,
        ref symbols,
        ref synthetic_globals,
        table64,
        ref mut timer,
        mut tls_id,
        tls_type,
        void_type,
        ref runtime_exports,
        ref type_maps,
        ref mut values,
        want_ctors,
        ref weak_functions,
        mut weak_start,
        ..
    } = input;
    let resolve = |r| resolution_cache.resolve(r, || bald_wasm_resolution::link::resolve(objects, defs, r));
    // wasm-ld always defines __wasm_call_ctors, and keeps it without
    // garbage collection.
    let emit_ctors = want_ctors || !constructors.is_empty() || (!opts.gc && !opts.relocatable());
    let initialize_imported_bss = opts.import_memory.is_some()
        && !opts.emit_relocs
        && features.contains("bulk-memory")
        && (!commons.is_empty()
            || data.iter().any(|&(oi, di)| {
                let d = &objects[oi].data[di];
                objects[oi].data_names[di].starts_with(".bss") && d.bytes.iter().all(|&b| b == 0)
            }));
    // As in wasm-ld, shared memory initializes its data once, when there is
    // any; imported memory clears its BSS.
    // With cooperative threading, it initializes the main thread's TLS.
    let emit_memory_init = (opts.shared_memory() && !(data.is_empty() && commons.is_empty()))
        || initialize_imported_bss
        || (opts.cooperative_threading() && data.iter().any(|&(oi, di)| objects[oi].data[di].tls));
    // As in current wasm-ld, __wasm_apply_data_relocs exists only when it
    // applies a relocation: to PIC data (but TLS data under shared memory,
    // which __wasm_init_tls relocates), or a dynamic data import stored in
    // non-PIC data.
    let emit_data_relocs = (opts.apply_data_relocs() || !libraries.is_empty())
        && data.iter().any(|&(oi, di)| {
            let d = &objects[oi].data[di];
            objects[oi].relocs(d).iter().any(|rel| {
                if opts.pic() {
                    !(opts.multithreaded() && d.tls) && matches!(rel.kind, 2 | 5 | 16 | 19)
                } else {
                    !(opts.multithreaded() && d.tls)
                        && matches!(rel.kind, 2 | 5 | 16 | 19)
                        && dynamic_got.contains_key(&resolve((oi, rel.index())))
                }
            })
        });
    let emit_global_relocs = opts.pic()
        && (opts.startup_tls_base(synthetic_globals)
            || functions
                .iter()
                .map(|&(oi, ci)| (oi, &objects[oi].code[ci]))
                .chain(data.iter().map(|&(oi, di)| (oi, &objects[oi].data[di])))
                .chain(live_globals.iter().map(|&(oi, gi)| (oi, &objects[oi].defined_globals[gi])))
                .any(|(oi, chunk)| {
                    objects[oi].relocs(chunk).iter().any(|r| {
                        if !matches!(r.kind, 7 | 13) {
                            return false;
                        }
                        let target = resolve((oi, r.index()));
                        matches!(objects[target.0].symbols[target.1].kind, 0 | 1) && !dynamic_got.contains_key(&target)
                    })
                }));
    let prefix_count = u32::from(emit_ctors)
        + u32::from(tls_id.is_some())
        + weak_functions.len() as u32
        + u32::from(emit_memory_init)
        + u32::from(emit_data_relocs)
        + u32::from(emit_global_relocs) * (1 + u32::from(emit_memory_init));
    let mut signature_prefix = 0;
    if !signature_stubs.is_empty() {
        let synthetic: HashSet<_> = signature_stubs
            .iter()
            .map(|&(oi, si)| (oi, objects[oi].symbols[si].index as usize - objects[oi].imports.len()))
            .collect();
        functions.sort_by_key(|r| !synthetic.contains(r));
        signature_prefix = functions.iter().take_while(|r| synthetic.contains(*r)).count();
    }
    let imported = input.imports.len() as u32;
    let old_weak_start = weak_start;
    let old_tls_id = tls_id;
    let old_ctors_id = ctors_id;
    ctors_id = imported;
    tls_id = tls_id.map(|_| imported + u32::from(emit_ctors));
    let signature_start = imported + u32::from(emit_ctors) + u32::from(tls_id.is_some());
    weak_start = signature_start + signature_prefix as u32;
    let reserved_prefix = u32::from(!opts.gc && !opts.relocatable());
    if prefix_count != reserved_prefix || !signature_stubs.is_empty() {
        for (index, &(oi, ci)) in functions.iter().enumerate() {
            function_ids[oi][ci] = Some(if index < signature_prefix {
                signature_start + index as u32
            } else {
                imported + prefix_count + index as u32
            });
        }
        for &r in symbols {
            let symbol = &objects[r.0].symbols[r.1];
            if symbol.kind != 0 {
                continue;
            }
            let Some(&old) = values.get(&r) else {
                continue;
            };
            let new = if !symbol.undefined() {
                function_ids[r.0][symbol.index as usize - objects[r.0].imports.len()].map(u64::from)
            } else if old == u64::from(old_ctors_id) && symbol.name == "__wasm_call_ctors" {
                Some(u64::from(ctors_id))
            } else if old_tls_id.is_some_and(|id| old == u64::from(id)) && symbol.name == "__wasm_init_tls" {
                tls_id.map(u64::from)
            } else if (u64::from(old_weak_start)..u64::from(old_weak_start) + weak_functions.len() as u64)
                .contains(&old)
            {
                Some(old - u64::from(old_weak_start) + u64::from(weak_start))
            } else {
                None
            };
            if let Some(new) = new {
                values.insert(r, new);
            }
        }
    }
    // LLD creates the data relocator before memory initialization; the global
    // relocator and combined start function follow both.
    let data_relocs_id = weak_start + weak_functions.len() as u32;
    let init_memory_id = data_relocs_id + u32::from(emit_data_relocs);
    let global_relocs_id = init_memory_id + u32::from(emit_memory_init);
    let wrapper_start = imported + prefix_count + functions.len() as u32;
    let emitted_ctors = emit_ctors.then_some(ctors_id);
    let command = !want_ctors && (!constructors.is_empty() || dtors.is_some());
    let dtor = || dtors.map(|dtor| u32::try_from(values[&dtor])).transpose();
    let mut wrappers = Vec::new();
    let mut wrapper_ids = HashMap::new();
    if command {
        for &r in exports.values() {
            if objects[r.0].symbols[r.1].kind != 0 || wrapper_ids.contains_key(&r) {
                continue;
            }
            let input_ty = function_type_index(objects, r)?;
            let ty = type_maps[r.0][input_ty as usize];
            let params = objects[r.0].type_info.function(input_ty)?.params().len() as u32;
            let body = wrapper_body(emitted_ctors, params, values[&r].try_into()?, dtor()?);
            wrapper_ids.insert(r, wrapper_start + wrappers.len() as u32);
            wrappers.push((ty, body));
        }
    }
    let synthetic_tls = command && tls_id.is_some() && runtime_exports.contains("__wasm_init_tls");
    let synthetic_data = command && emit_data_relocs;
    let mut synthetic_wrapper_ids = HashMap::new();
    for (function, target, ty, params) in [
        (bald_wasm_options::SyntheticFunction::InitTls, tls_id.filter(|_| synthetic_tls), tls_type, 1),
        (bald_wasm_options::SyntheticFunction::ApplyDataRelocs, synthetic_data.then_some(data_relocs_id), void_type, 0),
    ] {
        if let Some(target) = target {
            let body = wrapper_body(emitted_ctors, params, target, dtor()?);
            synthetic_wrapper_ids.insert(function, wrapper_start + wrappers.len() as u32);
            wrappers.push((ty, body));
        }
    }
    // As in wasm-ld, table slots and GOT entries follow the first reference,
    // walking each object's functions and then its data segments.
    let mut table_data: Vec<_> =
        data.iter().copied().filter(|&(oi, di)| objects[oi].data[di].needs_table_or_got()).collect();
    table_data.sort_unstable();
    let mut table_code =
        functions.iter().copied().filter(|&(oi, ci)| objects[oi].code[ci].needs_table_or_got()).peekable();
    let mut table_data = table_data.into_iter().peekable();
    let chunks = std::iter::from_fn(|| {
        let next_code = table_code.peek().map(|&(oi, _)| oi);
        match (next_code, table_data.peek()) {
            (Some(code), Some(&(data, _))) if data < code => {
                table_data.next().map(|(oi, di)| (oi, &objects[oi].data[di]))
            }
            (Some(_), _) => table_code.next().map(|(oi, ci)| (oi, &objects[oi].code[ci])),
            (None, _) => table_data.next().map(|(oi, di)| (oi, &objects[oi].data[di])),
        }
    })
    .chain(live_globals.iter().map(|&(oi, gi)| (oi, &objects[oi].defined_globals[gi])));
    let signature_stub_ids: HashSet<_> = signature_stubs.iter().filter_map(|r| values.get(r).copied()).collect();
    // As in wasm-ld, a missing function's address is null unless its stub
    // has a table slot (see bald-wasm-imports).
    let weak_end = weak_start + weak_functions.partition_point(|stub| !stub.slot) as u32;
    let is_stub = |value: u64| {
        (u64::from(weak_start)..u64::from(weak_end)).contains(&value) || signature_stub_ids.contains(&value)
    };
    let mut table_functions = Vec::new();
    let mut got = dynamic_got.clone();
    let mut local_got_count = 0;
    // Both tables depend on the same live relocations. Preserve their input
    // order in one walk, without materializing a temporary list of chunks.
    let mut tabled = HashSet::new();
    let mut imported_slots = HashMap::new();
    let mut undefined_slots = HashMap::new();
    for (i, chunk) in chunks.filter(|(_, chunk)| chunk.needs_table_or_got()) {
        for r in objects[i].relocs(chunk) {
            let got_function = matches!(r.kind, 7 | 13) && objects[i].symbols[r.index()].kind == 0;
            if matches!(r.kind, 1 | 2 | 12 | 18 | 19 | 24) || got_function {
                // A function the loader's GOT.func import serves needs no
                // table slot, even when a call gives it an index: wasm-ld
                // leaves it out of the table and of dylink.0's table size.
                // PIC data takes such a function's address from that import
                // too, in __wasm_apply_data_relocs.
                let served = got_function
                    || ((opts.pic() || opts.import_dynamic() || !libraries.is_empty()) && matches!(r.kind, 2 | 19));
                let target = resolve((i, r.index()));
                if let Some(&value) = values.get(&target)
                    && !is_stub(value)
                    && !(served && dynamic_got.contains_key(&target))
                    && if objects[target.0].symbols[target.1].undefined() {
                        let slot = opts.table_base + table_functions.len() as u64;
                        let name = objects[target.0].symbols[target.1].name;
                        let first = match undefined_slots.entry(name) {
                            hashbrown::hash_map::Entry::Vacant(entry) => {
                                entry.insert(slot);
                                true
                            }
                            hashbrown::hash_map::Entry::Occupied(_) => false,
                        };
                        imported_slots.insert(target, undefined_slots[&name]);
                        first
                    } else {
                        tabled.insert(value)
                    }
                {
                    table_functions.push(value);
                }
            }
            if matches!(r.kind, 7 | 13) {
                let r = resolve((i, r.index()));
                if matches!(objects[r.0].symbols[r.1].kind, 0 | 1) {
                    let index = global_imports.len() as u32
                        + synthetic_globals.len() as u32
                        + live_globals.len() as u32
                        + local_got_count;
                    if let Entry::Vacant(entry) = got.entry(r) {
                        entry.insert(index);
                        local_got_count += 1;
                    }
                }
            }
        }
    }
    for &(oi, gi) in live_globals {
        for reference in &objects[oi].global_refs[gi] {
            if reference.kind == 0 {
                let si = objects[oi].global_symbol(gi, reference)?;
                let value = values[&resolve((oi, si))];
                if tabled.insert(value) {
                    table_functions.push(value);
                }
            }
        }
    }
    let table_size =
        opts.table_base.checked_add(table_functions.len().try_into()?).context("function table size overflow")?;
    ensure!(table64 || table_size <= u64::from(u32::MAX), "32-bit function table size overflow");
    // Like wasm-ld, an object that names the table through a symbol needs
    // it only while that symbol is live; dead code's uses do not keep it.
    // Older (MVP) objects import it without any table symbol, and always
    // keep it. Only links without table entries get this far.
    let need_table = opts.export_table
        || !table_functions.is_empty()
        || symbols.iter().any(|&(oi, si)| {
            let s = &objects[oi].symbols[si];
            s.kind == 5 && s.name == bald_wasm_types::table_type::INDIRECT
        })
        || objects.iter().enumerate().any(|(i, o)| {
            active[i]
                && o.tables.iter().any(|t| t.name == bald_wasm_types::table_type::INDIRECT)
                && !o.symbols.iter().any(|s| s.kind == 5)
        });
    // Like wasm-ld, --import-table imports the table only when something
    // uses it.
    let import_table = opts.import_table && need_table;
    // Ordinary LLVM tables use only the reserved ABI symbol. Build the name
    // map again only for application-owned imports needing spelling inheritance.
    let table_names = symbols
        .iter()
        .any(|&(oi, si)| {
            let s = &objects[oi].symbols[si];
            s.kind == 5 && s.undefined() && s.name != bald_wasm_types::table_type::INDIRECT
        })
        .then(|| bald_wasm_import_names::import_names(objects, active, defs))
        .transpose()?;
    let tables = crate::tables::Tables::layout(
        objects,
        symbols,
        type_maps,
        table_names.as_ref(),
        need_table.then_some((
            import_table,
            bald_wasm_types::table_type::TableType {
                element: 0x70,
                wide: table64,
                minimum: table_size,
                maximum: (!import_table && !opts.growable_table).then_some(table_size),
            },
        )),
    )?;
    if tables.indirect.is_some_and(|index| index != 0) {
        for (i, o) in objects.iter().enumerate() {
            ensure!(
                !active[i]
                    || !o.tables.iter().any(|t| t.name == bald_wasm_types::table_type::INDIRECT)
                    || o.symbols.iter().any(|s| s.kind == 5),
                "object without reference-types conflicts with imported table: {}",
                member(&o.name)
            );
        }
    }
    for (&r, &index) in &tables.values {
        values.insert(r, u64::from(index));
    }
    let table_ids = crate::values::TableIndices::new(&table_functions, opts.table_base).with_symbols(imported_slots);
    debug_assert_eq!(
        emit_global_relocs,
        opts.pic() && (local_got_count != 0 || opts.startup_tls_base(synthetic_globals))
    );
    // __wasm_start, after __wasm_apply_global_relocs, calls it and
    // __wasm_init_memory when there are both.
    let function_count = u32::from(emit_global_relocs) * (1 + u32::from(emit_memory_init))
        + u32::from(emit_data_relocs)
        + functions.len() as u32
        + u32::from(tls_id.is_some())
        + u32::from(emit_memory_init)
        + weak_functions.len() as u32
        + u32::from(emit_ctors)
        + wrappers.len() as u32;
    timer.phase("wasm-layout");
    let mut code_offsets =
        bald_wasm_compress::compress::locations::Locations::new(objects.iter().map(|object| object.code.len()));
    let mut code_offset = uint_len(function_count) as u32;
    for group in functions.chunk_by(|a, b| a.0 == b.0) {
        let oi = group[0].0;
        let object = &objects[oi];
        // --incremental: room for each body to grow in place (nops before
        // its end), so a later patch need not move anything.
        let padded = bald_wasm_incr_fingerprint::padded(object, opts.incremental);
        let span = |len: usize| -> Result<u32> {
            let len = len as u64;
            let span = if padded { bald_wasm_incr_fingerprint::slot(len) } else { len };
            Ok(span.try_into()?)
        };
        // Relocation-only bodies keep their input length, so their starts
        // follow directly from the input sizes without rewriting.
        if object.code_data_refs.iter().all(Vec::is_empty)
            && object.code_element_refs.iter().all(Vec::is_empty)
            && let Some(starts) = code_offsets.unchanged_row(oi)
        {
            for &(_, ci) in group {
                let body_len = span(object.code[ci].bytes.len())?;
                code_offset += uint_len(body_len) as u32;
                starts[ci] = code_offset;
                code_offset = code_offset.checked_add(body_len).context("code section overflow")?;
            }
            continue;
        }
        for &(oi, ci) in group {
            let (body, mut location) = crate::segments::rewrite_code_keeping_dwarf(
                &objects[oi],
                ci,
                retained_dwarf[oi],
                |di| passive_ids[&(oi, di)],
                |ei| element_ids[&(oi, ei)],
            )?;
            let body_len = span(body.len())?;
            code_offset += uint_len(body_len) as u32;
            location.start = code_offset;
            code_offsets.insert((oi, ci), location);
            code_offset = code_offset.checked_add(body_len).context("code section overflow")?;
        }
    }
    let custom_strings = crate::strings::Strings::custom(opts, objects, active)?;
    let mut custom_offsets = HashMap::new();
    let mut custom_sizes = BTreeMap::<String, u32>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for custom in &object.custom {
            if custom.chunk.discarded || !opts.keep_custom(&custom.name) {
                continue;
            }
            if let Some(offset) = custom_strings.address((oi, custom.section), 0) {
                custom_offsets.insert((oi, custom.section), u32::try_from(offset)?);
                continue;
            }
            let size = custom_sizes.entry(custom.name.clone()).or_default();
            if custom.name == "__llvm_covfun" {
                *size = size.checked_next_multiple_of(8).context("custom section overflow")?;
            }
            custom_offsets.insert((oi, custom.section), *size);
            *size = size.checked_add(custom.chunk.bytes.len().try_into()?).context("custom section overflow")?;
        }
    }
    input.tls_id = tls_id;
    input.weak_start = weak_start;
    Ok((
        input,
        Layout {
            initialize_imported_bss,
            signature_stub_ids,
            table_functions,
            got,
            local_got_count,
            table_size,
            import_table,
            tables,
            table_ids,
            ctors_id: emitted_ctors,
            wrappers,
            wrapper_ids,
            synthetic_wrapper_ids,
            init_memory_id: emit_memory_init.then_some(init_memory_id),
            data_relocs_id: emit_data_relocs.then_some(data_relocs_id),
            global_relocs_id: emit_global_relocs.then_some(global_relocs_id),
            start_id: (emit_global_relocs && emit_memory_init).then_some(global_relocs_id + 1),
            function_count,
            code_offsets,
            code_offset,
            custom_strings,
            custom_offsets,
            custom_sizes,
        },
    ))
}

/// A constructor-running wrapper around `target`: wasm-ld calls
/// `__wasm_call_ctors` first only when it is emitted, then `target` with
/// the wrapper's own parameters, then the destructors.
fn wrapper_body(ctors: Option<u32>, params: u32, target: u32, dtor: Option<u32>) -> Vec<u8> {
    let mut body = vec![0];
    if let Some(callee) = ctors {
        body.push(0x10);
        uint(&mut body, callee);
    }
    for p in 0..params {
        body.push(0x20);
        uint(&mut body, p);
    }
    body.push(0x10);
    uint(&mut body, target);
    if let Some(callee) = dtor {
        body.push(0x10);
        uint(&mut body, callee);
    }
    body.push(0x0b);
    body
}

#[cfg(test)]
mod tests {
    use super::wrapper_body;

    #[test]
    fn wrapper_calls_constructors_only_when_emitted() {
        assert_eq!(wrapper_body(Some(3), 1, 9, Some(4)), [0, 0x10, 3, 0x20, 0, 0x10, 9, 0x10, 4, 0x0b]);
        // Without __wasm_call_ctors there is nothing to call, and the index
        // it would have had belongs to another function.
        assert_eq!(wrapper_body(None, 0, 9, None), [0, 0x10, 9, 0x0b]);
    }
}
