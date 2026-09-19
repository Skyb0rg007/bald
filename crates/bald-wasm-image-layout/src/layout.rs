use crate::{Options, binary::*, object::*};
use anyhow::{Context, Result, ensure};
use bald_ragged_table::RaggedTable;
use bald_wasm_definitions::definitions::Definitions;
use hashbrown::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.

use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_resolution::link::function_type_index;
pub struct Image<'ctx, 'a> {
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub commons: BTreeMap<(usize, usize), (u64, u64)>,
    pub constructors: Vec<(u32, (usize, usize))>,
    pub ctors_id: u32,
    pub data: Vec<(usize, usize)>,
    pub data_addrs: RaggedTable<Option<u64>>,
    pub data_end: u64,
    pub defs: Definitions<'a>,
    pub dtors: Option<(usize, usize)>,
    pub dynamic_got: BTreeMap<(usize, usize), u32>,
    pub element_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub features: BTreeMap<String, u8>,
    pub function_ids: RaggedTable<Option<u32>>,
    pub functions: Vec<(usize, usize)>,
    pub global_imports: Vec<Import<'a>>,
    pub imports: Vec<(Import<'a>, u32)>,
    pub init_flag: u64,
    pub initial: u64,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub live_globals: BTreeSet<(usize, usize)>,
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
    pub synthetic_global_ids: hashbrown::HashMap<String, u32>,
    pub synthetic_globals: Vec<(String, bool)>,
    pub synthetic_object: usize,
    pub table64: bool,
    pub tag_imports: Vec<(Import<'a>, u32)>,
    pub timer: &'ctx mut bald_timing::Timer,
    pub tls_alignment: u32,
    pub tls_base: u64,
    pub tls_id: u32,
    pub tls_size: u64,
    pub tls_type: u32,
    pub type_maps: Vec<Vec<u32>>,
    pub types: bald_wasm_types::types::Types,
    pub values: bald_wasm_values::values::SymbolValues,
    pub void_type: u32,
    pub want_ctors: bool,
    pub weak_functions: Vec<((usize, usize), u32)>,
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
    pub emit_ctors: bool,
    pub wrappers: Vec<(u32, Vec<u8>)>,
    pub wrapper_ids: HashMap<Ref, u32>,
    pub emit_memory_init: bool,
    pub init_memory_id: u32,
    pub data_relocs_id: u32,
    pub global_relocs_id: u32,
    pub emit_global_relocs: bool,
    pub function_count: u32,
    pub code_offsets: bald_wasm_compress::compress::locations::Locations,
    pub code_offset: u32,
    pub custom_strings: bald_wasm_strings::strings::Strings,
    pub custom_offsets: HashMap<Ref, u32>,
    pub custom_sizes: BTreeMap<String, u32>,
}
pub fn prepare<'ctx, 'a>(input: Image<'ctx, 'a>) -> Result<(Image<'ctx, 'a>, Layout<'a>)> {
    let Image {
        active,
        address_limit,
        archive_pool,
        commons,
        constructors,
        ctors_id,
        data,
        data_addrs,
        data_end,
        defs,
        dtors,
        dynamic_got,
        element_ids,
        exports,
        features,
        function_ids,
        functions,
        global_imports,
        imports,
        init_flag,
        initial,
        libraries,
        live_globals,
        live_tags,
        maximum,
        memory64,
        objects,
        opts,
        passive_data,
        passive_elements,
        passive_ids,
        pointer_type,
        resolution_cache,
        retained_dwarf,
        runtime_exports,
        signature_stubs,
        stack_top,
        strings,
        symbols,
        synthetic_global_ids,
        synthetic_globals,
        synthetic_object,
        table64,
        tag_imports,
        timer,
        tls_alignment,
        tls_base,
        tls_id,
        tls_size,
        tls_type,
        type_maps,
        types,
        mut values,
        void_type,
        want_ctors,
        weak_functions,
        weak_start,
    } = input;
    let resolve =
        |r| resolution_cache.resolve(r, || bald_wasm_resolution::link::resolve(objects, &defs, r));
    let chunks = functions
        .iter()
        .map(|&(oi, ci)| (oi, &objects[oi].code[ci]))
        .chain(data.iter().map(|&(oi, di)| (oi, &objects[oi].data[di])))
        .chain(
            live_globals
                .iter()
                .map(|&(oi, gi)| (oi, &objects[oi].defined_globals[gi])),
        );
    let signature_stub_ids: HashSet<_> = signature_stubs
        .iter()
        .filter_map(|r| values.get(r).copied())
        .collect();
    let is_stub = |value: u64| {
        (u64::from(weak_start)..u64::from(tls_id)).contains(&value)
            || signature_stub_ids.contains(&value)
    };
    let mut table_functions = Vec::new();
    let mut got = dynamic_got.clone();
    let mut local_got_count = 0;
    // Both tables depend on the same live relocations. Preserve their input
    // order in one walk, without materializing a temporary list of chunks.
    for (i, chunk) in chunks.filter(|(_, chunk)| chunk.needs_table_or_got()) {
        for r in objects[i].relocs(chunk) {
            if matches!(r.kind, 1 | 2 | 12 | 18 | 19 | 24)
                || (matches!(r.kind, 7 | 13) && objects[i].symbols[r.index()].kind == 0)
            {
                let value = values[&resolve((i, r.index()))];
                if !is_stub(value) {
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
                    if let std::collections::btree_map::Entry::Vacant(entry) = got.entry(r) {
                        entry.insert(index);
                        local_got_count += 1;
                    }
                }
            }
        }
    }
    for &(oi, gi) in &live_globals {
        for reference in &objects[oi].global_refs[gi] {
            if reference.kind == 0 {
                let si = objects[oi].initializer_symbol(reference)?;
                table_functions.push(values[&resolve((oi, si))]);
            }
        }
    }
    table_functions.sort_unstable();
    table_functions.dedup();
    let table_size = opts
        .table_base
        .checked_add(table_functions.len().try_into()?)
        .context("function table size overflow")?;
    ensure!(
        table64 || table_size <= u64::from(u32::MAX),
        "32-bit function table size overflow"
    );
    let need_table = opts.export_table
        || !table_functions.is_empty()
        || objects.iter().enumerate().any(|(i, o)| {
            active[i]
                && o.tables
                    .iter()
                    .any(|t| t.name == bald_wasm_types::table_type::INDIRECT)
        });
    let import_table = opts.import_table && (!opts.pic() || need_table);
    let tables = crate::tables::Tables::layout(
        objects,
        &symbols,
        &type_maps,
        (need_table || import_table).then_some((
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
                    || !o
                        .tables
                        .iter()
                        .any(|t| t.name == bald_wasm_types::table_type::INDIRECT)
                    || o.features
                        .iter()
                        .any(|(prefix, feature)| *prefix == b'+' && feature == "reference-types"),
                "object without reference-types conflicts with imported table: {}",
                o.name
            );
        }
    }
    for (&r, &index) in &tables.values {
        values.insert(r, u64::from(index));
    }
    let table_ids = crate::values::TableIndices::new(&table_functions, opts.table_base);
    let emit_ctors = want_ctors || !constructors.is_empty();
    let mut wrappers = Vec::new();
    let mut wrapper_ids = HashMap::new();
    if !want_ctors && (!constructors.is_empty() || dtors.is_some()) {
        for &r in exports.values() {
            if objects[r.0].symbols[r.1].kind != 0 || wrapper_ids.contains_key(&r) {
                continue;
            }
            let input_ty = function_type_index(objects, r)?;
            let ty = type_maps[r.0][input_ty as usize];
            let params = objects[r.0].type_info.function(input_ty)?.params().len() as u32;
            let mut body = vec![0];
            if emit_ctors {
                body.push(0x10);
                uint(&mut body, ctors_id);
            }
            for p in 0..params {
                body.push(0x20);
                uint(&mut body, p);
            }
            body.push(0x10);
            uint(&mut body, values[&r].try_into()?);
            if let Some(dtor) = dtors {
                body.push(0x10);
                uint(&mut body, values[&dtor].try_into()?);
            }
            body.push(0x0b);
            wrapper_ids.insert(r, ctors_id + u32::from(emit_ctors) + wrappers.len() as u32);
            wrappers.push((ty, body));
        }
    }
    let initialize_imported_bss = opts.import_memory.is_some()
        && !opts.emit_relocs
        && features.contains_key("bulk-memory")
        && (!commons.is_empty()
            || data.iter().any(|&(oi, di)| {
                let d = &objects[oi].data[di];
                (d.tls || objects[oi].data_names[di].starts_with(".bss"))
                    && d.bytes.iter().all(|&b| b == 0)
            }));
    let emit_memory_init = opts.shared_memory || initialize_imported_bss;
    let init_memory_id = ctors_id + u32::from(emit_ctors) + wrappers.len() as u32;
    let data_relocs_id = init_memory_id + u32::from(emit_memory_init);
    let global_relocs_id = data_relocs_id + 1;
    let emit_global_relocs = opts.pic() && local_got_count != 0;
    let function_count = u32::from(emit_global_relocs)
        + u32::from(opts.pic())
        + functions.len() as u32
        + u32::from(opts.shared_memory)
        + u32::from(emit_memory_init)
        + weak_functions.len() as u32
        + u32::from(emit_ctors)
        + wrappers.len() as u32;
    timer.phase("wasm-layout");
    let mut code_offsets = bald_wasm_compress::compress::locations::Locations::new(
        objects.iter().map(|object| object.code.len()),
    );
    let mut code_offset = crate::binary::uint_len(function_count) as u32;
    for group in functions.chunk_by(|a, b| a.0 == b.0) {
        let oi = group[0].0;
        let object = &objects[oi];
        // Ordinary relocation-only bodies keep their input length. Establish
        // that once per object, then fill the compact starts without creating
        // per-function rewrite results or rechecking the layout representation.
        if object.code_data_refs.iter().all(Vec::is_empty)
            && object.code_element_refs.iter().all(Vec::is_empty)
            && let Some(starts) = code_offsets.unchanged_row(oi)
        {
            for &(_, ci) in group {
                let body_len: u32 = object.code[ci].bytes.len().try_into()?;
                code_offset += crate::binary::uint_len(body_len) as u32;
                starts[ci] = code_offset;
                code_offset = code_offset
                    .checked_add(body_len)
                    .context("code section overflow")?;
            }
            continue;
        }
        for &(oi, ci) in group {
            let (body, mut location) = crate::segments::rewrite_code(
                &objects[oi],
                ci,
                objects[oi].code[ci].bytes,
                |di| passive_ids[&(oi, di)],
                |ei| element_ids[&(oi, ei)],
                false,
            )?;
            ensure!(
                body.len() == objects[oi].code[ci].bytes.len() || !retained_dwarf[oi],
                "{}: function {}: segment index growth ({} -> {} bytes) with retained DWARF is unsupported; use --strip-debug",
                objects[oi].name,
                objects[oi].imports.len() + ci,
                objects[oi].code[ci].bytes.len(),
                body.len(),
            );
            let body_len: u32 = body.len().try_into()?;
            code_offset += crate::binary::uint_len(body_len) as u32;
            location.start = code_offset;
            code_offsets.insert((oi, ci), location);
            code_offset = code_offset
                .checked_add(body_len)
                .context("code section overflow")?;
        }
    }
    let custom_strings = crate::strings::Strings::custom(opts, objects, &active)?;
    let mut custom_offsets = HashMap::new();
    let mut custom_sizes = BTreeMap::<String, u32>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for custom in &object.custom {
            if !opts.keep_custom(&custom.name) {
                continue;
            }
            if let Some(offset) = custom_strings.address((oi, custom.section), 0) {
                custom_offsets.insert((oi, custom.section), u32::try_from(offset)?);
                continue;
            }
            let size = custom_sizes.entry(custom.name.clone()).or_default();
            custom_offsets.insert((oi, custom.section), *size);
            *size = size
                .checked_add(custom.chunk.bytes.len().try_into()?)
                .context("custom section overflow")?;
        }
    }
    Ok((
        Image {
            active,
            address_limit,
            archive_pool,
            commons,
            constructors,
            ctors_id,
            data,
            data_addrs,
            data_end,
            defs,
            dtors,
            dynamic_got,
            element_ids,
            exports,
            features,
            function_ids,
            functions,
            global_imports,
            imports,
            init_flag,
            initial,
            libraries,
            live_globals,
            live_tags,
            maximum,
            memory64,
            objects,
            opts,
            passive_data,
            passive_elements,
            passive_ids,
            pointer_type,
            resolution_cache,
            retained_dwarf,
            runtime_exports,
            signature_stubs,
            stack_top,
            strings,
            symbols,
            synthetic_global_ids,
            synthetic_globals,
            synthetic_object,
            table64,
            tag_imports,
            timer,
            tls_alignment,
            tls_base,
            tls_id,
            tls_size,
            tls_type,
            type_maps,
            types,
            values,
            void_type,
            want_ctors,
            weak_functions,
            weak_start,
        },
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
            emit_ctors,
            wrappers,
            wrapper_ids,
            emit_memory_init,
            init_memory_id,
            data_relocs_id,
            global_relocs_id,
            emit_global_relocs,
            function_count,
            code_offsets,
            code_offset,
            custom_strings,
            custom_offsets,
            custom_sizes,
        },
    ))
}
