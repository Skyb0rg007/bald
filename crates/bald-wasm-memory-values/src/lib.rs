#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use bald_wasm_memory_types::{LaidOut, Memory};
use bald_wasm_values::values::IndexedValues;

pub fn assign<'ctx, 'a>(laid_out: LaidOut<'ctx, 'a>) -> Result<Memory<'ctx, 'a>> {
    let LaidOut {
        active,
        address_limit,
        archive_pool,
        commons,
        data,
        data_addrs,
        data_end,
        defs,
        element_ids,
        function_ids,
        functions,
        global_imports,
        imports,
        init_flag,
        init_tls,
        initial,
        live_globals,
        live_tags,
        maximum,
        memory64,
        passive_data,
        passive_elements,
        passive_ids,
        resolution_cache,
        retained_dwarf,
        stack_top,
        strings,
        symbols,
        synthetic_globals,
        synthetic_object,
        tag_imports,
        tls_alignment,
        tls_base,
        tls_size,
        mut values,
        weak_functions,
        opts,
        objects,
        section_bounds,
        data_start,
        stack_bottom,
        heap_base,
    } = laid_out;
    let weak_start = imports.len() as u32 + functions.len() as u32;
    for (i, stub) in weak_functions.iter().enumerate() {
        values.insert(stub.symbol, u64::from(weak_start + i as u32));
    }
    // A missing function's other references share its one stub.
    if !weak_functions.is_empty() {
        let stubs: std::collections::HashMap<&str, u64> = weak_functions
            .iter()
            .enumerate()
            .map(|(i, stub)| {
                (
                    objects[stub.symbol.0].symbols[stub.symbol.1].name,
                    u64::from(weak_start + i as u32),
                )
            })
            .collect();
        for r in &symbols {
            let symbol = &objects[r.0].symbols[r.1];
            if symbol.kind == 0
                && symbol.undefined()
                && values.get(r).is_none()
                && let Some(&value) = stubs.get(symbol.name)
            {
                values.insert(*r, value);
            }
        }
    }
    let tls_start = weak_start + weak_functions.len() as u32;
    let tls_id = init_tls.then_some(tls_start);
    let ctors_id = tls_start + u32::from(init_tls);
    let linker_value = |name: &str| match name {
        "__heap_base" => Some(heap_base),
        "__heap_end" => Some(initial.wrapping_mul(opts.page_size) & address_limit),
        "__data_end" => Some(data_end),
        "__global_base" | "__dso_handle" => Some(data_start),
        "__stack_low" => Some(stack_bottom),
        "__stack_high" => Some(stack_top),
        "__wasm_first_page_end" => Some(opts.page_size),
        "__memory_base" => Some(0),
        "__table_base" => Some(opts.table_base),
        _ => None,
    };
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        let value = if r.0 == synthetic_object {
            // As in current wasm-ld, __rodata_start and __rodata_end bound
            // the .rodata segments, or are 0 when there are none.
            let rodata = matches!(s.name, "__rodata_start" | "__rodata_end");
            let section = section_bounds.get(s.name).copied();
            Some(if rodata || section.is_some() {
                let bounds = data
                    .iter()
                    .filter(|&&(oi, di)| match section {
                        Some(section) => objects[oi].data_names[di] == section,
                        None => objects[oi].data_names[di].starts_with(".rodata"),
                    })
                    .map(|&(oi, di)| {
                        if let Some(pool) = strings.pool((oi, di)) {
                            let pool = &strings.pools[pool];
                            let base = pool.base.unwrap();
                            return (base, base + pool.bytes.len() as u64);
                        }
                        let start = data_addrs[oi][di].expect("missing data address");
                        (start, start + objects[oi].data[di].bytes.len() as u64)
                    });
                let empty = if rodata { 0 } else { data_start };
                if matches!(s.name, "__rodata_start") || s.name.starts_with("__start_") {
                    bounds.map(|(start, _)| start).min().unwrap_or(empty)
                } else {
                    bounds.map(|(_, end)| end).max().unwrap_or(empty)
                }
            } else {
                linker_value(s.name).expect("unknown linker-defined symbol")
            })
        } else if s.common() {
            Some(commons[r].0)
        } else if s.absolute() {
            Some(s.offset)
        } else if s.undefined() {
            match (s.kind, s.name) {
                (0, "__wasm_call_ctors") => Some(u64::from(ctors_id)),
                // image-layout assigns __wasm_apply_data_relocs, whose id
                // depends on the synthetic functions before it.
                (0, "__wasm_init_tls") => tls_id.map(u64::from),
                (1, _) if opts.pic() => None,
                (1, name) => linker_value(name),
                _ => None,
            }
        } else {
            match s.kind {
                0 => Some(u64::from(
                    function_ids[r.0][s.index as usize - o.imports.len()]
                        .expect("missing function index"),
                )),
                1 => Some(
                    o.data_strings[s.index as usize]
                        .then(|| strings.address((r.0, s.index as usize), s.offset))
                        .flatten()
                        .unwrap_or(
                            data_addrs[r.0][s.index as usize]
                                .expect("missing data address")
                                .checked_add(s.offset)
                                .context("symbol address overflow")?,
                        ),
                ),
                _ => None,
            }
        };
        if let Some(v) = value {
            values.insert(*r, v);
        }
    }
    let global_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.defined_globals.len()),
        live_globals.iter().enumerate().map(|(index, &r)| {
            (
                r,
                global_imports.len() as u32 + synthetic_globals.len() as u32 + index as u32,
            )
        }),
    );
    if !live_globals.is_empty() {
        for &r in &symbols {
            let s = &objects[r.0].symbols[r.1];
            if s.kind == 2 && !s.undefined() {
                values.insert(
                    r,
                    u64::from(global_ids[&(r.0, s.index as usize - objects[r.0].globals.len())]),
                );
            }
        }
    }
    let tag_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.tags.len()),
        live_tags
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, tag_imports.len() as u32 + i as u32)),
    );
    if !live_tags.is_empty() {
        for &r in &symbols {
            let s = &objects[r.0].symbols[r.1];
            if s.kind == 4 && !s.undefined() {
                values.insert(
                    r,
                    u64::from(tag_ids[&(r.0, s.index as usize - objects[r.0].tag_imports.len())]),
                );
            }
        }
    }
    Ok(Memory {
        active,
        address_limit,
        archive_pool,
        commons,
        ctors_id,
        data,
        data_addrs,
        data_end,
        defs,
        element_ids,
        function_ids,
        functions,
        global_imports,
        imports,
        init_flag,
        initial,
        live_globals,
        live_tags,
        maximum,
        memory64,
        passive_data,
        passive_elements,
        passive_ids,
        resolution_cache,
        retained_dwarf,
        stack_top,
        strings,
        symbols,
        synthetic_globals,
        synthetic_object,
        tag_imports,
        tls_alignment,
        tls_base,
        tls_id,
        tls_size,
        values,
        weak_functions,
        weak_start,
    })
}
