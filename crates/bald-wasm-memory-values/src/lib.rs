#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use bald_wasm_memory_types::{LaidOut, Memory};
use bald_wasm_values::values::IndexedValues;

pub fn assign<'ctx, 'a>(laid_out: LaidOut<'ctx, 'a>) -> Result<Memory<'ctx, 'a>> {
    let LaidOut {
        mut memory,
        init_tls,
        opts,
        objects,
        section_bounds,
        data_start,
        stack_bottom,
        heap_base,
    } = laid_out;
    let weak_start = memory.imports.len() as u32 + memory.functions.len() as u32;
    for (i, stub) in memory.weak_functions.iter().enumerate() {
        memory
            .values
            .insert(stub.symbol, u64::from(weak_start + i as u32));
    }
    // A missing function's other references share its one stub.
    if !memory.weak_functions.is_empty() {
        let stubs: std::collections::HashMap<&str, u64> = memory
            .weak_functions
            .iter()
            .enumerate()
            .map(|(i, stub)| {
                (
                    objects[stub.symbol.0].symbols[stub.symbol.1].name,
                    u64::from(weak_start + i as u32),
                )
            })
            .collect();
        for r in &memory.symbols {
            let symbol = &objects[r.0].symbols[r.1];
            if symbol.kind == 0
                && symbol.undefined()
                && memory.values.get(r).is_none()
                && let Some(&value) = stubs.get(symbol.name)
            {
                memory.values.insert(*r, value);
            }
        }
    }
    let tls_start = weak_start + memory.weak_functions.len() as u32;
    let tls_id = init_tls.then_some(tls_start);
    let ctors_id = tls_start + u32::from(init_tls);
    let linker_value = |name: &str| match name {
        "__heap_base" => Some(heap_base),
        "__heap_end" => Some(memory.initial.wrapping_mul(opts.page_size) & memory.address_limit),
        "__data_end" => Some(memory.data_end),
        "__global_base" | "__dso_handle" => Some(data_start),
        "__stack_low" => Some(stack_bottom),
        "__stack_high" => Some(memory.stack_top),
        "__wasm_first_page_end" => Some(opts.page_size),
        _ => None,
    };
    for r in &memory.symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        let value = if r.0 == memory.synthetic_object {
            // As in current wasm-ld, __rodata_start and __rodata_end bound
            // the .rodata segments, or are 0 when there are none.
            let rodata = matches!(s.name, "__rodata_start" | "__rodata_end");
            let section = section_bounds.get(s.name).copied();
            Some(if rodata || section.is_some() {
                let bounds = memory
                    .data
                    .iter()
                    .filter(|&&(oi, di)| match section {
                        Some(section) => objects[oi].data_names[di] == section,
                        None => objects[oi].data_names[di].starts_with(".rodata"),
                    })
                    .map(|&(oi, di)| {
                        if let Some(pool) = memory.strings.pool((oi, di)) {
                            let pool = &memory.strings.pools[pool];
                            let base = pool.base.unwrap();
                            return (base, base + pool.bytes.len() as u64);
                        }
                        let start = memory.data_addrs[oi][di].expect("missing data address");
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
            Some(memory.commons[r].0)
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
                    memory.function_ids[r.0][s.index as usize - o.imports.len()]
                        .expect("missing function index"),
                )),
                1 => Some(
                    o.data_strings[s.index as usize]
                        .then(|| memory.strings.address((r.0, s.index as usize), s.offset))
                        .flatten()
                        .unwrap_or(
                            memory.data_addrs[r.0][s.index as usize]
                                .expect("missing data address")
                                .checked_add(s.offset)
                                .context("symbol address overflow")?,
                        ),
                ),
                _ => None,
            }
        };
        if let Some(v) = value {
            memory.values.insert(*r, v);
        }
    }
    let global_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.defined_globals.len()),
        memory.live_globals.iter().enumerate().map(|(index, &r)| {
            (
                r,
                memory.global_imports.len() as u32
                    + memory.synthetic_globals.len() as u32
                    + index as u32,
            )
        }),
    );
    if !memory.live_globals.is_empty() {
        for &r in &memory.symbols {
            let s = &objects[r.0].symbols[r.1];
            if s.kind == 2 && !s.undefined() {
                memory.values.insert(
                    r,
                    u64::from(global_ids[&(r.0, s.index as usize - objects[r.0].globals.len())]),
                );
            }
        }
    }
    let tag_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.tags.len()),
        memory
            .live_tags
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, memory.tag_imports.len() as u32 + i as u32)),
    );
    if !memory.live_tags.is_empty() {
        for &r in &memory.symbols {
            let s = &objects[r.0].symbols[r.1];
            if s.kind == 4 && !s.undefined() {
                memory.values.insert(
                    r,
                    u64::from(tag_ids[&(r.0, s.index as usize - objects[r.0].tag_imports.len())]),
                );
            }
        }
    }
    Ok(Memory {
        memory,
        ctors_id,
        tls_id,
        weak_start,
    })
}
