#![forbid(unsafe_code)]
use anyhow::{Context, Result};

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.

use bald_wasm_memory_types::{LaidOut, Memory};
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
    for (i, (r, _)) in weak_functions.iter().enumerate() {
        values.insert(*r, u64::from(weak_start + i as u32));
    }
    let tls_id = weak_start + weak_functions.len() as u32;
    let ctors_id = tls_id + u32::from(opts.shared_memory);
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        let value = if r.0 == synthetic_object {
            Some(if let Some(section) = section_bounds.get(s.name) {
                let bounds = data
                    .iter()
                    .filter(|&&(oi, di)| objects[oi].data_names[di] == *section)
                    .map(|&(oi, di)| {
                        if let Some(pool) = strings.pool((oi, di)) {
                            let pool = &strings.pools[pool];
                            let base = pool.base.unwrap();
                            return (base, base + pool.bytes.len() as u64);
                        }
                        (
                            data_addrs[oi][di].expect("missing data address"),
                            data_addrs[oi][di].expect("missing data address")
                                + objects[oi].data[di].bytes.len() as u64,
                        )
                    });
                if s.name.starts_with("__start_") {
                    bounds.map(|(start, _)| start).min().unwrap_or(data_start)
                } else {
                    bounds.map(|(_, end)| end).max().unwrap_or(data_start)
                }
            } else {
                match s.name {
                    "__heap_base" => heap_base,
                    "__heap_end" => initial.wrapping_mul(opts.page_size) & address_limit,
                    "__data_end" => data_end,
                    "__global_base" | "__dso_handle" => data_start,
                    "__stack_low" => stack_bottom,
                    "__stack_high" => stack_top,
                    "__wasm_first_page_end" => opts.page_size,
                    _ => unreachable!(),
                }
            })
        } else if s.common() {
            Some(commons[r].0)
        } else if s.absolute() {
            Some(s.offset)
        } else if s.undefined() {
            match (s.kind, s.name) {
                (0, "__wasm_call_ctors") => Some(u64::from(ctors_id)),
                (0, "__wasm_apply_data_relocs") if opts.pic() => Some(u64::from(ctors_id + 1)),
                (0, "__wasm_init_tls") if opts.shared_memory => Some(u64::from(tls_id)),
                (1, _) if opts.pic() => None,
                (1, "__heap_base") => Some(heap_base),
                (1, "__data_end") => Some(data_end),
                (1, "__global_base" | "__dso_handle") => Some(data_start),
                (1, "__wasm_first_page_end") => Some(opts.page_size),
                (1, "__heap_end") => Some(initial.wrapping_mul(opts.page_size) & address_limit),
                (1, "__stack_low") => Some(stack_bottom),
                (1, "__stack_high") => Some(stack_top),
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
    let global_ids = bald_wasm_values::values::IndexedValues::from_entries(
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
    let tag_ids = bald_wasm_values::values::IndexedValues::from_entries(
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
