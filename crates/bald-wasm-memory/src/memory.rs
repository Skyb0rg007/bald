use crate::{Options, object::*};
use anyhow::{Context, Result, ensure};
use bald_ragged_table::RaggedTable;
use hashbrown::HashMap;
use std::collections::{BTreeMap, BTreeSet};

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
use crate::definitions::Definitions;

use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_select::select::align;
pub struct MemoryInputs<'ctx, 'a> {
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub defs: Definitions<'a>,
    pub global_imports: Vec<Import<'a>>,
    pub imports: Vec<(Import<'a>, u32)>,
    pub live_code: bald_wasm_values::reachable::Reachable,
    pub live_data: bald_wasm_values::reachable::Reachable,
    pub live_globals: BTreeSet<(usize, usize)>,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub memory64: bool,
    pub objects: &'ctx Vec<Object<'a>>,
    pub opts: &'ctx Options,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub section_bounds: hashbrown::HashMap<String, &'a str>,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_globals: Vec<(String, bool)>,
    pub synthetic_object: usize,
    pub tag_imports: Vec<(Import<'a>, u32)>,
    pub values: bald_wasm_values::values::SymbolValues,
    pub weak_functions: Vec<((usize, usize), u32)>,
}
pub struct Memory<'ctx, 'a> {
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub commons: BTreeMap<(usize, usize), (u64, u64)>,
    pub ctors_id: u32,
    pub data: Vec<(usize, usize)>,
    pub data_addrs: RaggedTable<Option<u64>>,
    pub data_end: u64,
    pub defs: Definitions<'a>,
    pub element_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub function_ids: RaggedTable<Option<u32>>,
    pub functions: Vec<(usize, usize)>,
    pub global_imports: Vec<Import<'a>>,
    pub imports: Vec<(Import<'a>, u32)>,
    pub init_flag: u64,
    pub initial: u64,
    pub live_globals: BTreeSet<(usize, usize)>,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub maximum: Option<u64>,
    pub memory64: bool,
    pub passive_data: Vec<(usize, usize)>,
    pub passive_elements: Vec<(usize, usize, &'ctx bald_wasm_const_expr::Element)>,
    pub passive_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub retained_dwarf: Vec<bool>,
    pub stack_top: u64,
    pub strings: bald_wasm_strings::strings::Strings,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_globals: Vec<(String, bool)>,
    pub synthetic_object: usize,
    pub tag_imports: Vec<(Import<'a>, u32)>,
    pub tls_alignment: u32,
    pub tls_base: u64,
    pub tls_id: u32,
    pub tls_size: u64,
    pub values: bald_wasm_values::values::SymbolValues,
    pub weak_functions: Vec<((usize, usize), u32)>,
    pub weak_start: u32,
}

pub fn run<'ctx, 'a>(input: MemoryInputs<'ctx, 'a>) -> Result<Memory<'ctx, 'a>> {
    let MemoryInputs {
        active,
        address_limit,
        archive_pool,
        defs,
        global_imports,
        imports,
        live_code,
        live_data,
        live_globals,
        live_tags,
        memory64,
        objects,
        opts,
        resolution_cache,
        section_bounds,
        symbols,
        synthetic_globals,
        synthetic_object,
        tag_imports,
        mut values,
        weak_functions,
    } = input;
    let resolve =
        |r| resolution_cache.resolve(r, || bald_wasm_resolution::link::resolve(objects, &defs, r));
    let functions = live_code.into_sorted_positions();
    let mut function_ids =
        RaggedTable::filled(objects.iter().map(|object| object.code.len()), None);
    for (index, &(oi, ci)) in functions.iter().enumerate() {
        function_ids[oi][ci] = Some(imports.len() as u32 + index as u32);
    }
    let mut data: Vec<_> = live_data.into_positions();
    data.retain(|&(oi, di)| !objects[oi].runtime_data(di));
    let retained_dwarf = crate::dwarf::protected_objects(
        opts,
        objects,
        (0..objects.len()).filter(|&i| active[i]),
        resolve,
    );
    let segment_limits = crate::dwarf::SegmentLimits::new(objects, &functions, &retained_dwarf)?;
    let mut passive_data: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(oi, o)| {
            (0..o.data.len())
                .filter(|&di| o.runtime_data(di))
                .map(move |di| (oi, di))
        })
        .collect();
    crate::dwarf::order_segments(&mut passive_data, |key| segment_limits.data(key));
    let passive_ids: HashMap<_, _> = passive_data
        .iter()
        .enumerate()
        .map(|(index, &key)| (key, index as u32))
        .collect();
    let mut passive_elements: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(oi, o)| o.runtime_elements().map(move |(ei, e)| (oi, ei, e)))
        .collect();
    crate::dwarf::order_segments(&mut passive_elements, |&(oi, ei, _)| {
        segment_limits.element(&(oi, ei))
    });
    let element_ids: HashMap<_, _> = passive_elements
        .iter()
        .enumerate()
        .map(|(index, &(oi, ei, _))| ((oi, ei), index as u32))
        .collect();
    let data_class = |&(oi, di): &Ref| {
        (
            !objects[oi].data[di].tls,
            objects[oi].data_names[di].starts_with(".bss"),
        )
    };
    crate::data_order::by_class_and_name(
        &mut data,
        data_class,
        |(oi, di)| objects[oi].data_names[di],
        archive_pool.as_deref(),
    );
    let mut strings = crate::strings::Strings::new(opts, objects, &data)?;
    let mut data_addrs = RaggedTable::filled(objects.iter().map(|object| object.data.len()), None);
    let data_start = opts.global_base.unwrap_or(if opts.stack_first {
        opts.stack_size
    } else {
        1024
    });
    ensure!(
        !opts.stack_first || data_start >= opts.stack_size,
        "global base overlaps stack"
    );
    let tls_alignment = data
        .iter()
        .filter_map(|&(oi, di)| {
            objects[oi].data[di]
                .tls
                .then_some(objects[oi].data[di].alignment())
        })
        .max()
        .unwrap_or(0);
    let tls_base = align(data_start, tls_alignment)?;
    let mut memory_end = tls_base;
    let mut tls_end = tls_base;
    for &(i, di) in &data {
        let d = &objects[i].data[di];
        // Native string pools only admit segments carrying the string flag.
        // Other data needs no sparse-index lookup here or during relocation.
        if objects[i].data_strings[di]
            && let Some(pool) = strings.pool((i, di))
        {
            if strings.pools[pool].base.is_none() {
                strings.pools[pool].base = Some(memory_end);
                memory_end = memory_end
                    .checked_add(strings.pools[pool].bytes.len() as u64)
                    .context("string pool overflow")?;
            }
            data_addrs[i][di] = Some(strings.address((i, di), 0).unwrap());
            continue;
        }
        memory_end = align(memory_end, d.alignment())?;
        data_addrs[i][di] = Some(memory_end);
        memory_end = memory_end
            .checked_add(d.bytes.len().try_into()?)
            .context("linear memory overflow")?;
        if d.tls {
            tls_end = memory_end;
        }
    }
    let tls_size = tls_end - tls_base;
    let mut commons = BTreeMap::new();
    for &r in &symbols {
        let symbol = &objects[r.0].symbols[r.1];
        if !symbol.common() {
            continue;
        }
        let mut size = symbol.size;
        let mut alignment = symbol.alignment;
        for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
            for s in &object.symbols {
                if s.common() && s.name == symbol.name {
                    size = size.max(s.size);
                    alignment = alignment.max(s.alignment);
                }
            }
        }
        ensure!(
            size <= u64::from(u32::MAX),
            "common data exceeds section size limit"
        );
        memory_end = align(memory_end, alignment)?;
        commons.insert(r, (memory_end, size));
        memory_end = memory_end
            .checked_add(size)
            .context("common allocation overflow")?;
    }
    let init_flag = if opts.shared_memory {
        memory_end = align(memory_end, 2)?;
        let flag = memory_end;
        memory_end = memory_end
            .checked_add(4)
            .context("initialization flag overflow")?;
        flag
    } else {
        0
    };
    let data_end = memory_end;
    let stack_bottom = if opts.stack_first {
        0
    } else {
        align(memory_end, 4)?
    };
    ensure!(
        opts.stack_size.is_multiple_of(16),
        "stack size must be a multiple of 16"
    );
    let stack_top = stack_bottom
        .checked_add(opts.stack_size)
        .context("stack size overflow")?;
    let heap_base = align(stack_top.max(data_end), 4)?;
    ensure!(heap_base <= address_limit, "linear memory overflow");
    let memory_bytes = heap_base
        .checked_add(opts.initial_heap)
        .context("linear memory overflow")?;
    let pages = memory_bytes.div_ceil(opts.page_size);
    let initial = opts
        .initial_memory
        .map(|n| n / opts.page_size)
        .unwrap_or(if opts.shared { 0 } else { pages });
    ensure!(
        opts.initial_memory
            .is_none_or(|n| n.is_multiple_of(opts.page_size))
            && (opts.shared || initial >= pages),
        "initial memory must be page-aligned and cover data and stack"
    );
    ensure!(
        opts.max_memory
            .is_none_or(|n| n.is_multiple_of(opts.page_size) && n / opts.page_size >= initial),
        "maximum memory must be page-aligned and at least initial memory"
    );
    let max_pages = if memory64 {
        if opts.page_size == 1 {
            u64::MAX
        } else {
            1u64 << 48
        }
    } else {
        (1u64 << 32) / opts.page_size
    };
    ensure!(
        initial <= max_pages
            && opts
                .max_memory
                .is_none_or(|n| n / opts.page_size <= max_pages),
        "memory limit exceeds address width"
    );
    let maximum = if opts.no_growable_memory {
        Some(initial)
    } else {
        opts.max_memory
            .map(|n| n / opts.page_size)
            .or(opts.shared_memory.then_some(if memory64 {
                (1u64 << 34) / opts.page_size
            } else {
                max_pages
            }))
    };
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
    let global_ids = crate::values::IndexedValues::from_entries(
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
    let tag_ids = crate::values::IndexedValues::from_entries(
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
