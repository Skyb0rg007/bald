#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use bald_ragged_table::RaggedTable;
use bald_wasm_dwarf::dwarf;
use bald_wasm_memory_types::{LaidOut, MemoryInputs, MemoryState};
use bald_wasm_segments::segments;
use bald_wasm_select::select::align;
use hashbrown::HashMap;
use std::collections::BTreeMap;

pub fn layout<'ctx, 'a>(input: MemoryInputs<'ctx, 'a>) -> Result<LaidOut<'ctx, 'a>> {
    let MemoryInputs {
        active,
        address_limit,
        archive_pool,
        defs,
        global_imports,
        imports,
        init_tls,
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
        values,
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
    let mut data: Vec<_> = live_data.into_sorted_positions();
    data.retain(|&(oi, di)| !objects[oi].runtime_data(di));
    let retained_dwarf = dwarf::protected_objects(
        opts,
        objects,
        (0..objects.len()).filter(|&i| active[i]),
        resolve,
    );
    let segment_limits = dwarf::SegmentLimits::new(objects, &functions, &retained_dwarf)?;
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
    dwarf::order_segments(&mut passive_data, |key| segment_limits.data(key));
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
    dwarf::order_segments(&mut passive_elements, |&(oi, ei, _)| {
        segment_limits.element(&(oi, ei))
    });
    let element_ids: HashMap<_, _> = passive_elements
        .iter()
        .enumerate()
        .map(|(index, &(oi, ei, _))| ((oi, ei), index as u32))
        .collect();
    // As in current wasm-ld: read-only data, data, other names, TLS, then
    // BSS, each output segment in input order.
    let segment_starts =
        bald_wasm_data_order::data_order::by_output_segment(&mut data, |(oi, di)| {
            let tls = objects[oi].data[di].tls;
            let name = objects[oi].data_names[di];
            (segments::name(name, tls, opts.merge_data_segments), tls)
        });
    let mut strings = bald_wasm_strings::strings::Strings::new(opts, objects, &data)?;
    let mut data_addrs = RaggedTable::filled(objects.iter().map(|object| object.data.len()), None);
    let data_start = opts.global_base.unwrap_or(if opts.stack_first {
        opts.stack_size
    } else {
        1024
    });
    ensure!(
        !opts.stack_first || data_start >= opts.stack_size,
        "--global-base cannot be less than stack size when --stack-first is used"
    );
    let mut memory_end = data_start;
    let mut tls_bounds = None;
    for bounds in segment_starts.windows(2) {
        let segment = &data[bounds[0]..bounds[1]];
        // Each output segment starts at its largest alignment.
        let alignment = segment
            .iter()
            .map(|&(oi, di)| objects[oi].data[di].alignment())
            .max()
            .unwrap_or(0);
        memory_end = align(memory_end, alignment)?;
        let start = memory_end;
        // Ordinary segments depend on lengths and alignments, so body edits
        // preserve their address plan. String pools retain their content proof.
        if segment
            .iter()
            .all(|&(oi, di)| !objects[oi].data_strings[di] || strings.pool((oi, di)).is_none())
        {
            let shape: Vec<_> = segment
                .iter()
                .map(|&(oi, di)| {
                    let d = &objects[oi].data[di];
                    (1u64 << d.alignment(), d.bytes.len() as u64)
                })
                .collect();
            let (end, addresses) = bald_layout_sequence::place(
                opts.replan.as_deref(),
                b"wasm-data",
                memory_end,
                &shape,
            )?;
            for (&(oi, di), address) in segment.iter().zip(addresses) {
                data_addrs[oi][di] = Some(address);
            }
            memory_end = end;
            if segment
                .first()
                .is_some_and(|&(oi, di)| objects[oi].data[di].tls)
            {
                tls_bounds = Some((start, memory_end, alignment));
            }
            continue;
        }
        for &(i, di) in segment {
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
        }
        if segment
            .first()
            .is_some_and(|&(oi, di)| objects[oi].data[di].tls)
        {
            tls_bounds = Some((start, memory_end, alignment));
        }
    }
    // Without TLS, __tls_base is the start of the data, as in wasm-ld.
    let (tls_base, tls_end, tls_alignment) = tls_bounds.unwrap_or((data_start, data_start, 0));
    let tls_size = tls_end - tls_base;
    // Reachable symbols arrive in input-coordinate order. Collect their
    // common allocations in that same order, temporarily storing alignment
    // where their final address will go.
    let mut commons = BTreeMap::new();
    for &r in &symbols {
        let symbol = &objects[r.0].symbols[r.1];
        if symbol.common() {
            commons.insert(r, (u64::from(symbol.alignment), symbol.size));
        }
    }
    if commons.len() <= 8 {
        // A bounded number of direct scans avoids indexing overhead for
        // small links, including a few live commons among many dead ones.
        for (&r, (alignment, size)) in &mut commons {
            let name = objects[r.0].symbols[r.1].name;
            for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                for s in &object.symbols {
                    if s.common() && s.name == name {
                        *size = (*size).max(s.size);
                        *alignment = (*alignment).max(u64::from(s.alignment));
                    }
                }
            }
        }
    } else if !commons.is_empty() {
        // Scan inputs once rather than once per live common. Index only
        // retained names so dead commons do not grow temporary storage.
        let mut by_name: HashMap<_, _> = commons
            .iter_mut()
            .map(|(&r, allocation)| (objects[r.0].symbols[r.1].name, allocation))
            .collect();
        for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
            for s in &object.symbols {
                if s.common()
                    && let Some((alignment, size)) = by_name.get_mut(s.name)
                {
                    *size = (*size).max(s.size);
                    *alignment = (*alignment).max(u64::from(s.alignment));
                }
            }
        }
    }
    for (address, size) in commons.values_mut() {
        ensure!(
            *size <= u64::from(u32::MAX),
            "common data exceeds section size limit"
        );
        memory_end = align(memory_end, *address as u32)?;
        *address = memory_end;
        memory_end = memory_end
            .checked_add(*size)
            .context("common allocation overflow")?;
    }
    // As in wasm-ld, shared memory has an initialization flag only when some
    // data needs initializing.
    let init_flag = if opts.shared_memory && !(data.is_empty() && commons.is_empty()) {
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
        "stack size must be 16-byte aligned"
    );
    let stack_top = stack_bottom
        .checked_add(opts.stack_size)
        .context("stack size overflow")?;
    // As in wasm-ld, the heap base is aligned only when __heap_base is
    // defined; otherwise memory sizes count from the end of the data, which
    // follows the stack by default.
    let synthetic = &symbols[symbols.partition_point(|r| r.0 < synthetic_object)..];
    let heap_end = stack_top.max(data_end);
    let heap_base = if synthetic
        .iter()
        .any(|r| objects[r.0].symbols[r.1].name == "__heap_base")
    {
        align(heap_end, 4)?
    } else {
        heap_end
    };
    ensure!(heap_base <= address_limit, "linear memory overflow");
    let page = opts.page_size;
    // Like wasm-ld, memory64 is limited to 16 GiB.
    let max_pages = if memory64 {
        (1u64 << 34) / page
    } else {
        ((1u64 << 32) / page).min(u64::from(u32::MAX))
    };
    // The validations and diagnostics follow wasm-ld, which counts in bytes.
    let max_bytes = max_pages.saturating_mul(page);
    let max_heap = max_bytes.saturating_sub(heap_base);
    ensure!(
        opts.initial_heap.is_multiple_of(page),
        "initial heap must be aligned to the page size ({page} bytes)"
    );
    ensure!(
        opts.initial_heap <= max_heap,
        "initial heap too large, cannot be greater than {max_heap}"
    );
    let memory_bytes = heap_base + opts.initial_heap;
    // Like wasm-ld, a shared library asks for memory that holds its data and
    // initial heap too.
    let initial = if let Some(bytes) = opts.initial_memory {
        ensure!(
            bytes.is_multiple_of(page),
            "initial memory must be aligned to the page size ({page} bytes)"
        );
        ensure!(
            bytes >= memory_bytes,
            "initial memory too small, {memory_bytes} bytes needed"
        );
        ensure!(
            bytes / page <= max_pages,
            "initial memory too large, cannot be greater than {max_bytes}"
        );
        bytes / page
    } else {
        memory_bytes.div_ceil(page)
    };
    // wasm-ld does not hold memory that only its layout needs, such as a
    // high --global-base, to its option limit; the format's limit remains.
    let encodable = match (memory64, page) {
        (true, 1) => u64::MAX,
        (true, _) => 1u64 << 48,
        (false, _) => max_pages,
    };
    ensure!(
        initial <= encodable,
        "initial memory too large, cannot be greater than {}",
        encodable.saturating_mul(page)
    );
    if let Some(bytes) = opts.max_memory {
        let needed = initial.saturating_mul(page);
        ensure!(
            bytes.is_multiple_of(page),
            "maximum memory must be aligned to the page size ({page} bytes)"
        );
        ensure!(
            bytes >= needed,
            "maximum memory too small, {needed} bytes needed"
        );
        ensure!(
            bytes / page <= max_pages,
            "maximum memory too large, cannot be greater than {max_bytes}"
        );
    }
    // wasm-ld fixes no maximum at zero pages, so --no-growable-memory leaves
    // a module with no memory of its own (PIC output without data) growable.
    let maximum = if opts.no_growable_memory && initial != 0 {
        Some(initial)
    } else if let Some(bytes) = opts.max_memory {
        Some(bytes / page)
    } else if opts.shared_memory {
        // Shared memory needs a maximum. wasm-ld lets PIC output grow to the
        // limit, and fixes anything else at its initial size.
        Some(if opts.pic() { max_pages } else { initial })
    } else {
        None
    };
    ensure!(
        maximum.is_none_or(|n| n >= initial),
        "initial memory exceeds maximum memory"
    );
    Ok(LaidOut {
        memory: MemoryState {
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
            values,
            weak_functions,
        },
        init_tls,
        opts,
        objects,
        section_bounds,
        data_start,
        stack_bottom,
        heap_base,
    })
}
