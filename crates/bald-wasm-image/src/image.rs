use anyhow::{Context, Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{blob, name, section, uint};
use bald_wasm_image_layout::layout::Image;
use bald_wasm_object::object::TRAP_BODY;
use bald_wasm_output::output::Linked;
use bald_wasm_resolution::link::function_type_index;
use std::borrow::Cow;

fn body_ordinals(
    functions: &[(usize, usize)],
    imported: usize,
    index: impl Fn((usize, usize)) -> u32,
) -> std::collections::HashMap<(usize, usize), u32> {
    let imported = u32::try_from(imported).expect("function import count exceeds u32");
    // CODE excludes imports but includes every linker-made body. Native
    // ordinals must use the finalized function indices, including interleaved
    // signature stubs and runtime initializers, rather than input enumeration.
    functions
        .iter()
        .map(|&chunk| (chunk, index(chunk).checked_sub(imported).expect("native function precedes imports")))
        .collect()
}

pub fn image(input: Image<'_, '_>) -> Result<Linked> {
    let (
        input,
        bald_wasm_image_layout::layout::Layout {
            initialize_imported_bss,
            signature_stub_ids,
            mut table_functions,
            got,
            local_got_count: _,
            table_size,
            import_table: _,
            mut tables,
            table_ids,
            ctors_id,
            mut wrappers,
            wrapper_ids,
            synthetic_wrapper_ids,
            init_memory_id,
            data_relocs_id,
            global_relocs_id,
            start_id,
            function_count,
            mut code_offsets,
            mut code_offset,
            custom_strings,
            custom_offsets,
            custom_sizes: _,
        },
    ) = bald_wasm_image_layout::layout::prepare(input)?;
    let Image {
        active,
        address_limit,
        archive_pool,
        commons,
        mut constructors,
        ctors_id: _,
        data,
        data_addrs,
        data_end,
        defs,
        dtors: _,
        dynamic_got,
        element_ids,
        exports,
        features,
        function_ids,
        functions,
        mut global_imports,
        mut imports,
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
        retained_dwarf: _,
        runtime_exports,
        signature_stubs,
        stack_top,
        strings,
        symbols,
        synthetic_global_ids,
        synthetic_globals,
        synthetic_object,
        table64,
        mut tag_imports,
        timer,
        tls_alignment,
        tls_base,
        tls_id,
        tls_size,
        mut tls_type,
        mut type_maps,
        mut types,
        values,
        mut void_type,
        want_ctors,
        mut weak_functions,
        weak_start,
    } = input;
    // As in wasm-ld, live TLS needs atomics and bulk-memory, with or
    // without shared memory; cooperative threading needs no atomics.
    if opts.check_features && data.iter().any(|&(oi, di)| objects[oi].data[di].tls) {
        let missing: Vec<_> = ["bulk-memory", "atomics"]
            .into_iter()
            .filter(|&feature| !(opts.cooperative_threading() && feature == "atomics"))
            .filter(|feature| !features.contains(*feature))
            .map(|feature| format!("'{feature}' feature must be used in order to use thread-local storage"))
            .collect();
        ensure!(missing.is_empty(), "{}", missing.join("\n"));
    }
    let signature_prefix = if signature_stubs.is_empty() {
        0
    } else {
        let chunks: hashbrown::HashSet<_> = signature_stubs
            .iter()
            .map(|&(oi, si)| (oi, objects[oi].symbols[si].index as usize - objects[oi].imports.len()))
            .collect();
        functions.iter().take_while(|r| chunks.contains(*r)).count()
    };
    let import_order = bald_wasm_import_names::type_import_order::interleave(
        opts,
        objects,
        &active,
        &symbols,
        &imports,
        &tag_imports,
        |r| values.get(&r).copied(),
    );
    bald_wasm_used_types::retain(bald_wasm_used_types::Uses {
        opts,
        objects,
        active: &active,
        functions: &functions,
        signature_prefix,
        live_tags: &live_tags,
        live_globals: &live_globals,
        global_imports: &mut global_imports,
        tables: &mut tables,
        type_maps: &mut type_maps,
        types: &mut types,
        imports: &mut imports,
        tag_imports: &mut tag_imports,
        import_order: import_order.as_deref(),
        stubs: &mut weak_functions,
        wrappers: &mut wrappers,
        tls_type: &mut tls_type,
        void_type: &mut void_type,
        ctors: ctors_id.is_some(),
        tls: tls_id.is_some(),
        void_later: init_memory_id.is_some() || data_relocs_id.is_some() || global_relocs_id.is_some(),
    })?;
    let resolution_cache = resolution_cache.freeze();
    let startup_tls_base = opts.startup_tls_base(&synthetic_globals);
    // PIC imports __memory_base, __table_base and a used __stack_pointer
    // from env; other links define the linker's globals after the imports.
    let synthetic_global_indices: hashbrown::HashMap<String, u64> = (global_imports.iter())
        .enumerate()
        .filter(|(_, import)| import.module == "env")
        .map(|(index, import)| (import.name.to_owned(), index as u64))
        .chain(
            (synthetic_global_ids.iter())
                .map(|(global, &id)| (global.name().to_owned(), global_imports.len() as u64 + u64::from(id))),
        )
        .collect();
    let (memory_base, table_base) = if opts.pic() {
        (synthetic_global_indices["__memory_base"] as u32, synthetic_global_indices["__table_base"] as u32)
    } else {
        (0, 1)
    };
    let call_imports = if opts.shared() {
        bald_wasm_import_names::weak_call_indices(opts, objects, &symbols, &imports)
    } else {
        hashbrown::HashMap::new()
    };
    if !call_imports.is_empty() {
        let indices: hashbrown::HashMap<_, _> =
            call_imports.iter().map(|(r, &index)| (values[r], u64::from(index))).collect();
        for function in &mut table_functions {
            if let Some(&index) = indices.get(function) {
                *function = index;
            }
        }
    }
    let patcher = bald_wasm_patch::Patcher {
        call_imports: &call_imports,
        opts,
        objects,
        type_maps: &type_maps,
        custom_offsets: &custom_offsets,
        values: &values,
        dynamic_got: &dynamic_got,
        got: &got,
        table_ids: &table_ids,
        custom_strings: &custom_strings,
        strings: &strings,
        address_limit,
        tls_base,
        // As in wasm-ld, PIC output without shared memory locates TLS
        // variables relative to __memory_base in debug info.
        tls_debug: (opts.multithreaded() || !opts.pic()) && data.iter().any(|&(oi, di)| objects[oi].data[di].tls),
        data_addrs: &data_addrs,
        function_ids: &function_ids,
        defs: &defs,
        resolution_cache: &resolution_cache,
        weak_start,
        weak_end: weak_start + weak_functions.partition_point(|stub| !stub.slot) as u32,
        signature_stub_ids: &signature_stub_ids,
        synthetic_global_indices: &synthetic_global_indices,
    };
    let resolve = |r| patcher.resolve(r);
    let mut compressed_bodies = Vec::new();
    if opts.compress_relocations {
        let mut offset = Vec::new();
        uint(&mut offset, function_count);
        let mut position = offset.len() as u32;
        let mut locations =
            bald_wasm_compress::compress::locations::Locations::new(objects.iter().map(|object| object.code.len()));
        for &(oi, ci) in &functions {
            let chunk = &objects[oi].code[ci];
            ensure!(
                !objects[oi].relocs(chunk).iter().any(|r| matches!(r.kind, 8 | 22)),
                "function-offset relocation in compressed code is unsupported"
            );
            let patched = patcher.patch(oi, chunk, None, None, &code_offsets)?;
            let (bytes, mut location) = bald_wasm_segments::segments::rewrite_code(
                &objects[oi],
                ci,
                &patched,
                |di| passive_ids[&(oi, di)],
                |ei| element_ids[&(oi, ei)],
                true,
            )?;
            offset.clear();
            uint(&mut offset, bytes.len().try_into()?);
            position = position.checked_add(offset.len().try_into()?).context("code section overflow")?;
            location.start = position;
            locations.insert((oi, ci), location);
            position = position.checked_add(bytes.len().try_into()?).context("code section overflow")?;
            compressed_bodies.push(bytes.into_owned());
        }
        code_offsets = locations;
    }
    timer.phase("wasm-compress");
    let (mut output, mut p) = bald_wasm_image_prefix::emit(bald_wasm_image_prefix::Prefix {
        signature_prefix,
        opts,
        objects,
        data: &data,
        active: &active,
        data_end,
        table_size,
        libraries: &libraries,
        exports: &exports,
        symbols: &symbols,
        dynamic_got: &dynamic_got,
        types,
        imports: &imports,
        global_imports: &global_imports,
        tag_imports: &tag_imports,
        import_order: import_order.as_deref(),
        tables: &tables,
        maximum,
        memory64,
        initial,
        function_count,
        functions: &functions,
        type_maps: &type_maps,
        weak_functions: &weak_functions,
        tls_type: tls_id.map(|_| tls_type),
        emit_ctors: ctors_id.is_some(),
        void_type,
        wrappers: &wrappers,
        emit_memory_init: init_memory_id.is_some(),
        emit_data_relocs: data_relocs_id.is_some(),
        emit_global_relocs: global_relocs_id.is_some(),
        live_tags: &live_tags,
    })?;
    let (output_global_count, abi_exports) = bald_wasm_image_sections::emit(bald_wasm_image_sections::Input {
        active: &active,
        features: &features,
        synthetic_globals,
        stack_top,
        memory64,
        pointer_type,
        tls_base,
        tls_size,
        tls_alignment: (data.iter().any(|&(oi, di)| objects[oi].data[di].tls)).then_some(tls_alignment),
        live_globals: &live_globals,
        code_offsets: &code_offsets,
        data: &data,
        exports,
        wrapper_ids: &wrapper_ids,
        synthetic_wrapper_ids: &synthetic_wrapper_ids,
        global_imports: &global_imports,
        want_ctors,
        ctors_id,
        runtime_exports,
        tls_id,
        synthetic_global_ids: &synthetic_global_ids,
        init_memory_id,
        init_flag,
        global_relocs_id,
        data_relocs_id,
        start_id,
        tables: &tables,
        table_functions,
        passive_elements: &passive_elements,
        table64,
        imports: &imports,
        function_count,
        patcher: &patcher,
        output: &mut output,
        p: &mut p,
    })?;
    let target_address = |r: Ref, addend: i64| {
        let symbol = &objects[r.0].symbols[r.1];
        let (global, value) = if let Some(&global) = dynamic_got.get(&r) {
            (Some(global), 0)
        } else if symbol.kind == 0 {
            // A missing weak function's null address is absolute, even with
            // a nonzero loader table base.
            if patcher.is_stub(values[&r]) {
                (None, 0)
            } else {
                (Some(table_base), *table_ids.for_symbol(Some(r), values[&r]).expect("missing function table index"))
            }
        } else {
            // Undefined data not imported (hidden weak) is at address zero,
            // not relative to __memory_base.
            (
                ((!symbol.absolute() && !symbol.undefined()) || r.0 == synthetic_object).then_some(memory_base),
                values[&r],
            )
        };
        let mut offset = value.wrapping_add(addend as u64);
        if symbol.kind == 1 && !symbol.undefined() && !symbol.common() && !symbol.absolute() {
            offset = u64::try_from(i128::from(symbol.offset) + i128::from(addend))
                .ok()
                .and_then(|offset| strings.address((r.0, symbol.index as usize), offset))
                .unwrap_or(offset);
        }
        bald_wasm_shared::shared::Address { global, offset: offset & address_limit, got: dynamic_got.contains_key(&r) }
    };
    // Ordinary data acquired addresses monotonically in layout order. Pooled
    // strings and common symbols are appended separately and still need sorting.
    let mut pending_segments =
        bald_wasm_segments::segments::Pending::new(strings.pools.is_empty() && commons.is_empty());
    let zeroed = (!opts.pic() || opts.pie()) && opts.import_memory.is_none();
    // As in wasm-ld, only BSS is left out of the data section: TLS zeros
    // stay in the one TLS segment that each thread's block copies.
    let zero_fill = !opts.emit_relocs && (init_memory_id.is_some() || zeroed);
    let mut function_offsets = bald_wasm_patch::FunctionOffsets::new();
    for &(oi, di) in &data {
        if objects[oi].data_strings[di] && strings.pool((oi, di)).is_some() {
            continue;
        }
        let d = &objects[oi].data[di];
        let name = bald_wasm_segments::segments::name(objects[oi].data_names[di], d.tls, opts.merge_data_segments);
        let previous_offsets = function_offsets.len();
        pending_segments.push((
            name,
            data_addrs[oi][di].expect("missing data address"),
            if d.relocs.is_empty() {
                Cow::Borrowed(d.bytes)
            } else {
                Cow::Owned(patcher.patch_data(oi, di, &code_offsets, &mut function_offsets)?)
            },
            d.tls,
            // A function-relative initializer may become nonzero once the
            // synthetic CODE prefix is added; retain its storage until then.
            name.starts_with(".bss") && zero_fill && function_offsets.len() == previous_offsets,
        ));
    }
    for &(address, size) in commons.values() {
        pending_segments.push((".bss", address, Cow::Owned(vec![0; usize::try_from(size)?]), false, zero_fill));
    }
    for pool in &strings.pools {
        pending_segments.push((
            pool.name.as_str(),
            pool.base.unwrap(),
            Cow::Borrowed(pool.bytes.as_slice()),
            false,
            false,
        ));
    }
    let mut output_segments = pending_segments.finish()?;
    let mut data_count = passive_data.len() as u32;
    for segment in &mut output_segments {
        if segment.runtime.index.is_some() {
            segment.runtime.index = Some(data_count);
            data_count += 1;
        }
    }
    // PIC output combines its active data into one segment at
    // __memory_base; with cooperative threading the TLS templates follow
    // it, passive, as in wasm-ld.
    let pic_templates = opts.pic() && opts.cooperative_threading();
    let combined_data = if pic_templates || opts.pie() {
        output_segments.iter().any(|s| s.runtime.index.is_some() && !(pic_templates && s.runtime.tls))
    } else {
        data_end != 0
    };
    if pic_templates {
        let mut next = passive_data.len() as u32 + u32::from(combined_data);
        for segment in output_segments.iter_mut().filter(|s| s.runtime.tls) {
            if segment.runtime.index.is_some() {
                segment.runtime.index = Some(next);
                next += 1;
            }
        }
    }
    let segments: Vec<_> = output_segments.iter().map(|s| s.runtime.clone()).collect();
    let tls_got: Vec<_> = got
        .iter()
        .filter(|(r, _)| {
            opts.multithreaded()
                && !dynamic_got.contains_key(r)
                && !objects[r.0].symbols[r.1].undefined()
                && objects[r.0].symbols[r.1].flags & 0x100 != 0
        })
        .map(|(&r, &index)| (index, values[&r] - tls_base))
        .collect();
    let mut tls_stores = Vec::new();
    if opts.pic() || opts.import_dynamic() || !libraries.is_empty() {
        for &(oi, di) in &data {
            if !objects[oi].data[di].tls {
                continue;
            }
            for rel in objects[oi].relocs(&objects[oi].data[di]) {
                if matches!(rel.kind, 2 | 5 | 16 | 19)
                    && (opts.pic() || dynamic_got.contains_key(&resolve((oi, rel.index()))))
                {
                    ensure!(
                        rel.width() == if memory64 { 8 } else { 4 },
                        "dynamic data relocation width does not match memory width"
                    );
                    tls_stores.push((
                        data_addrs[oi][di].expect("missing data address") - tls_base + rel.offset as u64,
                        target_address(resolve((oi, rel.index())), rel.addend),
                    ));
                }
            }
        }
    }
    // With cooperative threading, the TLS base is set through
    // __wasm_set_tls_base: an import, or an input's definition.
    let set_tls_base = opts.cooperative_threading().then(|| {
        let name = "__wasm_set_tls_base";
        (imports.iter().position(|(import, _)| import.module == "env" && import.name == name))
            .map(|index| index as u32)
            .or_else(|| (defs.get(name).and_then(|r| values.get(r))).map(|&value| value as u32))
            .expect("cooperative TLS base setter")
    });
    let tls = bald_wasm_runtime::runtime::Tls {
        base: tls_base,
        size: tls_size,
        set: set_tls_base,
        global: global_imports.len() as u32 + synthetic_global_ids.get(&opts.tls_base()).copied().unwrap_or(0),
        got: &tls_got,
        stores: &tls_stores,
    };
    let output_data_count = if opts.pic() && !opts.shared_memory() {
        passive_data.len() as u32
            + u32::from(combined_data)
            + if pic_templates {
                (output_segments.iter()).filter(|s| s.runtime.tls && s.runtime.index.is_some()).count() as u32
            } else {
                0
            }
    } else {
        data_count
    };
    // As in wasm-ld, threads need the data count for their TLS templates;
    // without data segments there is no count section.
    if output_data_count != 0 && (opts.shared_memory() || !passive_data.is_empty() || opts.cooperative_threading()) {
        p.clear();
        uint(&mut p, output_data_count);
        section(&mut output, 12, &p);
    }
    // Linker functions precede native code; command wrappers follow it.
    // Build their small prefix before reserving the native body span.
    // Constructors run in priority order, input order within one.
    constructors.sort_by_key(|(priority, _)| *priority);
    let code_tail = (|| -> Result<(Vec<u8>, usize)> {
        let mut tail = Vec::new();
        if ctors_id.is_some() {
            let mut body = vec![0];
            for &(_, r) in &constructors {
                body.push(0x10);
                uint(&mut body, values[&r].try_into()?);
                // Like wasm-ld, drop whatever a constructor returns.
                let ty = objects[r.0].type_info.function(function_type_index(objects, r)?)?;
                body.extend(ty.results().iter().map(|_| 0x1a));
            }
            body.push(0x0b);
            blob(&mut tail, &body);
        }
        if tls_id.is_some() {
            blob(&mut tail, &bald_wasm_runtime::runtime::init_tls(&segments, &tls, memory64));
        }
        let middle_start = tail.len();
        for _ in &weak_functions {
            blob(&mut tail, TRAP_BODY);
        }
        let append_memory_init = |tail: &mut Vec<u8>| {
            if opts.shared_memory() && init_memory_id.is_some() {
                blob(
                    tail,
                    &bald_wasm_runtime::runtime::init_memory(
                        &segments,
                        init_flag,
                        &tls,
                        memory64,
                        opts.pic().then_some(memory_base),
                    ),
                );
            }
            if opts.cooperative_threading() && init_memory_id.is_some() {
                blob(
                    tail,
                    &bald_wasm_runtime::runtime::init_memory_cooperative(
                        &segments,
                        &tls,
                        initialize_imported_bss,
                        memory64,
                        opts.pic().then_some(memory_base),
                    ),
                );
            } else if initialize_imported_bss && !opts.shared_memory() {
                blob(
                    tail,
                    &bald_wasm_runtime::runtime::init_bss(&segments, memory64, opts.pic().then_some(memory_base)),
                );
            }
        };
        if opts.pic() {
            // Without shared memory the TLS block is ordinary module data:
            // __tls_base and TLS GOT entries are __memory_base-relative.
            let tls_base =
                bald_wasm_shared::shared::Address { global: Some(memory_base), offset: tls_base, got: false };
            let initializers: Vec<_> = (startup_tls_base.then_some((tls.global, tls_base)))
                .into_iter()
                .chain(
                    got.iter()
                        .filter(|(r, _)| {
                            !dynamic_got.contains_key(r)
                                && (!opts.multithreaded() || objects[r.0].symbols[r.1].flags & 0x100 == 0)
                        })
                        .map(|(&r, &index)| (index, target_address(r, 0))),
                )
                .collect();
            let mut stores = vec![];
            for &(oi, di) in &data {
                let d = &objects[oi].data[di];
                for rel in objects[oi].relocs(d) {
                    if !(opts.multithreaded() && d.tls) && matches!(rel.kind, 2 | 5 | 16 | 19) {
                        ensure!(
                            rel.width() == if memory64 { 8 } else { 4 },
                            "dynamic data relocation width does not match memory width"
                        );
                        stores.push((
                            data_addrs[oi][di].expect("missing data address") + rel.offset as u64,
                            target_address(resolve((oi, rel.index())), rel.addend),
                        ));
                    }
                }
            }
            if data_relocs_id.is_some() {
                blob(
                    &mut tail,
                    &bald_wasm_shared::shared::apply_relocations(&[], &stores, Some(memory_base), memory64),
                );
            }
            append_memory_init(&mut tail);
            if let Some(global_relocs_id) = global_relocs_id {
                blob(
                    &mut tail,
                    &bald_wasm_shared::shared::apply_relocations(&initializers, &[], Some(memory_base), memory64),
                );
                // As in wasm-ld, __wasm_start applies the global relocations,
                // then initializes memory.
                if let Some(init_memory_id) = init_memory_id {
                    blob(&mut tail, &bald_wasm_runtime::runtime::start(&[global_relocs_id, init_memory_id]));
                }
            }
        } else {
            if data_relocs_id.is_some() {
                // Dynamic imports in non-PIC output: like wasm-ld, store the
                // imported data and function addresses that the patcher left
                // zero.
                let mut stores = vec![];
                for &(oi, di) in &data {
                    let d = &objects[oi].data[di];
                    for rel in objects[oi].relocs(d) {
                        let target = resolve((oi, rel.index()));
                        if !(opts.multithreaded() && d.tls)
                            && matches!(rel.kind, 2 | 5 | 16 | 19)
                            && dynamic_got.contains_key(&target)
                        {
                            ensure!(
                                rel.width() == if memory64 { 8 } else { 4 },
                                "dynamic data relocation width does not match memory width"
                            );
                            stores.push((
                                data_addrs[oi][di].expect("missing data address") + rel.offset as u64,
                                target_address(target, rel.addend),
                            ));
                        }
                    }
                }
                blob(&mut tail, &bald_wasm_shared::shared::apply_relocations(&[], &stores, None, memory64));
            }
            append_memory_init(&mut tail);
        }
        Ok((tail, middle_start))
    })();
    let (mut code_prefix, middle_start) = code_tail?;
    let code_middle = code_prefix.split_off(middle_start);
    let prefix_len = u32::try_from(code_prefix.len() + code_middle.len()).context("code section overflow")?;
    code_offsets.shift(&functions[..signature_prefix], code_prefix.len().try_into()?)?;
    code_offsets.shift(&functions[signature_prefix..], prefix_len)?;
    code_offset = code_offset.checked_add(prefix_len).context("code section overflow")?;
    crate::offsets::refresh(&mut output_segments, &patcher, &code_offsets, function_offsets)?;
    let mut code_tail = Vec::new();
    for (_, body) in wrappers {
        blob(&mut code_tail, &body);
    }
    bald_wasm_image_code::emit(bald_wasm_image_code::Input {
        code_prefix: &code_prefix,
        code_middle: &code_middle,
        signature_prefix,
        code_offset,
        function_count,
        functions: &functions,
        code_offsets: &code_offsets,
        passive_ids: &passive_ids,
        element_ids: &element_ids,
        archive_pool: &archive_pool,
        passive_data: &passive_data,
        patcher: &patcher,
        output: &mut output,
        p: &mut p,
        code_tail: Ok(code_tail),
        compressed_bodies: &compressed_bodies,
        output_data_count,
        output_segments: &output_segments,
    })?;
    let mut staged = None;
    if !opts.pic() || opts.shared_memory() {
        let segments = passive_data.iter().map(|&(oi, di)| (None, objects[oi].data[di].bytes)).chain(
            output_segments.iter().filter_map(|segment| {
                segment.runtime.index.map(|_| {
                    // Shared memory's data, and the TLS templates of
                    // cooperative threading, are passive.
                    let passive = opts.shared_memory() || (opts.cooperative_threading() && segment.runtime.tls);
                    ((!passive).then_some(segment.runtime.address), segment.bytes.as_ref())
                })
            }),
        );
        // Stream large literal data instead of copying it into the module.
        // Code-heavy links and consumers of the complete in-memory module
        // keep the contiguous path.
        let stream = code_offset < 256 * 1024
            && !opts.emit_relocs
            && !opts.print_map
            && opts.map.is_none()
            && opts.build_id.is_none()
            && segments.clone().map(|(_, bytes)| bytes.len()).sum::<usize>() >= 1024 * 1024;
        if stream {
            staged = Some(bald_wasm_output::output::Staged::new(&opts.output, &output, segments, memory64)?);
            output.clear();
        } else {
            bald_wasm_segments::segments::emit_data(&mut output, segments, memory64)?;
        }
    } else if output_data_count != 0 {
        p.clear();
        uint(&mut p, output_data_count);
        for &(oi, di) in &passive_data {
            p.push(1);
            blob(&mut p, objects[oi].data[di].bytes);
        }
        let combined =
            || (output_segments.iter()).filter(|s| s.runtime.index.is_some() && !(pic_templates && s.runtime.tls));
        if combined_data {
            let stored_end = combined().map(|s| s.runtime.address + s.bytes.len() as u64).max().unwrap_or(0);
            let mut merged = vec![0; usize::try_from(stored_end)?];
            for segment in combined() {
                let start = segment.runtime.address as usize;
                merged[start..start + segment.bytes.len()].copy_from_slice(&segment.bytes);
            }
            p.extend([0, 0x23]);
            uint(&mut p, memory_base);
            p.push(0x0b);
            blob(&mut p, &merged);
        }
        for segment in (output_segments.iter()).filter(|s| pic_templates && s.runtime.tls) {
            if segment.runtime.index.is_some() {
                p.push(1);
                blob(&mut p, &segment.bytes);
            }
        }
        section(&mut output, 11, &p);
    }
    // As in wasm-ld, custom sections keep the order in which the inputs
    // first name them.
    let mut custom_output = Vec::<(&str, Cow<'_, [u8]>)>::new();
    let mut custom_index = hashbrown::HashMap::<&str, usize>::new();
    let mut patches = Vec::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for custom in &object.custom {
            if !custom_offsets.contains_key(&(oi, custom.section)) {
                continue;
            }
            let at = *custom_index.entry(custom.name.as_str()).or_insert_with(|| {
                custom_output.push((custom.name.as_str(), Cow::Borrowed(&[])));
                custom_output.len() - 1
            });
            if custom_strings.pool((oi, custom.section)).is_none() {
                patches.push((at, oi, custom));
            }
        }
    }
    // Relocate every contribution at once (debug info is most of a -g
    // image), then concatenate them in input order.
    let patch = |&(_, oi, custom): &(usize, usize, &bald_wasm_object::object::Custom<'_>)| {
        patcher.patch(oi, &custom.chunk, None, Some(bald_wasm_patch::tombstone(&custom.name)), &code_offsets)
    };
    let patched: Vec<Result<Vec<u8>>> = match archive_pool.as_deref() {
        Some(pool) => pool.install(|| {
            use rayon::prelude::*;
            patches.par_iter().map(patch).collect()
        }),
        None => patches.iter().map(patch).collect(),
    };
    for ((at, oi, custom), bytes) in patches.into_iter().zip(patched) {
        let bytes = bytes?;
        let contents = &mut custom_output[at].1;
        if contents.is_empty() {
            *contents = Cow::Owned(bytes);
        } else {
            if custom.name == "__llvm_covfun" {
                let offset = custom_offsets[&(oi, custom.section)] as usize;
                contents.to_mut().resize(offset, 0);
            }
            contents.to_mut().extend(bytes);
        }
    }
    for pool in &custom_strings.pools {
        let bytes = Cow::Borrowed(pool.bytes.as_slice());
        match custom_index.get(pool.name.as_str()) {
            Some(&at) => custom_output[at].1 = bytes,
            None => custom_output.push((pool.name.as_str(), bytes)),
        }
    }
    for (section_name, bytes) in custom_output {
        p.clear();
        name(&mut p, section_name);
        p.extend_from_slice(&bytes);
        section(&mut output, 0, &p);
    }
    if opts.emit_relocs {
        bald_wasm_emit::emit::Final {
            opts,
            objects,
            active: &active,
            resolve: &resolve,
            symbols: &symbols,
            values: &values,
            functions: &functions,
            function_ids: &function_ids,
            globals: &live_globals,
            synthetic_globals: synthetic_global_ids.len(),
            synthetic_global_indices: &synthetic_global_indices,
            tags: &live_tags,
            data: &data,
            passive_data: &passive_data,
            data_addrs: &data_addrs,
            code_offsets: &code_offsets,
            type_maps: &type_maps,
            custom_offsets: &custom_offsets,
            custom_strings: &custom_strings,
            strings: &strings,
            segments: &output_segments,
            imported: [imports.len(), 0, global_imports.len(), 0, tag_imports.len(), tables.imports.len()],
            dynamic_got: &dynamic_got,
            indirect_table: tables.indirect,
            wrapper_ids: &wrapper_ids,
            abi_exports,
            ctors_id,
            tls_id,
            constructors: &constructors,
        }
        .append(&mut output)?;
    }
    timer.phase("wasm-emit");
    let placed = opts.record_patch.then(|| {
        use bald_wasm_incr_snapshot::record::{Spot, place_mapped};
        use rayon::prelude::*;
        let bodies = body_ordinals(&functions, imports.len(), |(oi, ci)| {
            function_ids[oi][ci].expect("retained function has no output index")
        });
        let linked: Vec<usize> = (0..objects.len()).filter(|&oi| active[oi] && oi != synthetic_object).collect();
        let placed = |oi: usize| {
            let object = &objects[oi];
            // Passive payloads and TLS templates use their segment positions.
            let spot = |di: usize| {
                if let Some(&index) = passive_ids.get(&(oi, di)) {
                    return Spot::Segment((index, 0));
                }
                let Some(address) = data_addrs[oi][di] else {
                    return Spot::Dead;
                };
                if object.data_strings[di] && strings.pool((oi, di)).is_some() {
                    return Spot::Fixed;
                }
                if opts.shared_memory() || (object.data[di].tls && (!opts.pic() || pic_templates)) {
                    return bald_wasm_incr_state::segments::data_position(Some(address), &output_segments)
                        .map_or(Spot::Fixed, Spot::Segment);
                }
                Spot::Address(address)
            };
            place_mapped(
                object,
                opts,
                |ci| bodies.get(&(oi, ci)).copied(),
                spot,
                |element, index| {
                    let ids = if element { &element_ids } else { &passive_ids };
                    ids.get(&(oi, index)).copied()
                },
                bald_wasm_incr_state::offsets::binder(objects, oi, &bodies, |r| patcher.resolve(r)),
                |custom| custom_offsets.get(&(oi, custom.section)).copied(),
            )
        };
        // Hashing every object's metadata is a pass over its bytes.
        match archive_pool.as_deref() {
            Some(pool) => pool.install(|| linked.par_iter().map(|&oi| placed(oi)).collect()),
            None => linked.iter().map(|&oi| placed(oi)).collect::<Vec<_>>(),
        }
    });
    let mut linked = bald_wasm_finish::finish::finish(bald_wasm_finish::finish::Finish {
        active,
        archive_pool,
        ctors_id,
        data_end,
        data_relocs_id,
        features,
        function_count,
        function_ids,
        functions,
        global_imports,
        global_relocs_id,
        got,
        imports,
        init_memory_id,
        objects,
        opts,
        output,
        output_data_count,
        output_global_count,
        output_segments,
        passive_data,
        staged,
        symbols,
        start_id,
        synthetic_global_ids,
        timer,
        tls_id,
        tls_base,
        values,
        weak_functions,
        weak_start,
        wrapper_ids,
        synthetic_wrapper_ids,
    })?;
    (linked.placed, linked.data_end) = (placed, data_end);
    Ok(linked)
}

#[cfg(test)]
mod tests {
    use super::body_ordinals;

    #[test]
    fn snapshots_follow_runtime_bodies_and_interleaved_signature_stubs() {
        let functions = [(2, 4), (0, 1), (1, 0)];
        // Three imports, then ctor/TLS bodies, the native signature stub,
        // two runtime helpers, ordinary native bodies, and command wrappers.
        let indices = [5, 8, 9];
        let bodies = body_ordinals(&functions, 3, |key| {
            indices[functions.iter().position(|&function| function == key).unwrap()]
        });
        assert_eq!(bodies[&(2, 4)], 2);
        assert_eq!(bodies[&(0, 1)], 5);
        assert_eq!(bodies[&(1, 0)], 6);
        assert!(!bodies.contains_key(&(0, 0)));
        // Imports alone do not add a CODE body; an ordinary module keeps
        // the same dense body numbering as before.
        for imports in [0, 3, 127, 128] {
            let bodies = body_ordinals(&functions, imports, |key| {
                imports as u32 + functions.iter().position(|&function| function == key).unwrap() as u32
            });
            assert_eq!([bodies[&(2, 4)], bodies[&(0, 1)], bodies[&(1, 0)]], [0, 1, 2]);
        }
    }
}
