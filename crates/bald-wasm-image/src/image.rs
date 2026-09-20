use crate::object::*;
use anyhow::{Context, Result, bail, ensure};
use bald_wasm_binary::binary::{blob, name, pointer, section, uint, uint_len};
use hashbrown::HashSet;
use std::collections::BTreeMap;

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.

use bald_wasm_image_layout::layout::Image;
use bald_wasm_output::output::Linked;
pub fn image(input: Image<'_, '_>) -> Result<Linked> {
    let (
        input,
        bald_wasm_image_layout::layout::Layout {
            initialize_imported_bss,
            signature_stub_ids,
            table_functions,
            got,
            local_got_count: _,
            table_size,
            import_table: _,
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
            mut code_offsets,
            code_offset,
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
        ctors_id,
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
        retained_dwarf: _,
        runtime_exports,
        signature_stubs: _,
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
    } = input;
    let _resolve =
        |r| resolution_cache.resolve(r, || bald_wasm_resolution::link::resolve(objects, &defs, r));
    let is_stub = |value: u64| {
        (u64::from(weak_start)..u64::from(tls_id)).contains(&value)
            || signature_stub_ids.contains(&value)
    };
    let resolution_cache = resolution_cache.freeze();
    let resolve = |r| resolution_cache.resolve(r, || crate::link::resolve(objects, &defs, r));
    let patcher = bald_wasm_patch::Patcher {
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
        data_addrs: &data_addrs,
        resolve: &resolve,
        is_stub: &is_stub,
    };
    let mut compressed_bodies = Vec::new();
    if opts.compress_relocations {
        let mut offset = Vec::new();
        uint(&mut offset, function_count);
        let mut position = offset.len() as u32;
        let mut locations = bald_wasm_compress::compress::locations::Locations::new(
            objects.iter().map(|object| object.code.len()),
        );
        for &(oi, ci) in &functions {
            let chunk = &objects[oi].code[ci];
            ensure!(
                !objects[oi]
                    .relocs(chunk)
                    .iter()
                    .any(|r| matches!(r.kind, 8 | 22)),
                "function-offset relocation in compressed code is unsupported"
            );
            let patched = patcher.patch(oi, chunk, None, false, &code_offsets)?;
            let (bytes, mut location) = crate::segments::rewrite_code(
                &objects[oi],
                ci,
                &patched,
                |di| passive_ids[&(oi, di)],
                |ei| element_ids[&(oi, ei)],
                true,
            )?;
            offset.clear();
            uint(&mut offset, bytes.len().try_into()?);
            position = position
                .checked_add(offset.len().try_into()?)
                .context("code section overflow")?;
            location.start = position;
            locations.insert((oi, ci), location);
            position = position
                .checked_add(bytes.len().try_into()?)
                .context("code section overflow")?;
            compressed_bodies.push(bytes.into_owned());
        }
        code_offsets = locations;
    }
    timer.phase("wasm-compress");
    let (mut output, mut p) = bald_wasm_image_prefix::emit(bald_wasm_image_prefix::Prefix {
        opts,
        objects,
        data: &data,
        active: &active,
        data_end,
        table_size,
        libraries: &libraries,
        exports: &exports,
        symbols: &symbols,
        types,
        imports: &imports,
        global_imports: &global_imports,
        tag_imports: &tag_imports,
        tables: &tables,
        maximum,
        memory64,
        initial,
        function_count,
        functions: &functions,
        type_maps: &type_maps,
        weak_functions: &weak_functions,
        tls_type,
        emit_ctors,
        void_type,
        wrappers: &wrappers,
        emit_memory_init,
        emit_global_relocs,
        live_tags: &live_tags,
    })?;
    let mut export_rows = Vec::new();
    if let Some(name) = &opts.export_memory {
        export_rows.push((name.clone(), 2, 0));
    }
    if opts.export_table {
        export_rows.push((
            "__indirect_function_table".into(),
            1,
            tables.indirect.unwrap(),
        ));
    }
    let mut globals = Vec::<(u32, Vec<u8>)>::new();
    for (name, mutable) in synthetic_globals {
        let (mutable, value) = match name.as_str() {
            "__stack_pointer" => (true, stack_top),
            "__memory_base" => (mutable, 0),
            "__table_base" => (mutable, opts.table_base),
            "__tls_base" => (mutable, if opts.shared_memory { 0 } else { tls_base }),
            "__tls_size" => (false, tls_size),
            "__tls_align" => (
                false,
                if tls_size == 0 {
                    0
                } else {
                    1u64 << tls_alignment
                },
            ),
            _ => unreachable!(),
        };
        let mut init = Vec::new();
        pointer(&mut init, value, memory64);
        globals.push((u32::from(pointer_type) | (u32::from(mutable) << 8), init));
    }
    for &(oi, gi) in &live_globals {
        let chunk = &objects[oi].defined_globals[gi];
        let patched = patcher.patch(oi, chunk, None, false, &code_offsets)?;
        let mut init = Vec::new();
        let mut last = 0;
        let relocated: HashSet<_> = objects[oi]
            .relocs(chunk)
            .iter()
            .map(|rel| rel.offset)
            .collect();
        for reference in &objects[oi].global_refs[gi] {
            if relocated.contains(&reference.start) {
                continue;
            }
            init.extend_from_slice(&patched[last..reference.start]);
            if reference.kind == 6 {
                bald_binary_write::write_sleb128(
                    &mut init,
                    i64::from(
                        *type_maps[oi]
                            .get(reference.index as usize)
                            .context("invalid initializer type index")?,
                    ),
                );
            } else {
                let si = objects[oi].initializer_symbol(reference)?;
                uint(&mut init, values[&resolve((oi, si))].try_into()?);
            }
            last = reference.end;
        }
        init.extend_from_slice(&patched[last..]);
        globals.push((
            bald_wasm_value_types::remap_value(objects[oi].global_types[gi], &type_maps[oi])?,
            init,
        ));
    }
    let mut got_rows: Vec<_> = got
        .iter()
        .filter(|(r, _)| !dynamic_got.contains_key(r))
        .collect();
    got_rows.sort_unstable_by_key(|(_, index)| **index);
    for (&r, _) in got_rows {
        let mut value = values[&r];
        if objects[r.0].symbols[r.1].kind == 0 {
            value = if is_stub(value) { 0 } else { table_ids[&value] };
        }
        let mut init = Vec::new();
        pointer(&mut init, value, memory64);
        globals.push((
            u32::from(pointer_type)
                | (u32::from(
                    opts.pic()
                        || (opts.shared_memory && objects[r.0].symbols[r.1].flags & 0x100 != 0),
                ) << 8),
            init,
        ));
    }
    for (name, r) in exports {
        let s = &objects[r.0].symbols[r.1];
        let value = *values.get(&r).context("missing export value")?;
        match s.kind {
            0 => export_rows.push((
                name,
                0,
                wrapper_ids.get(&r).copied().unwrap_or(value.try_into()?),
            )),
            1 => {
                let id = global_imports.len() as u32 + globals.len() as u32;
                let mut init = Vec::new();
                let value = if opts.pic() && s.flags & 0x100 != 0 {
                    value - tls_base
                } else {
                    value
                };
                pointer(&mut init, value, memory64);
                globals.push((u32::from(pointer_type), init));
                export_rows.push((name, 3, id));
            }
            2 => export_rows.push((name, 3, value.try_into()?)),
            4 => export_rows.push((name, 4, value.try_into()?)),
            5 => export_rows.push((name, 1, value.try_into()?)),
            _ => bail!("unsupported export {name}"),
        }
    }
    if opts.pic() {
        export_rows.push(("__wasm_apply_data_relocs".into(), 0, data_relocs_id));
    }
    if want_ctors && !export_rows.iter().any(|(n, _, _)| n == "__wasm_call_ctors") {
        export_rows.push(("__wasm_call_ctors".into(), 0, ctors_id));
    }
    for name in runtime_exports {
        let (kind, index) = if name == "__wasm_init_tls" {
            (0, tls_id)
        } else {
            (3, global_imports.len() as u32 + synthetic_global_ids[&name])
        };
        export_rows.push((name, kind, index));
    }
    let output_global_count = global_imports.len() + globals.len();
    if !globals.is_empty() {
        p.clear();
        uint(&mut p, globals.len() as u32);
        for (ty, init) in globals {
            bald_wasm_value_types::write_global(&mut p, ty);
            p.extend(init);
        }
        section(&mut output, 6, &p);
    }
    p.clear();
    uint(&mut p, export_rows.len() as u32);
    for (n, k, i) in export_rows {
        name(&mut p, &n);
        p.push(k);
        uint(&mut p, i);
    }
    section(&mut output, 7, &p);
    if emit_memory_init {
        p.clear();
        uint(&mut p, init_memory_id);
        section(&mut output, 8, &p);
    } else if emit_global_relocs {
        p.clear();
        uint(&mut p, global_relocs_id);
        section(&mut output, 8, &p);
    }
    let declare_functions = objects
        .iter()
        .enumerate()
        .any(|(i, o)| active[i] && o.modern_types());
    if !table_functions.is_empty() || declare_functions || !passive_elements.is_empty() {
        p.clear();
        uint(
            &mut p,
            passive_elements.len() as u32
                + u32::from(!table_functions.is_empty())
                + u32::from(declare_functions),
        );
        for &(oi, _, element) in &passive_elements {
            element.write(&mut p, &type_maps[oi], |si| {
                Ok(values
                    .get(&resolve((oi, si as usize)))
                    .context("passive element references a discarded symbol")?
                    .to_owned()
                    .try_into()?)
            })?;
        }
        if !table_functions.is_empty() {
            let index = tables.indirect.unwrap();
            uint(&mut p, if index == 0 { 0 } else { 2 });
            if index != 0 {
                uint(&mut p, index);
            }
            if opts.pic() {
                p.push(0x23);
                uint(&mut p, if memory64 && !table64 { 3 } else { 1 });
                p.push(0x0b);
            } else {
                pointer(&mut p, opts.table_base, table64);
            }
            if index != 0 {
                p.push(0);
            }
            uint(&mut p, table_functions.len() as u32);
            for f in table_functions {
                uint(&mut p, f.try_into()?);
            }
        }
        if declare_functions {
            uint(&mut p, 3); // declarative function segment, no runtime table
            p.push(0);
            uint(&mut p, imports.len() as u32 + function_count);
            for i in 0..imports.len() as u32 + function_count {
                uint(&mut p, i);
            }
        }
        section(&mut output, 9, &p);
    }
    let target_address = |r: Ref, addend: i64| {
        let symbol = &objects[r.0].symbols[r.1];
        let (global, value) = if let Some(&global) = dynamic_got.get(&r) {
            (Some(global), 0)
        } else if symbol.kind == 0 {
            (
                Some(1),
                if is_stub(values[&r]) {
                    0
                } else {
                    table_ids[&values[&r]]
                },
            )
        } else {
            (
                (!symbol.absolute() || r.0 == synthetic_object).then_some(0),
                values[&r],
            )
        };
        crate::shared::Address {
            global,
            offset: if symbol.kind == 1
                && !symbol.undefined()
                && !symbol.common()
                && !symbol.absolute()
            {
                u64::try_from(i128::from(symbol.offset) + i128::from(addend))
                    .ok()
                    .and_then(|offset| strings.address((r.0, symbol.index as usize), offset))
                    .unwrap_or_else(|| value.wrapping_add(addend as u64))
                    & address_limit
            } else {
                value.wrapping_add(addend as u64) & address_limit
            },
        }
    };
    // Ordinary data acquired addresses monotonically in layout order. Pooled
    // strings and common symbols are appended separately and still need sorting.
    let mut pending_segments =
        crate::segments::Pending::new(strings.pools.is_empty() && commons.is_empty());
    for &(oi, di) in &data {
        if objects[oi].data_strings[di] && strings.pool((oi, di)).is_some() {
            continue;
        }
        let d = &objects[oi].data[di];
        let name =
            crate::segments::name(objects[oi].data_names[di], d.tls, opts.merge_data_segments);
        pending_segments.push((
            name,
            data_addrs[oi][di].expect("missing data address"),
            if d.relocs.is_empty() {
                std::borrow::Cow::Borrowed(d.bytes)
            } else {
                std::borrow::Cow::Owned(patcher.patch(oi, d, Some(di), false, &code_offsets)?)
            },
            d.tls,
            (name.starts_with(".bss") || d.tls)
                && !opts.emit_relocs
                && (emit_memory_init || (!opts.pic() && opts.import_memory.is_none())),
        ));
    }
    for &(address, size) in commons.values() {
        pending_segments.push((
            ".bss",
            address,
            std::borrow::Cow::Owned(vec![0; usize::try_from(size)?]),
            false,
            !opts.emit_relocs
                && (emit_memory_init || (!opts.pic() && opts.import_memory.is_none())),
        ));
    }
    for pool in &strings.pools {
        pending_segments.push((
            pool.name.as_str(),
            pool.base.unwrap(),
            std::borrow::Cow::Borrowed(pool.bytes.as_slice()),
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
    let segments: Vec<_> = output_segments.iter().map(|s| s.runtime.clone()).collect();
    let tls_got: Vec<_> = got
        .iter()
        .filter(|(r, _)| {
            opts.shared_memory
                && !dynamic_got.contains_key(r)
                && !objects[r.0].symbols[r.1].undefined()
                && objects[r.0].symbols[r.1].flags & 0x100 != 0
        })
        .map(|(&r, &index)| (index, values[&r] - tls_base))
        .collect();
    let mut tls_stores = Vec::new();
    if opts.pic() {
        for &(oi, di) in &data {
            if !objects[oi].data[di].tls {
                continue;
            }
            for rel in objects[oi].relocs(&objects[oi].data[di]) {
                if matches!(rel.kind, 2 | 5 | 16 | 19) {
                    tls_stores.push((
                        data_addrs[oi][di].expect("missing data address") - tls_base
                            + rel.offset as u64,
                        target_address(resolve((oi, rel.index())), rel.addend),
                    ));
                }
            }
        }
    }
    let tls = crate::runtime::Tls {
        base: tls_base,
        size: tls_size,
        global: global_imports.len() as u32
            + synthetic_global_ids.get("__tls_base").copied().unwrap_or(0),
        got: &tls_got,
        stores: &tls_stores,
    };
    let output_data_count = if opts.pic() && !opts.shared_memory {
        passive_data.len() as u32 + u32::from(data_end != 0)
    } else {
        data_count
    };
    if opts.shared_memory || !passive_data.is_empty() {
        p.clear();
        uint(&mut p, output_data_count);
        section(&mut output, 12, &p);
    }
    // Size the small synthesized suffix before reserving the native body
    // span. Defer any suffix error until native emission has completed so its
    // original first-error precedence is retained.
    let code_tail = (|| -> Result<Vec<u8>> {
        let mut tail = Vec::new();
        for _ in &weak_functions {
            blob(&mut tail, TRAP_BODY);
        }
        if opts.shared_memory {
            blob(
                &mut tail,
                &crate::runtime::init_tls(&segments, &tls, memory64),
            );
        }
        if emit_ctors {
            let mut body = vec![0];
            constructors.sort_by_key(|(priority, _)| *priority);
            for (_, r) in constructors {
                body.push(0x10);
                uint(&mut body, values[&r].try_into()?);
            }
            body.push(0x0b);
            blob(&mut tail, &body);
        }
        for (_, body) in wrappers {
            blob(&mut tail, &body);
        }
        if opts.shared_memory {
            blob(
                &mut tail,
                &crate::runtime::init_memory(
                    &segments,
                    init_flag,
                    &tls,
                    memory64,
                    opts.pic().then_some(0),
                    emit_global_relocs.then_some(global_relocs_id),
                ),
            );
        }
        if initialize_imported_bss && !opts.shared_memory {
            blob(
                &mut tail,
                &crate::runtime::init_bss(
                    &segments,
                    memory64,
                    opts.pic().then_some(0),
                    emit_global_relocs.then_some(global_relocs_id),
                ),
            );
        }
        if opts.pic() {
            let initializers: Vec<_> = got
                .iter()
                .filter(|(r, _)| {
                    !dynamic_got.contains_key(r) && objects[r.0].symbols[r.1].flags & 0x100 == 0
                })
                .map(|(&r, &index)| (index, target_address(r, 0)))
                .collect();
            let mut stores = vec![];
            for &(oi, di) in &data {
                for rel in objects[oi].relocs(&objects[oi].data[di]) {
                    if matches!(rel.kind, 2 | 5 | 16 | 19) {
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
            blob(
                &mut tail,
                &crate::shared::apply_relocations(&[], &stores, memory64),
            );
            if emit_global_relocs {
                blob(
                    &mut tail,
                    &crate::shared::apply_relocations(&initializers, &[], memory64),
                );
            }
        }
        Ok(tail)
    })();
    let direct_size = (!opts.compress_relocations && code_offset >= 128 * 1024)
        .then(|| code_tail.as_ref().ok())
        .flatten()
        .and_then(|tail| (code_offset as usize).checked_add(tail.len()))
        .and_then(|size| u32::try_from(size).ok());
    p.clear();
    let (code_out, code_base) = if let Some(size) = direct_size {
        // Data and names normally trigger Vec's next geometric growth after
        // CODE. Reserve that same capacity before filling the code bytes, so
        // the later append need not copy the complete native section again.
        if (output_data_count != 0 || opts.keep_metadata("name"))
            && (!opts.pic() || opts.shared_memory)
        {
            let reserve = (|| {
                let end = output
                    .len()
                    .checked_add(1)?
                    .checked_add(uint_len(size))?
                    .checked_add(size as usize)?;
                if end <= output.capacity() {
                    return None;
                }
                let data_bytes = passive_data
                    .iter()
                    .map(|&(oi, di)| objects[oi].data[di].bytes.len())
                    .chain(
                        output_segments
                            .iter()
                            .filter(|s| s.runtime.index.is_some())
                            .map(|s| s.bytes.len()),
                    )
                    .try_fold(0usize, |total, bytes| total.checked_add(bytes))?;
                let data_bound = data_bytes
                    .checked_add((output_data_count as usize).checked_mul(24)?)?
                    .checked_add(16)?;
                if data_bound > end {
                    return None;
                }
                end.checked_mul(2)?.checked_sub(output.len())
            })();
            // This is only a capacity hint. Allocation failure retains the
            // established allocation and diagnostic path below.
            if let Some(additional) = reserve {
                let _ = output.try_reserve(additional);
            }
        }
        output.push(10);
        uint(&mut output, size);
        let base = output.len();
        (&mut output, base)
    } else {
        (&mut p, 0)
    };
    uint(code_out, function_count);
    if opts.compress_relocations {
        for bytes in &compressed_bodies {
            blob(code_out, bytes);
        }
    } else {
        crate::emit::code_bodies(
            code_out,
            &functions,
            code_base + code_offset as usize,
            |(oi, ci)| {
                let location = code_offsets.get((oi, ci)).context("missing code layout")?;
                Ok(code_base + location.start as usize
                    ..code_base
                        + usize::try_from(
                            location.address(objects[oi].code[ci].bytes.len() as i64)?,
                        )?)
            },
            |(oi, ci), output| {
                let object = &objects[oi];
                let chunk = &object.code[ci];
                if object.code_data_refs.get(ci).is_none_or(Vec::is_empty)
                    && object.code_element_refs.get(ci).is_none_or(Vec::is_empty)
                {
                    ensure!(
                        output.len() == chunk.bytes.len(),
                        "code size changed after layout"
                    );
                    output.copy_from_slice(chunk.bytes);
                    patcher.in_place(oi, chunk, None, false, &code_offsets, output)
                } else {
                    // Index growth needs the established rewrite/coordinate
                    // logic; ordinary LLVM bodies are patched directly above.
                    let bytes = patcher.patch(oi, chunk, None, false, &code_offsets)?;
                    let (bytes, _) = crate::segments::rewrite_code(
                        object,
                        ci,
                        &bytes,
                        |di| passive_ids[&(oi, di)],
                        |ei| element_ids[&(oi, ei)],
                        false,
                    )?;
                    ensure!(
                        output.len() == bytes.len(),
                        "rewritten code size changed after layout"
                    );
                    output.copy_from_slice(&bytes);
                    Ok(())
                }
            },
            archive_pool.as_deref(),
        )?;
    }
    code_out.extend(code_tail?);
    if direct_size.is_none() {
        section(&mut output, 10, &p);
    }
    let mut staged = None;
    if !opts.pic() || opts.shared_memory {
        let segments = passive_data
            .iter()
            .map(|&(oi, di)| (None, objects[oi].data[di].bytes))
            .chain(output_segments.iter().filter_map(|segment| {
                segment.runtime.index.map(|_| {
                    (
                        (!opts.shared_memory).then_some(segment.runtime.address),
                        segment.bytes.as_ref(),
                    )
                })
            }));
        // Large literal-data links otherwise allocate/copy the payload twice.
        // Keep code-heavy links on their existing name pipeline;
        // consumers needing a contiguous mutable module keep that path too.
        let stream = code_offset < 256 * 1024
            && !opts.emit_relocs
            && !opts.print_map
            && opts.map.is_none()
            && opts.build_id.is_none()
            && segments
                .clone()
                .map(|(_, bytes)| bytes.len())
                .sum::<usize>()
                >= 1024 * 1024;
        if stream {
            staged = Some(crate::output::Staged::new(
                &opts.output,
                &output,
                segments,
                memory64,
            )?);
            output.clear();
        } else {
            crate::segments::emit_data(&mut output, segments, memory64)?;
        }
    } else if output_data_count != 0 {
        p.clear();
        uint(&mut p, output_data_count);
        for &(oi, di) in &passive_data {
            p.push(1);
            blob(&mut p, objects[oi].data[di].bytes);
        }
        if data_end != 0 {
            let stored_end = output_segments
                .iter()
                .filter(|s| s.runtime.index.is_some())
                .map(|s| s.runtime.address + s.bytes.len() as u64)
                .max()
                .unwrap_or(0);
            let mut merged = vec![0; usize::try_from(stored_end)?];
            for segment in output_segments.iter().filter(|s| s.runtime.index.is_some()) {
                let start = segment.runtime.address as usize;
                merged[start..start + segment.bytes.len()].copy_from_slice(&segment.bytes);
            }
            p.extend([0, 0x23, 0, 0x0b]);
            blob(&mut p, &merged);
        }
        section(&mut output, 11, &p);
    }
    let mut custom_output = BTreeMap::<String, std::borrow::Cow<'_, [u8]>>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for custom in &object.custom {
            if custom_offsets.contains_key(&(oi, custom.section))
                && custom_strings.pool((oi, custom.section)).is_none()
            {
                let bytes = patcher.patch(oi, &custom.chunk, None, true, &code_offsets)?;
                match custom_output.entry(custom.name.clone()) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(std::borrow::Cow::Owned(bytes));
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        entry.get_mut().to_mut().extend(bytes);
                    }
                }
            }
        }
    }
    for pool in &custom_strings.pools {
        custom_output.insert(pool.name.clone(), std::borrow::Cow::Borrowed(&pool.bytes));
    }
    for (section_name, bytes) in custom_output {
        p.clear();
        name(&mut p, &section_name);
        p.extend_from_slice(&bytes);
        section(&mut output, 0, &p);
    }
    if opts.emit_relocs {
        crate::emit::Final {
            opts,
            objects,
            active: &active,
            resolve: &resolve,
            symbols: &symbols,
            values: &values,
            functions: &functions,
            data: &data,
            passive_data: &passive_data,
            data_addrs: &data_addrs,
            code_offsets: &code_offsets,
            type_maps: &type_maps,
            custom_offsets: &custom_offsets,
            custom_strings: &custom_strings,
            strings: &strings,
            segments: &output_segments,
            imported: [
                imports.len(),
                0,
                global_imports.len(),
                0,
                tag_imports.len(),
                tables.imports.len(),
            ],
        }
        .append(&mut output)?;
    }
    timer.phase("wasm-emit");
    bald_wasm_finish::finish::finish(bald_wasm_finish::finish::Finish {
        active,
        archive_pool,
        ctors_id,
        data_end,
        data_relocs_id,
        emit_ctors,
        emit_global_relocs,
        emit_memory_init,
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
        segments,
        staged,
        symbols,
        synthetic_global_ids,
        tables,
        timer,
        tls_id,
        values,
        weak_functions,
        weak_start,
        wrapper_ids,
    })
}
