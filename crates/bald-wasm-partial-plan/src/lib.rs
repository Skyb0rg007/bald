use anyhow::{Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_dwarf::dwarf;
use bald_wasm_object::object::GotModule;
use bald_wasm_object::object::{Import, Object, Symbol};
use bald_wasm_partial_types::{Plan, Resolution};
use bald_wasm_values::values::IndexedValues;
use hashbrown::{HashMap, HashSet};
mod type_order;

fn global_type(object: &Object, symbol: &Symbol) -> u32 {
    if symbol.undefined() {
        let import = &object.globals[symbol.index as usize];
        // Base globals are immutable in the PIC ABI, even when older
        // compiler objects declare them mutable. Normalize partial output
        // too so mixed compiler versions can reach the final link.
        if import.module == "env" && matches!(import.name, "__memory_base" | "__table_base" | "__table_base32") {
            import.ty & 0xff
        } else {
            import.ty
        }
    } else {
        object.global_types[symbol.index as usize - object.globals.len()]
    }
}
fn tag_type(object: &Object, symbol: &Symbol) -> u32 {
    if symbol.undefined() {
        object.tag_imports[symbol.index as usize].ty
    } else {
        object.tags[symbol.index as usize - object.tag_imports.len()]
    }
}

pub fn plan<'view, 'a>(
    opts: &bald_wasm_options::Options,
    objects: &'view [Object<'a>],
    active: &[bool],
    defs: &bald_wasm_definitions::definitions::Definitions<'a>,
) -> Result<Plan<'view, 'a>> {
    let import_names = bald_wasm_import_names::import_names(objects, active, defs)?;
    let live: Vec<_> = objects.iter().enumerate().filter(|(i, _)| active[*i]).collect();
    let memory64 = opts.memory64.unwrap_or_else(|| live.iter().any(|(_, o)| o.memory64));
    ensure!(live.iter().all(|(_, o)| o.memory64 == memory64), "memory width mismatch in partial link");
    let need_table = live.iter().any(|(_, o)| {
        o.tables.iter().any(|t| t.name == bald_wasm_types::table_type::INDIRECT)
            || o.global_refs.iter().flatten().any(|r| r.kind == 0)
            || o.code
                .iter()
                .chain(&o.data)
                .chain(&o.defined_globals)
                .chain(o.custom.iter().map(|c| &c.chunk))
                .filter(|c| !c.discarded)
                .any(|c| o.relocs(c).iter().any(|r| matches!(r.kind, 1 | 2 | 12 | 18 | 19 | 24)))
    });
    let table64 =
        live.iter().any(|(_, o)| o.tables.iter().any(|t| t.name == bald_wasm_types::table_type::INDIRECT && t.ty == 4));
    let ptr_type = if memory64 { 0x7e } else { 0x7f };
    let features = bald_wasm_features::features::collect(opts, objects, active)?;
    let mut types = bald_wasm_types::types::Types::default();
    let mut type_maps = vec![vec![]; objects.len()];
    let mut canonical = defs.clone();
    for &(oi, object) in &live {
        type_maps[oi] = types.intern_input(&object.type_info)?;
        for (si, s) in object.symbols.iter().enumerate().filter(|(_, s)| !s.local() && s.kind != 3) {
            let old = canonical.entry(s.name).or_insert((oi, si));
            if objects[old.0].symbols[old.1].undefined() && objects[old.0].symbols[old.1].weak() && !s.weak() {
                *old = (oi, si);
            }
        }
    }
    let resolution = Resolution {
        canonical,
        cache: bald_wasm_values::values::ResolutionCache::new(
            objects.iter().enumerate().map(|(i, o)| if active[i] { o.symbols.len() } else { 0 }),
        ),
    };
    let resolve = |r: Ref| resolution.resolve(objects, r);
    let mut refs = Vec::new();
    let mut seen = HashSet::new();
    let mut extra_flags = HashMap::<Ref, u32>::new();
    for &(oi, object) in &live {
        for (si, s) in object.symbols.iter().enumerate() {
            let r = resolve((oi, si));
            let other = &objects[r.0].symbols[r.1];
            if objects[r.0].discarded(other) {
                continue;
            }
            ensure!(s.kind == other.kind, "symbol kind mismatch for {}", s.name);
            bald_wasm_resolution::link::check_data_tls(objects, (oi, si), r)?;
            let compatible = match s.kind {
                0 => {
                    bald_wasm_resolution::link::same_function_type(objects, (oi, si), r)?
                        || (s.undefined() && !other.undefined() && !object.is_called_directly(si))
                }
                2 => bald_wasm_types::types::same_value(
                    global_type(object, s),
                    &object.type_info,
                    global_type(&objects[r.0], other),
                    &objects[r.0].type_info,
                ),
                4 => object.type_info.equivalent(
                    tag_type(object, s),
                    &objects[r.0].type_info,
                    tag_type(&objects[r.0], other),
                ),
                5 => {
                    let ty = &object.table_types[s.index as usize];
                    let selected = &objects[r.0].table_types[other.index as usize];
                    ty.compatible(selected, s.name, &object.type_info, &objects[r.0].type_info)
                        && (s.name == bald_wasm_types::table_type::INDIRECT
                            || !s.undefined()
                            || !other.undefined()
                            || (ty.minimum == selected.minimum && ty.maximum == selected.maximum))
                }
                _ => true,
            };
            ensure!(compatible, "symbol type mismatch for {}", s.name);
            if seen.insert(r) {
                refs.push(r);
            }
            // Visibility belongs to the selected definition. Hidden losing
            // copies and declarations must not hide a public winner. Explicit
            // import names propagate only while the selected symbol is undefined.
            *extra_flags.entry(r).or_default() |= if r == (oi, si) { s.flags & (0x20 | 0x80) } else { 0 }
                | if other.undefined() { s.flags & 0x40 } else { 0 };
        }
    }
    // The symbol table records globals when first named, followed by each
    // input's locals. All symbol-indexed metadata uses the resulting map.
    if objects.iter().any(|o| !o.symbol_ranks.is_empty()) {
        // Replay assigns the same insertion rank to every occurrence of a
        // global name, including its selected definition. Lazy archive
        // offers insert that name before the member is extracted.
        refs.sort_by_cached_key(|r| {
            let object = &objects[r.0];
            let local = object.symbols[r.1].local();
            (local, if local { (0, 0) } else { object.symbol_rank(r.0, r.1) })
        });
    } else {
        refs.sort_by_key(|r| objects[r.0].symbols[r.1].local());
    }
    let refs: Vec<_> = refs
        .into_iter()
        .filter(|&(oi, si)| {
            let s = &objects[oi].symbols[si];
            s.kind != 3
                || objects[oi]
                    .custom
                    .iter()
                    .any(|c| c.section == s.index as usize && !c.chunk.discarded && opts.keep_custom(&c.name))
        })
        .collect();
    type_order::reorder(opts, objects, active, &refs, &mut types, &mut type_maps);
    let tables = bald_wasm_tables::tables::Tables::layout(
        objects,
        &refs,
        &type_maps,
        Some(&import_names),
        need_table.then_some((
            true,
            bald_wasm_types::table_type::TableType { element: 0x70, wide: table64, minimum: 0, maximum: None },
        )),
    )?;
    let symbol_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.symbols.len()),
        refs.iter().enumerate().map(|(i, &r)| (r, i as u32)),
    );
    let mut functions = vec![];
    let mut globals = vec![];
    let mut tags = vec![];
    let mut data = vec![];
    for &(oi, object) in &live {
        functions.extend(object.code.iter().enumerate().filter(|(_, c)| !c.discarded).map(|(i, _)| (oi, i)));
        globals.extend(object.defined_globals.iter().enumerate().filter(|(_, c)| !c.discarded).map(|(i, _)| (oi, i)));
        tags.extend(object.discarded_tags.iter().enumerate().filter(|(_, d)| !**d).map(|(i, _)| (oi, i)));
        data.extend(object.data.iter().enumerate().filter(|(_, c)| !c.discarded).map(|(i, _)| (oi, i)));
    }
    let mut imports = Vec::<(u8, Import)>::new();
    let mut counts = [0u32; 6];
    let mut import_ids = HashMap::new();
    let mut values = IndexedValues::<u32>::new(objects.iter().map(|o| o.symbols.len()));
    for &r in &refs {
        let object = &objects[r.0];
        let s = &object.symbols[r.1];
        if !s.undefined() || !matches!(s.kind, 0 | 2 | 4) {
            continue;
        }
        let mut import = match s.kind {
            0 => &object.imports,
            2 => &object.globals,
            _ => &object.tag_imports,
        }[s.index as usize]
            .clone();
        import = bald_wasm_import_names::spelling(&import_names, s.name, &import);
        if s.kind != 2 {
            import.ty = type_maps[r.0][import.ty as usize];
        } else {
            import.ty = bald_wasm_value_types::remap_value(global_type(object, s), &type_maps[r.0])?;
        }
        let key = (s.kind, import.module, import.name, import.ty);
        let index = *import_ids.entry(key).or_insert_with(|| {
            let index = counts[s.kind as usize];
            counts[s.kind as usize] += 1;
            imports.push((s.kind, import.clone()));
            index
        });
        values.insert(r, index);
    }
    // GOT accesses have function/data symbols, rather than global symbols, in
    // relocation metadata. Preserve the corresponding typed global imports.
    let mut got = HashMap::new();
    for &(oi, object) in &live {
        for chunk in object.code.iter().chain(&object.data).chain(&object.defined_globals).filter(|c| !c.discarded) {
            for rel in object.relocs(chunk) {
                if !matches!(rel.kind, 7 | 13) {
                    continue;
                }
                let r = resolve((oi, rel.index()));
                if matches!(objects[r.0].symbols[r.1].kind, 0 | 1) {
                    got.entry(r).or_insert_with(|| {
                        let index = counts[2];
                        counts[2] += 1;
                        let symbol = &objects[r.0].symbols[r.1];
                        imports.push((
                            2,
                            Import {
                                module: if symbol.kind == 0 { GotModule::Func } else { GotModule::Mem }.name(),
                                name: symbol.name,
                                ty: 0x100 | ptr_type,
                            },
                        ));
                        index
                    });
                }
            }
        }
    }
    bald_wasm_global_order::order(objects, &mut globals, resolve)?;
    let function_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.code.len()),
        functions.iter().enumerate().map(|(i, &r)| (r, counts[0] + i as u32)),
    );
    let global_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.defined_globals.len()),
        globals.iter().enumerate().map(|(i, &r)| (r, counts[2] + i as u32)),
    );
    let tag_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.tags.len()),
        tags.iter().enumerate().map(|(i, &r)| (r, counts[4] + i as u32)),
    );
    let retained_dwarf = dwarf::protected_objects(opts, objects, live.iter().map(|&(oi, _)| oi), resolve);
    let segment_limits = dwarf::SegmentLimits::new(objects, &functions, &retained_dwarf)?;
    // Output segments take wasm-ld's order in partial output too.
    bald_wasm_data_order::data_order::by_output_segment(&mut data, |(oi, di)| {
        let tls = objects[oi].data[di].tls;
        let name = objects[oi].data_names[di];
        (bald_wasm_segments::segments::name(name, tls, opts.merge_data_segments), tls)
    });
    let mut data_layout = bald_wasm_segments::segments::Partial::layout(opts, objects, &data)?;
    dwarf::order_segments(&mut data_layout.groups, |group| {
        group.inputs.iter().map(|key| segment_limits.data(key)).min().unwrap_or(u32::MAX)
    });
    for (index, group) in data_layout.groups.iter().enumerate() {
        for &key in &group.inputs {
            data_layout.ids.insert(key, index.try_into()?);
        }
    }
    let data_ids = &data_layout.ids;
    let mut passive_elements: Vec<_> =
        live.iter().flat_map(|&(oi, o)| o.runtime_elements().map(move |(ei, e)| (oi, ei, e))).collect();
    let element_ids = segment_limits.assign_elements(&mut passive_elements);
    for &r in &refs {
        let object = &objects[r.0];
        let s = &object.symbols[r.1];
        let value = if s.kind == 5 {
            Some(tables.values[&r])
        } else if s.undefined() || s.common() || s.absolute() {
            None
        } else {
            match s.kind {
                0 => Some(function_ids[&(r.0, s.index as usize - object.imports.len())]),
                2 => Some(global_ids[&(r.0, s.index as usize - object.globals.len())]),
                4 => Some(tag_ids[&(r.0, s.index as usize - object.tag_imports.len())]),
                1 => Some(data_ids[&(r.0, s.index as usize)]),
                _ => None,
            }
        };
        if let Some(value) = value {
            values.insert(r, value);
        }
    }
    let mut code_locations = HashMap::new();
    for &(oi, ci) in &functions {
        let (_, location) = bald_wasm_segments::segments::rewrite_code_keeping_dwarf(
            &objects[oi],
            ci,
            retained_dwarf[oi],
            |di| data_ids[&(oi, di)],
            |ei| element_ids[&(oi, ei)],
        )?;
        code_locations.insert((oi, ci), location);
    }
    Ok(Plan {
        live,
        memory64,
        need_table,
        table64,
        features,
        types,
        type_maps,
        refs,
        extra_flags,
        tables,
        symbol_ids,
        functions,
        globals,
        tags,
        imports,
        counts,
        values,
        got,
        function_ids,
        global_ids,
        tag_ids,
        data_layout,
        passive_elements,
        element_ids,
        code_locations,
        resolution,
    })
}
