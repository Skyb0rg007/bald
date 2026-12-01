use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{blob, memory_type, name, pointer, section, uint, uint_len};
use bald_wasm_object::object::{Object, Reloc};
use bald_wasm_partial_patch::Patcher;
use bald_wasm_partial_types::Plan;
use bald_wasm_reports::reports::{self, Location, MapSymbol};
use bald_wasm_wrap::wrap::output_name;
use hashbrown::HashMap;
use std::borrow::Cow;
use std::collections::BTreeMap;

mod common;

struct Output {
    bytes: Vec<u8>,
    sections: u32,
    relocations: Vec<(u32, String, Vec<Reloc>)>,
}
impl Output {
    fn new() -> Self {
        Self { bytes: b"\0asm\x01\0\0\0".to_vec(), sections: 0, relocations: vec![] }
    }
    fn section(&mut self, id: u8, payload: &[u8]) -> u32 {
        let index = self.sections;
        self.sections += 1;
        section(&mut self.bytes, id, payload);
        index
    }
    fn custom(&mut self, label: &str, payload: &[u8]) -> u32 {
        let mut p = vec![];
        name(&mut p, label);
        p.extend(payload);
        self.section(0, &p)
    }
    fn relocated(&mut self, id: u8, label: &str, payload: &[u8], relocs: Vec<Reloc>) {
        let index = self.section(id, payload);
        if !relocs.is_empty() {
            self.relocations.push((index, label.to_owned(), relocs));
        }
    }
}
pub fn emit(
    opts: &bald_wasm_options::Options,
    objects: &[Object<'_>],
    active: &[bool],
    _roots: &[String],
    plan: Plan<'_, '_>,
) -> Result<Vec<u8>> {
    let Plan {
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
    } = plan;
    let resolve = |r| resolution.resolve(objects, r);
    let data_ids = &data_layout.ids;
    let (data_bases, segment_addresses, data_end) = data_layout.addresses(objects)?;
    ensure!(memory64 || data_end <= 1 << 32, "relocatable output data exceeds 4 GiB");
    // Relocatable output reserves data and the requested heap, with no stack.
    let (initial, maximum) = bald_wasm_memory_types::limits(opts, data_end, memory64)?;
    let section_offsets = common::section_offsets(opts, &live);
    let mut code_starts = HashMap::new();
    let mut code_cursor = uint_len(functions.len() as u32) as u64;
    for &(oi, ci) in &functions {
        let size = code_locations[&(oi, ci)].address(objects[oi].code[ci].bytes.len() as i64)?;
        code_cursor += uint_len(size.try_into()?) as u64;
        code_starts.insert((oi, ci), code_cursor);
        code_cursor += size;
    }
    let mut table_functions = Vec::new();
    let mut table_seen = vec![false; if need_table { counts[0] as usize + functions.len() } else { 0 }];
    if need_table {
        for &(oi, object) in &live {
            for chunk in object.code.iter().chain(&object.data) {
                if chunk.discarded {
                    continue;
                }
                for rel in object.relocs(chunk) {
                    if matches!(rel.kind, 1 | 2 | 12 | 18 | 19 | 24)
                        && let Some(&value) = values.get(&resolve((oi, rel.index())))
                        && !std::mem::replace(
                            table_seen.get_mut(value as usize).context("invalid partial table target")?,
                            true,
                        )
                    {
                        table_functions.push(u64::from(value));
                    }
                }
            }
        }
        for value in 0..counts[0] + functions.len() as u32 {
            if !std::mem::replace(&mut table_seen[value as usize], true) {
                table_functions.push(u64::from(value));
            }
        }
    }
    let table_indices = bald_wasm_values::values::TableIndices::new(&table_functions, 1);
    let patcher = Patcher {
        table_indices: &table_indices,
        code_starts: &code_starts,
        section_offsets: &section_offsets,
        replan: opts.replan.as_deref(),
        objects,
        resolution: &resolution,
        symbol_ids: &symbol_ids,
        type_maps: &type_maps,
        got: &got,
        values: &values,
        code_locations: &code_locations,
        segment_addresses: &segment_addresses,
        segment_offsets: &data_layout.offsets,
    };
    let mut out = Output::new();
    let mut p = vec![];
    // As in wasm-ld, -r --shared and -r --unresolved-symbols=import-dynamic
    // output starts with the dynamic-linking metadata: no memory or table
    // yet, at the data's alignment.
    if opts.shared() || opts.import_dynamic() {
        let mut info = vec![];
        uint(&mut info, 0);
        uint(&mut info, (data_layout.groups.iter()).map(|g| g.align).max().unwrap_or(0));
        uint(&mut info, 0);
        uint(&mut info, 0);
        p.push(1);
        blob(&mut p, &info);
        out.custom("dylink.0", &p);
        p.clear();
    }
    // As in wasm-ld, the output defines the memory that holds the data,
    // unless --import-memory or --shared asks for the import.
    let memory_import = (opts.import_memory.as_ref())
        .map(|(module, name)| (module.as_str(), name.as_str()))
        .or(opts.shared().then_some(("env", "memory")));
    let mut memory = Vec::new();
    memory_type(&mut memory, initial, maximum, memory64, false, opts.page_size);
    uint(&mut p, types.values.len() as u32);
    for ty in &types.values {
        p.extend(ty);
    }
    out.section(1, &p);
    p.clear();
    uint(&mut p, imports.len() as u32 + u32::from(memory_import.is_some()) + tables.imports.len() as u32);
    if let Some((module, field)) = memory_import {
        name(&mut p, module);
        name(&mut p, field);
        p.push(2);
        p.extend(&memory);
    }
    for (kind, import) in &imports {
        name(&mut p, import.module);
        name(&mut p, import.name);
        match kind {
            0 => {
                p.push(0);
                uint(&mut p, import.ty);
            }
            2 => {
                p.push(3);
                bald_wasm_value_types::write_global(&mut p, import.ty);
            }
            4 => {
                p.extend([4, 0]);
                uint(&mut p, import.ty);
            }
            _ => unreachable!(),
        }
    }
    for (import, ty) in &tables.imports {
        name(&mut p, import.module);
        name(&mut p, import.name);
        p.push(1);
        ty.write(&mut p);
    }
    if p.len() > 1 {
        out.section(2, &p);
    }
    p.clear();
    uint(&mut p, functions.len() as u32);
    for &(oi, ci) in &functions {
        uint(&mut p, type_maps[oi][objects[oi].functions[ci] as usize]);
    }
    out.section(3, &p);
    if !tables.definitions.is_empty() {
        p.clear();
        uint(&mut p, tables.definitions.len() as u32);
        for ty in &tables.definitions {
            ty.write(&mut p);
        }
        out.section(4, &p);
    }
    if memory_import.is_none() {
        p.clear();
        uint(&mut p, 1);
        p.extend(&memory);
        out.section(5, &p);
    }
    if !tags.is_empty() {
        p.clear();
        uint(&mut p, tags.len() as u32);
        for &(oi, ti) in &tags {
            p.push(0);
            uint(&mut p, type_maps[oi][objects[oi].tags[ti] as usize]);
        }
        out.section(13, &p);
    }
    if !globals.is_empty() {
        p.clear();
        uint(&mut p, globals.len() as u32);
        let mut rels = vec![];
        for &(oi, gi) in &globals {
            let ty = bald_wasm_value_types::remap_value(objects[oi].global_types[gi], &type_maps[oi])?;
            bald_wasm_value_types::write_global(&mut p, ty);
            let (bytes, mut relocs) = patcher.patch(oi, &objects[oi].defined_globals[gi], Some(gi), false, 0)?;
            for r in &mut relocs {
                r.offset += p.len();
            }
            rels.extend(relocs);
            p.extend(bytes);
        }
        out.relocated(6, "GLOBAL", &p, rels);
    }
    let mut exports = BTreeMap::new();
    for &(oi, object) in &live {
        // Small export lists keep the allocation-free scan. Large lists
        // index the first symbol for each function once instead of scanning
        // the whole symbol table separately for every export.
        let export_symbols = (object.exports.len() > 8).then(|| {
            let mut symbols = vec![None; object.imports.len() + object.functions.len()];
            for (si, symbol) in object.symbols.iter().enumerate().filter(|(_, s)| s.kind == 0) {
                if let Some(slot) = symbols.get_mut(symbol.index as usize) {
                    slot.get_or_insert(si);
                }
            }
            symbols
        });
        for (label, index) in &object.exports {
            let si = if let Some(symbols) = &export_symbols {
                symbols.get(*index as usize).copied().flatten()
            } else {
                object.symbols.iter().position(|s| s.kind == 0 && s.index == *index)
            }
            .context("export missing symbol")?;
            // Object exports keep their original body and external spelling
            // under --wrap, as in a direct final link.
            let symbol = &object.symbols[si];
            let original = symbol
                .name
                .strip_prefix("__wrap_")
                .filter(|name| opts.wrap.contains(*name))
                .and_then(|name| resolution.canonical.get(format!("__real_{name}").as_str()).copied())
                .filter(|&r| r.0 == oi && objects[r.0].symbols[r.1].index == symbol.index);
            let target = original.unwrap_or_else(|| resolve((oi, si)));
            // A partial link drops an export attached to a losing definition;
            // it must not donate that name to the prevailing body elsewhere.
            if original.is_none() && !symbol.undefined() && target != (oi, si) {
                continue;
            }
            let value = values[&target];
            let label = Cow::Borrowed(label.as_str());
            if let Some(old) = exports.insert(label.clone(), value) {
                ensure!(old == value, "conflicting export {label}");
            }
        }
    }
    if !exports.is_empty() {
        p.clear();
        uint(&mut p, exports.len() as u32);
        for (label, index) in exports {
            name(&mut p, &label);
            p.push(0);
            uint(&mut p, index);
        }
        out.section(7, &p);
    }
    // Declare every function so ref.func initializers remain valid after remapping.
    let declare_functions = live.iter().any(|(_, o)| o.declares_functions());
    let declaration = (need_table || declare_functions) && counts[0] + functions.len() as u32 != 0;
    if declaration || !passive_elements.is_empty() {
        p.clear();
        uint(&mut p, passive_elements.len() as u32 + u32::from(declaration));
        for &(oi, _, element) in &passive_elements {
            element.write(&mut p, &type_maps[oi], |si| {
                Ok(*values.get(&resolve((oi, si as usize))).context("passive element references a discarded symbol")?)
            })?;
        }
        if declaration {
            if need_table {
                uint(&mut p, 0);
                pointer(&mut p, 1, table64);
            } else {
                uint(&mut p, 3);
                p.push(0);
            }
            uint(&mut p, counts[0] + functions.len() as u32);
            if need_table {
                for &value in &table_functions {
                    uint(&mut p, value.try_into()?);
                }
            } else {
                for i in 0..counts[0] + functions.len() as u32 {
                    uint(&mut p, i);
                }
            }
        }
        out.section(9, &p);
    }
    if data_layout.groups.iter().any(|g| g.passive) {
        p.clear();
        uint(&mut p, data_layout.groups.len() as u32);
        out.section(12, &p);
    }
    p.clear();
    uint(&mut p, functions.len() as u32);
    let mut rels = vec![];
    for &(oi, ci) in &functions {
        let (bytes, mut relocs) = patcher.patch(oi, &objects[oi].code[ci], None, false, 0)?;
        let (bytes, location) = bald_wasm_segments::segments::rewrite_code(
            &objects[oi],
            ci,
            &bytes,
            |di| data_ids[&(oi, di)],
            |ei| element_ids[&(oi, ei)],
            false,
        )?;
        uint(&mut p, bytes.len().try_into()?);
        for r in &mut relocs {
            r.offset = usize::try_from(location.address(r.offset.try_into()?)?)? + p.len();
        }
        rels.extend(relocs);
        p.extend_from_slice(&bytes);
    }
    out.relocated(10, "CODE", &p, rels);
    if !data_layout.groups.is_empty() {
        p.clear();
        uint(&mut p, data_layout.groups.len() as u32);
        let mut rels = vec![];
        for (group, &base) in data_layout.groups.iter().zip(&data_bases) {
            p.push(u8::from(group.passive));
            if !group.passive {
                pointer(&mut p, base, memory64);
            }
            uint(&mut p, group.size.try_into()?);
            let base = p.len();
            p.resize(base + group.size, 0);
            for &(oi, di) in &group.inputs {
                let start = base + data_layout.offsets[&(oi, di)];
                let (bytes, mut relocs) =
                    patcher.patch(oi, &objects[oi].data[di], None, false, segment_addresses[&(oi, di)])?;
                p[start..start + bytes.len()].copy_from_slice(&bytes);
                for r in &mut relocs {
                    r.offset += start;
                }
                rels.extend(relocs);
            }
        }
        out.relocated(11, "DATA", &p, rels);
    }
    // Like wasm-ld, concatenate same-named custom sections in input order,
    // so DWARF consumers see one .debug_info. Section-relative relocations
    // then add the input section's offset within its output section.
    let mut customs: Vec<(&str, Vec<u8>, Vec<Reloc>)> = vec![];
    let mut custom_slots = HashMap::new();
    let mut custom_bases = HashMap::new();
    for &(oi, object) in &live {
        let comdat_sections = common::custom_comdats(object);
        for custom in &object.custom {
            if custom.chunk.discarded || !opts.keep_custom(&custom.name) {
                continue;
            }
            let (bytes, mut relocs) = patcher.patch(oi, &custom.chunk, None, true, 0)?;
            // A COMDAT section must remain independently discardable after -r.
            let key = (custom.name.as_str(), comdat_sections.contains(&custom.section).then_some((oi, custom.section)));
            let slot = *custom_slots.entry(key).or_insert_with(|| {
                customs.push((custom.name.as_str(), vec![], vec![]));
                customs.len() - 1
            });
            let (_, payload, rels) = &mut customs[slot];
            custom_bases.insert((oi, custom.section), (slot, payload.len()));
            for r in &mut relocs {
                r.offset += payload.len();
            }
            payload.extend_from_slice(&bytes);
            rels.extend(relocs);
        }
    }
    let mut slot_ids = vec![];
    for (label, payload, relocs) in customs {
        let index = out.custom(label, &payload);
        slot_ids.push(index);
        if !relocs.is_empty() {
            out.relocations.push((index, label.to_owned(), relocs));
        }
    }
    let custom_ids: HashMap<_, _> = custom_bases.into_iter().map(|(key, (slot, _))| (key, slot_ids[slot])).collect();
    let mut linking = vec![];
    uint(&mut linking, 2);
    p.clear();
    uint(&mut p, data_layout.groups.len() as u32);
    for group in &data_layout.groups {
        name(&mut p, &group.name);
        uint(&mut p, group.align);
        uint(&mut p, group.flags);
    }
    linking.push(5);
    blob(&mut linking, &p);
    let mut ctors = vec![];
    for &(oi, object) in &live {
        for &(priority, si) in &object.constructors {
            if !object.discarded(&object.symbols[si]) {
                ctors.push((priority, symbol_ids[&resolve((oi, si))]));
            }
        }
    }
    if !ctors.is_empty() {
        p.clear();
        uint(&mut p, ctors.len() as u32);
        for (priority, symbol) in ctors {
            uint(&mut p, priority);
            uint(&mut p, symbol);
        }
        linking.push(6);
        blob(&mut linking, &p);
    }
    let mut groups = BTreeMap::new();
    for &(oi, object) in &live {
        for group in &object.comdats {
            if groups.contains_key(group.name) {
                continue;
            }
            let mut entries = vec![];
            for &(kind, index) in &group.entries {
                let new = match kind {
                    0 => data_ids.get(&(oi, index as usize)),
                    1 => function_ids.get(&(oi, index as usize - object.imports.len())),
                    2 => global_ids.get(&(oi, index as usize - object.globals.len())),
                    3 => tag_ids.get(&(oi, index as usize - object.tag_imports.len())),
                    5 => custom_ids.get(&(oi, index as usize)),
                    _ => None,
                };
                if let Some(&new) = new {
                    entries.push((kind, new));
                }
            }
            if !entries.is_empty() {
                groups.insert(group.name, entries);
            }
        }
    }
    if !groups.is_empty() {
        p.clear();
        uint(&mut p, groups.len() as u32);
        for (label, entries) in groups {
            name(&mut p, label);
            uint(&mut p, 0);
            uint(&mut p, entries.len() as u32);
            for (kind, index) in entries {
                p.push(kind);
                uint(&mut p, index);
            }
        }
        linking.push(7);
        blob(&mut linking, &p);
    }
    // Preserve the legacy implicit-table ABI when there are no table symbols.
    // Once another table has a symbol, readers require one for the indirect
    // table too. Append it so existing relocation symbol indices stay valid.
    let implicit_table = tables.indirect.filter(|_| {
        refs.iter().any(|r| objects[r.0].symbols[r.1].kind == 5)
            && !refs.iter().any(|r| {
                let s = &objects[r.0].symbols[r.1];
                s.kind == 5 && s.name == "__indirect_function_table"
            })
    });
    p.clear();
    uint(&mut p, refs.len() as u32 + u32::from(implicit_table.is_some()));
    // Ordinary objects never need a common-size index. Build it lazily
    // once, instead of rescanning all live symbols for each output symbol.
    let common_sizes = std::cell::OnceCell::new();
    for &r in &refs {
        let s = &objects[r.0].symbols[r.1];
        let mut flags = s.flags | extra_flags[&r];
        if opts.undefined.iter().any(|name| name == s.name) {
            flags |= 0x80;
        }
        p.push(s.kind);
        uint(&mut p, flags);
        match s.kind {
            0 | 2 | 4 | 5 => {
                uint(&mut p, values[&r]);
                if !s.undefined() || flags & 0x40 != 0 {
                    name(&mut p, output_name(opts, s.name));
                }
            }
            1 => {
                name(&mut p, output_name(opts, s.name));
                if !s.undefined() {
                    let mut size = s.size;
                    let mut alignment = s.alignment;
                    if s.common() {
                        if let Some(sizes) = common_sizes.get_or_init(|| common::sizes(objects, &live, &refs)) {
                            (size, alignment) = sizes[s.name];
                        } else {
                            for &(_, object) in &live {
                                for other in &object.symbols {
                                    if other.common() && other.name == s.name {
                                        size = size.max(other.size);
                                        alignment = alignment.max(other.alignment);
                                    }
                                }
                            }
                        }
                    } else {
                        uint(&mut p, if s.absolute() { 0 } else { values[&r] });
                        bald_binary_write::write_uleb128(
                            &mut p,
                            s.offset
                                + if s.absolute() { 0 } else { data_layout.offsets[&(r.0, s.index as usize)] as u64 },
                        );
                    }
                    bald_binary_write::write_uleb128(&mut p, size);
                    if s.common() {
                        p.push(alignment as u8);
                    }
                }
            }
            3 => uint(
                &mut p,
                *custom_ids.get(&(r.0, s.index as usize)).context("section symbol targets unsupported section")?,
            ),
            _ => unreachable!(),
        }
    }
    if let Some(index) = implicit_table {
        p.push(5);
        uint(&mut p, 0x90); // Undefined, no-strip: legacy calls have no table relocation.
        uint(&mut p, index);
    }
    // LLVM validates constructor symbol indices while reading the subsection.
    // Put the symbol table before constructors and COMDAT metadata.
    let mut metadata = vec![2, 8];
    blob(&mut metadata, &p);
    metadata.extend_from_slice(&linking[1..]);
    out.custom("linking", &metadata);
    for (index, label, mut relocs) in std::mem::take(&mut out.relocations) {
        relocs.sort_by_key(|r| r.offset);
        p = bald_wasm_emit::emit::relocation_payload(index, &relocs)?;
        out.custom(&format!("reloc.{label}"), &p);
    }
    if opts.keep_metadata("name") {
        let mut literal = hashbrown::HashSet::new();
        let mut function_names = vec![None; counts[0] as usize + functions.len()];
        let mut global_names = vec![None; counts[2] as usize + globals.len()];
        for &r in &refs {
            let s = &objects[r.0].symbols[r.1];
            let (map, kind) = match s.kind {
                0 => (&mut function_names, 1),
                2 => (&mut global_names, 7),
                _ => continue,
            };
            // As in a final link, wasm-ld names a --wrap'ed body after the
            // wrapped symbol, not its `__real_` alias.
            let name = if s.kind == 0 { output_name(opts, s.name) } else { s.name };
            map[values[&r] as usize].get_or_insert(name);
            if let Some(debug) = objects[r.0].debug_names.get(&(kind, s.index)) {
                map[values[&r] as usize] = Some(*debug);
                if opts.demangle {
                    literal.insert((kind, values[&r]));
                }
            }
        }
        // A body no output symbol names (a weak copy another one's
        // definition won) keeps its own object's name, as in wasm-ld.
        for (position, &(oi, ci)) in functions.iter().enumerate() {
            let slot = &mut function_names[counts[0] as usize + position];
            if slot.is_none() {
                let index = (objects[oi].imports.len() + ci) as u32;
                let symbols = objects[oi].symbols.iter();
                *slot = symbols.filter(|s| s.kind == 0 && s.index == index && !s.undefined()).map(|s| s.name).next();
            }
        }
        for (&r, &index) in &got {
            global_names[index as usize].get_or_insert(objects[r.0].symbols[r.1].name);
        }
        let data_names = data_layout.groups.iter().map(|g| Some(g.name.as_str())).collect();
        bald_wasm_metadata::metadata::names(
            &mut out.bytes,
            opts,
            &[
                // wasm-ld names no tables.
                (1, function_names),
                (7, global_names),
                (9, data_names),
            ],
            &literal,
            None,
        );
    }
    bald_wasm_metadata::metadata::append(&mut out.bytes, objects, active, features, opts);
    if opts.print_map || opts.map.is_some() {
        let rows = refs
            .iter()
            .filter(|r| {
                let symbol = &objects[r.0].symbols[r.1];
                symbol.kind != 1 || !symbol.undefined()
            })
            .map(|&r| {
                let s = &objects[r.0].symbols[r.1];
                let location = if s.kind == 0 {
                    Location::Function(values[&r])
                } else if s.kind == 1 {
                    let offset =
                        s.offset + data_layout.offsets.get(&(r.0, s.index as usize)).copied().unwrap_or(0) as u64;
                    // Like wasm-ld, -r output places its segments in memory,
                    // so the map shows each symbol's address there.
                    let address = segment_addresses
                        .get(&(r.0, s.index as usize))
                        .filter(|_| !s.undefined() && !s.common() && !s.absolute())
                        .map_or(offset, |&address| address + s.offset);
                    Location::Data { segment: values.get(&r).copied(), offset, address }
                } else {
                    Location::Index(u64::from(values.get(&r).copied().unwrap_or(0)))
                };
                MapSymbol::new(&objects[r.0], r.1, location, || {
                    values.get(&r).and_then(|&i| data_layout.groups.get(i as usize)).map_or(".bss", |g| g.name.as_str())
                })
            })
            .collect();
        reports::map(opts, &out.bytes, counts[0], counts[2], rows)?;
    }
    Ok(out.bytes)
}
