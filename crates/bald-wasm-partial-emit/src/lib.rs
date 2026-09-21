use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{blob, name, pointer, section, uint};
use bald_wasm_object::object::*;
use bald_wasm_partial_patch::Patcher;
use bald_wasm_partial_types::Plan;
use hashbrown::HashMap;
use std::collections::BTreeMap;
struct Output {
    bytes: Vec<u8>,
    sections: u32,
    relocations: Vec<(u32, String, Vec<Reloc>)>,
}
impl Output {
    fn new() -> Self {
        Self {
            bytes: b"\0asm\x01\0\0\0".to_vec(),
            sections: 0,
            relocations: vec![],
        }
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
    roots: &[String],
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
    let patcher = Patcher {
        objects,
        resolution: &resolution,
        symbol_ids: &symbol_ids,
        type_maps: &type_maps,
        got: &got,
        values: &values,
        code_locations: &code_locations,
    };
    let mut out = Output::new();
    let mut p = vec![];
    uint(&mut p, types.values.len() as u32);
    for ty in &types.values {
        p.extend(ty);
    }
    out.section(1, &p);
    p.clear();
    uint(
        &mut p,
        imports.len() as u32 + 1 + tables.imports.len() as u32,
    );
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
    name(&mut p, "env");
    name(&mut p, "__linear_memory");
    p.extend([2, if memory64 { 4 } else { 0 }, 0]);
    out.section(2, &p);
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
            let ty =
                bald_wasm_value_types::remap_value(objects[oi].global_types[gi], &type_maps[oi])?;
            bald_wasm_value_types::write_global(&mut p, ty);
            let (bytes, mut relocs) =
                patcher.patch(oi, &objects[oi].defined_globals[gi], Some(gi), false)?;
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
        for (label, index) in &object.exports {
            let si = object
                .symbols
                .iter()
                .position(|s| s.kind == 0 && s.index == *index)
                .context("export missing symbol")?;
            let value = values[&resolve((oi, si))];
            if let Some(old) = exports.insert(label, value) {
                ensure!(old == value, "conflicting export {label}");
            }
        }
    }
    if !exports.is_empty() {
        p.clear();
        uint(&mut p, exports.len() as u32);
        for (label, index) in exports {
            name(&mut p, label);
            p.push(0);
            uint(&mut p, index);
        }
        out.section(7, &p);
    }
    // Declare every function so ref.func initializers remain valid after remapping.
    let declare_functions = live.iter().any(|(_, o)| o.modern_types());
    let declaration = (need_table || declare_functions) && counts[0] + functions.len() as u32 != 0;
    if declaration || !passive_elements.is_empty() {
        p.clear();
        uint(
            &mut p,
            passive_elements.len() as u32 + u32::from(declaration),
        );
        for &(oi, _, element) in &passive_elements {
            element.write(&mut p, &type_maps[oi], |si| {
                Ok(*values
                    .get(&resolve((oi, si as usize)))
                    .context("passive element references a discarded symbol")?)
            })?;
        }
        if declaration {
            if need_table {
                uint(&mut p, 0);
                pointer(&mut p, 0, table64);
            } else {
                uint(&mut p, 3);
                p.push(0);
            }
            uint(&mut p, counts[0] + functions.len() as u32);
            for i in 0..counts[0] + functions.len() as u32 {
                uint(&mut p, i);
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
        let (bytes, mut relocs) = patcher.patch(oi, &objects[oi].code[ci], None, false)?;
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
        for group in &data_layout.groups {
            p.push(u8::from(group.passive));
            if !group.passive {
                pointer(&mut p, 0, memory64);
            }
            uint(&mut p, group.size.try_into()?);
            let base = p.len();
            p.resize(base + group.size, 0);
            for &(oi, di) in &group.inputs {
                let start = base + data_layout.offsets[&(oi, di)];
                let (bytes, mut relocs) = patcher.patch(oi, &objects[oi].data[di], None, false)?;
                p[start..start + bytes.len()].copy_from_slice(&bytes);
                for r in &mut relocs {
                    r.offset += start;
                }
                rels.extend(relocs);
            }
        }
        out.relocated(11, "DATA", &p, rels);
    }
    let mut custom_ids = HashMap::new();
    for &(oi, object) in &live {
        for custom in &object.custom {
            if !opts.keep_custom(&custom.name) {
                continue;
            }
            let (bytes, relocs) = patcher.patch(oi, &custom.chunk, None, true)?;
            let index = out.custom(&custom.name, &bytes);
            custom_ids.insert((oi, custom.section), index);
            if !relocs.is_empty() {
                out.relocations.push((index, custom.name.clone(), relocs));
            }
        }
    }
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
    // Do not invent table symbols for the legacy LLVM ABI: older call_indirect
    // instructions have no table-number relocation and rely on implicit table
    // reachability. Adding a table symbol would incorrectly select the new ABI.
    p.clear();
    uint(&mut p, refs.len() as u32);
    for &r in &refs {
        let s = &objects[r.0].symbols[r.1];
        let mut flags = s.flags | extra_flags[&r];
        if roots.iter().chain(&opts.export_if_defined).any(|n| {
            bald_wasm_wrap::wrap::export_name(opts, n)
                == bald_wasm_wrap::wrap::output_name(opts, s.name)
        }) || opts.export_all
            || (opts.export_dynamic && flags & 4 == 0)
        {
            flags |= 0x20;
        }
        if opts.undefined.iter().any(|name| name == s.name) {
            flags |= 0x80;
        }
        p.push(s.kind);
        uint(&mut p, flags);
        match s.kind {
            0 | 2 | 4 | 5 => {
                uint(&mut p, values[&r]);
                if !s.undefined() || flags & 0x40 != 0 {
                    name(&mut p, bald_wasm_wrap::wrap::output_name(opts, s.name));
                }
            }
            1 => {
                name(&mut p, bald_wasm_wrap::wrap::output_name(opts, s.name));
                if !s.undefined() {
                    let mut size = s.size;
                    let mut alignment = s.alignment;
                    if s.common() {
                        for &(_, object) in &live {
                            for other in &object.symbols {
                                if other.common() && other.name == s.name {
                                    size = size.max(other.size);
                                    alignment = alignment.max(other.alignment);
                                }
                            }
                        }
                    } else {
                        uint(&mut p, if s.absolute() { 0 } else { values[&r] });
                        bald_binary_write::write_uleb128(
                            &mut p,
                            s.offset
                                + if s.absolute() {
                                    0
                                } else {
                                    data_layout.offsets[&(r.0, s.index as usize)] as u64
                                },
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
                *custom_ids
                    .get(&(r.0, s.index as usize))
                    .context("section symbol targets unsupported section")?,
            ),
            _ => unreachable!(),
        }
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
        let mut table_names = vec![None; tables.imports.len() + tables.definitions.len()];
        for &r in &refs {
            let s = &objects[r.0].symbols[r.1];
            let map = match s.kind {
                0 => &mut function_names,
                2 => &mut global_names,
                5 => &mut table_names,
                _ => continue,
            };
            map[values[&r] as usize].get_or_insert(s.name);
            let kind = if s.kind == 0 {
                1
            } else if s.kind == 2 {
                7
            } else {
                5
            };
            if let Some(debug) = objects[r.0].debug_names.get(&(kind, s.index)) {
                map[values[&r] as usize] = Some(*debug);
                if opts.demangle {
                    literal.insert((kind, values[&r]));
                }
            }
        }
        for (&r, &index) in &got {
            global_names[index as usize].get_or_insert(objects[r.0].symbols[r.1].name);
        }
        if let Some(index) = tables.indirect {
            table_names[index as usize] = Some(bald_wasm_types::table_type::INDIRECT);
        }
        let data_names = data_layout
            .groups
            .iter()
            .map(|g| Some(g.name.as_str()))
            .collect();
        bald_wasm_metadata::metadata::names(
            &mut out.bytes,
            opts,
            &[
                (1, function_names),
                (5, table_names),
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
            .map(|&r| {
                let s = &objects[r.0].symbols[r.1];
                let location = if s.kind == 0 {
                    bald_wasm_reports::reports::Location::Function(values[&r])
                } else if s.kind == 1 {
                    bald_wasm_reports::reports::Location::Data {
                        segment: values.get(&r).copied(),
                        offset: s.offset
                            + data_layout
                                .offsets
                                .get(&(r.0, s.index as usize))
                                .copied()
                                .unwrap_or(0) as u64,
                        address: s.offset
                            + data_layout
                                .offsets
                                .get(&(r.0, s.index as usize))
                                .copied()
                                .unwrap_or(0) as u64,
                    }
                } else {
                    bald_wasm_reports::reports::Location::Index(u64::from(
                        values.get(&r).copied().unwrap_or(0),
                    ))
                };
                bald_wasm_reports::reports::MapSymbol {
                    location,
                    size: s.size,
                    name: s.name.to_owned(),
                    source: objects[r.0].name.clone(),
                }
            })
            .collect();
        bald_wasm_reports::reports::map(opts, &out.bytes, counts[0], rows)?;
    }
    Ok(out.bytes)
}
