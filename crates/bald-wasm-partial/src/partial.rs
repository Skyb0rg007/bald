//! LLVM relocatable output. Keep symbolic relocations for the next link while
//! assigning fresh type, function, global, tag and segment indices.
use crate::values::IndexedValues;

use crate::Options;
use crate::object::*;
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{blob, name, pointer, section, uint};
use hashbrown::HashMap;
use std::collections::{BTreeMap, BTreeSet};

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
fn global_type(object: &Object, symbol: &Symbol) -> u32 {
    if symbol.undefined() {
        let import = &object.globals[symbol.index as usize];
        // Base globals are immutable in the PIC ABI, even when older
        // compiler objects declare them mutable. Normalize partial output
        // too so mixed compiler versions can reach the final link.
        if import.module == "env"
            && matches!(
                import.name,
                "__memory_base" | "__table_base" | "__table_base32"
            )
        {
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

pub fn link<'a>(
    opts: &Options,
    objects: &[Object<'a>],
    active: &[bool],
    defs: &bald_wasm_definitions::definitions::Definitions<'a>,
    roots: &[String],
) -> Result<Vec<u8>> {
    let live: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .collect();
    let memory64 = opts
        .memory64
        .unwrap_or_else(|| live.iter().any(|(_, o)| o.memory64));
    ensure!(
        live.iter().all(|(_, o)| o.memory64 == memory64),
        "memory width mismatch in partial link"
    );
    let need_table = live.iter().any(|(_, o)| {
        o.tables
            .iter()
            .any(|t| t.name == bald_wasm_types::table_type::INDIRECT)
            || o.global_refs.iter().flatten().any(|r| r.kind == 0)
    });
    let table64 = live.iter().any(|(_, o)| {
        o.tables
            .iter()
            .any(|t| t.name == bald_wasm_types::table_type::INDIRECT && t.ty == 4)
    });
    let ptr_type = if memory64 { 0x7e } else { 0x7f };
    let features = crate::features::collect(opts, objects, active)?;
    let mut types = crate::types::Types::default();
    let mut type_maps = vec![vec![]; objects.len()];
    let mut canonical = defs.clone();
    for &(oi, object) in &live {
        type_maps[oi] = types.intern_input(&object.type_info)?;
        for (si, s) in object
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.local() && s.kind != 3)
        {
            let old = canonical.entry(s.name).or_insert((oi, si));
            if objects[old.0].symbols[old.1].undefined()
                && objects[old.0].symbols[old.1].weak()
                && !s.weak()
            {
                *old = (oi, si);
            }
        }
    }
    let resolution_cache = crate::values::ResolutionCache::new(
        objects
            .iter()
            .enumerate()
            .map(|(i, o)| if active[i] { o.symbols.len() } else { 0 }),
    );
    let resolve = |r: Ref| {
        resolution_cache.resolve(r, || {
            let s = &objects[r.0].symbols[r.1];
            if s.local() || s.kind == 3 {
                r
            } else {
                canonical[s.name]
            }
        })
    };
    let mut refs = BTreeSet::new();
    let mut extra_flags = HashMap::<Ref, u32>::new();
    for &(oi, object) in &live {
        for (si, s) in object.symbols.iter().enumerate() {
            let r = resolve((oi, si));
            let other = &objects[r.0].symbols[r.1];
            if objects[r.0].discarded(other) {
                continue;
            }
            ensure!(s.kind == other.kind, "symbol kind mismatch for {}", s.name);
            let compatible = match s.kind {
                0 => {
                    crate::link::same_function_type(objects, (oi, si), r)?
                        || (s.undefined() && !other.undefined() && !object.is_called_directly(si))
                }
                2 => crate::types::same_value(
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
                5 => object.table_types[s.index as usize].compatible(
                    &objects[r.0].table_types[other.index as usize],
                    s.name,
                    &object.type_info,
                    &objects[r.0].type_info,
                ),
                _ => true,
            };
            ensure!(compatible, "symbol type mismatch for {}", s.name);
            refs.insert(r);
            *extra_flags.entry(r).or_default() |= s.flags & (0x4 | 0x20 | 0x80);
        }
    }
    let refs: Vec<_> = refs
        .into_iter()
        .filter(|&(oi, si)| {
            let s = &objects[oi].symbols[si];
            s.kind != 3
                || objects[oi]
                    .custom
                    .iter()
                    .any(|c| c.section == s.index as usize && opts.keep_custom(&c.name))
        })
        .collect();
    let tables = crate::tables::Tables::layout(
        objects,
        &refs,
        &type_maps,
        need_table.then_some((
            true,
            bald_wasm_types::table_type::TableType {
                element: 0x70,
                wide: table64,
                minimum: 0,
                maximum: None,
            },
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
        functions.extend(
            object
                .code
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.discarded)
                .map(|(i, _)| (oi, i)),
        );
        globals.extend(
            object
                .defined_globals
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.discarded)
                .map(|(i, _)| (oi, i)),
        );
        tags.extend(
            object
                .discarded_tags
                .iter()
                .enumerate()
                .filter(|(_, d)| !**d)
                .map(|(i, _)| (oi, i)),
        );
        data.extend(
            object
                .data
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.discarded)
                .map(|(i, _)| (oi, i)),
        );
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
        if s.kind != 2 {
            import.ty = type_maps[r.0][import.ty as usize];
        } else {
            import.ty =
                bald_wasm_value_types::remap_value(global_type(object, s), &type_maps[r.0])?;
        }
        let key = (s.kind, import.module, import.name);
        let (index, ty) = *import_ids.entry(key).or_insert_with(|| {
            let index = counts[s.kind as usize];
            counts[s.kind as usize] += 1;
            imports.push((s.kind, import.clone()));
            (index, import.ty)
        });
        ensure!(ty == import.ty, "import type mismatch for {}", s.name);
        values.insert(r, index);
    }
    // GOT accesses have function/data symbols, rather than global symbols, in
    // relocation metadata. Preserve the corresponding typed global imports.
    let mut got = HashMap::new();
    for &(oi, object) in &live {
        for chunk in object
            .code
            .iter()
            .chain(&object.data)
            .chain(&object.defined_globals)
            .filter(|c| !c.discarded)
        {
            for rel in object.relocs(chunk) {
                if !matches!(rel.kind, 7 | 13) {
                    continue;
                }
                let r = resolve((oi, rel.index()));
                if matches!(rel.kind, 7 | 13) && matches!(objects[r.0].symbols[r.1].kind, 0 | 1) {
                    got.entry(r).or_insert_with(|| {
                        let index = counts[2];
                        counts[2] += 1;
                        let symbol = &objects[r.0].symbols[r.1];
                        imports.push((
                            2,
                            Import {
                                module: if symbol.kind == 0 {
                                    "GOT.func"
                                } else {
                                    "GOT.mem"
                                },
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
    let function_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.code.len()),
        functions
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, counts[0] + i as u32)),
    );
    let global_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.defined_globals.len()),
        globals
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, counts[2] + i as u32)),
    );
    let tag_ids = IndexedValues::from_entries(
        objects.iter().map(|o| o.tags.len()),
        tags.iter()
            .enumerate()
            .map(|(i, &r)| (r, counts[4] + i as u32)),
    );
    let retained_dwarf =
        crate::dwarf::protected_objects(opts, objects, live.iter().map(|&(oi, _)| oi), resolve);
    let segment_limits = crate::dwarf::SegmentLimits::new(objects, &functions, &retained_dwarf)?;
    let mut data_layout = crate::segments::Partial::layout(opts, objects, &data)?;
    crate::dwarf::order_segments(&mut data_layout.groups, |group| {
        group
            .inputs
            .iter()
            .map(|key| segment_limits.data(key))
            .min()
            .unwrap_or(u32::MAX)
    });
    for (index, group) in data_layout.groups.iter().enumerate() {
        for &key in &group.inputs {
            data_layout.ids.insert(key, index.try_into()?);
        }
    }
    let data_ids = &data_layout.ids;
    let mut passive_elements: Vec<_> = live
        .iter()
        .flat_map(|&(oi, o)| o.runtime_elements().map(move |(ei, e)| (oi, ei, e)))
        .collect();
    crate::dwarf::order_segments(&mut passive_elements, |&(oi, ei, _)| {
        segment_limits.element(&(oi, ei))
    });
    let element_ids: HashMap<_, _> = passive_elements
        .iter()
        .enumerate()
        .map(|(index, &(oi, ei, _))| ((oi, ei), index as u32))
        .collect();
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
        let (body, location) = crate::segments::rewrite_code(
            &objects[oi],
            ci,
            objects[oi].code[ci].bytes,
            |di| data_ids[&(oi, di)],
            |ei| element_ids[&(oi, ei)],
            false,
        )?;
        ensure!(
            body.len() == objects[oi].code[ci].bytes.len() || !retained_dwarf[oi],
            "{}: function {}: segment index growth ({} -> {} bytes) with retained DWARF is unsupported; use --strip-debug",
            objects[oi].name,
            objects[oi].imports.len() + ci,
            objects[oi].code[ci].bytes.len(),
            body.len(),
        );
        code_locations.insert((oi, ci), location);
    }
    let patch = |oi: usize,
                 chunk: &Chunk,
                 global: Option<usize>,
                 debug: bool|
     -> Result<(Vec<u8>, Vec<Reloc>)> {
        let mut edits: Vec<(Reloc, usize)> = objects[oi]
            .relocs(chunk)
            .iter()
            .map(|r| {
                let width = r.width();
                (r, width)
            })
            .collect();
        if let Some(gi) = global {
            for reference in &objects[oi].global_refs[gi] {
                if edits.iter().any(|(r, _)| r.offset == reference.start) {
                    continue;
                }
                let index = if reference.kind == 6 {
                    reference.index as usize
                } else {
                    objects[oi].initializer_symbol(reference)?
                };
                edits.push((
                    Reloc {
                        kind: match reference.kind {
                            0 => 0,
                            6 => 6,
                            _ => 7,
                        },
                        offset: reference.start,
                        index: index.try_into()?,
                        addend: 0,
                    },
                    reference.end - reference.start,
                ));
            }
        }
        edits.sort_by_key(|(r, _)| r.offset);
        let mut bytes = vec![];
        let mut relocs = vec![];
        let mut previous = 0;
        for (mut rel, old_width) in edits {
            bytes.extend_from_slice(&chunk.bytes[previous..rel.offset]);
            let old_offset = rel.offset;
            rel.offset = bytes.len();
            let r = if rel.kind == 6 {
                None
            } else {
                Some(resolve((oi, rel.index())))
            };
            if r.is_some_and(|target| !symbol_ids.contains_key(&target)) {
                ensure!(debug, "live relocation targets a discarded symbol");
                let start = bytes.len();
                bytes.resize(start + rel.width(), 0);
                rel.write_value(&mut bytes[start..], 0)?;
                previous = old_offset + old_width;
                continue;
            }
            let value = match rel.kind {
                6 => Some(type_maps[oi][rel.index()]),
                7 | 13 => Some(
                    *got.get(&r.unwrap())
                        .or_else(|| values.get(&r.unwrap()))
                        .context("missing global relocation value")?,
                ),
                0 | 10 | 20 | 26 => Some(
                    *values
                        .get(&r.unwrap())
                        .context("missing index relocation value")?,
                ),
                _ => None,
            };
            if let Some(value) = value {
                let start = bytes.len();
                bytes.resize(start + rel.width(), 0);
                rel.write_value(&mut bytes[start..], u64::from(value))?;
            } else {
                bytes.extend_from_slice(&chunk.bytes[old_offset..old_offset + old_width]);
            }
            previous = old_offset + old_width;
            if let Some(r) = r {
                if matches!(rel.kind, 8 | 22) {
                    let object = &objects[r.0];
                    if let Some(ci) = object.symbols[r.1]
                        .index
                        .checked_sub(object.imports.len() as u32)
                        && let Some(location) = code_locations.get(&(r.0, ci as usize))
                    {
                        // Keep the addend relative to the relocated function.
                        // Negative addends precede the function and do not move.
                        if rel.addend >= 0 {
                            rel.addend = location.address(rel.addend)?.try_into()?;
                        }
                    }
                }
                rel.index = symbol_ids[&r];
                relocs.push(rel);
            } else {
                rel.index = type_maps[oi][rel.index()];
                relocs.push(rel);
            }
        }
        bytes.extend_from_slice(&chunk.bytes[previous..]);
        Ok((bytes, relocs))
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
            let (bytes, mut relocs) = patch(oi, &objects[oi].defined_globals[gi], Some(gi), false)?;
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
        let (bytes, mut relocs) = patch(oi, &objects[oi].code[ci], None, false)?;
        let (bytes, location) = crate::segments::rewrite_code(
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
                let (bytes, mut relocs) = patch(oi, &objects[oi].data[di], None, false)?;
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
            let (bytes, relocs) = patch(oi, &custom.chunk, None, true)?;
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
        if roots
            .iter()
            .chain(&opts.export_if_defined)
            .any(|n| crate::wrap::export_name(opts, n) == crate::wrap::output_name(opts, s.name))
            || opts.export_all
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
                    name(&mut p, crate::wrap::output_name(opts, s.name));
                }
            }
            1 => {
                name(&mut p, crate::wrap::output_name(opts, s.name));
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
        p = crate::emit::relocation_payload(index, &relocs)?;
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
        crate::metadata::names(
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
    crate::metadata::append(&mut out.bytes, objects, active, features, opts);
    if opts.print_map || opts.map.is_some() {
        let rows = refs
            .iter()
            .map(|&r| {
                let s = &objects[r.0].symbols[r.1];
                let location = if s.kind == 0 {
                    crate::reports::Location::Function(values[&r])
                } else if s.kind == 1 {
                    crate::reports::Location::Data {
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
                    crate::reports::Location::Index(u64::from(values.get(&r).copied().unwrap_or(0)))
                };
                crate::reports::MapSymbol {
                    location,
                    size: s.size,
                    name: s.name.to_owned(),
                    source: objects[r.0].name.clone(),
                }
            })
            .collect();
        crate::reports::map(opts, &out.bytes, counts[0], rows)?;
    }
    Ok(out.bytes)
}
