//! Like wasm-ld, the type section holds only the types the output uses.
#![forbid(unsafe_code)]

use bald_wasm_object::object::{Import, Object, Stub};

/// The type indices that the output's function, import and tag sections
/// and its code name, before they are renumbered.
pub struct Uses<'r, 'a> {
    pub opts: &'r bald_wasm_options::Options,
    pub objects: &'r [Object<'a>],
    pub active: &'r [bool],
    pub functions: &'r [(usize, usize)],
    pub signature_prefix: usize,
    pub live_tags: &'r std::collections::BTreeSet<(usize, usize)>,
    pub live_globals: &'r [(usize, usize)],
    pub global_imports: &'r mut [Import<'a>],
    pub tables: &'r mut bald_wasm_tables::tables::Tables<'a>,
    pub type_maps: &'r mut [Vec<u32>],
    pub types: &'r mut bald_wasm_types::types::Types,
    pub imports: &'r mut [(Import<'a>, u32)],
    pub tag_imports: &'r mut [(Import<'a>, u32)],
    pub import_order: Option<&'r [(u8, u32)]>,
    pub stubs: &'r mut [Stub],
    pub wrappers: &'r mut [(u32, Vec<u8>)],
    pub tls_type: &'r mut u32,
    pub void_type: &'r mut u32,
    /// Which of the linker's own functions the output has: the constructor
    /// dispatcher, __wasm_init_tls (`tls_type`), and the later ones of
    /// `void_type` (memory initialization and relocation functions).
    pub ctors: bool,
    pub tls: bool,
    pub void_later: bool,
}

/// Keep only the types the output uses, renumbered in the order wasm-ld
/// registers them: each input's types that its live code names (in
/// call_indirect), then the imports', then the functions' in wasm-ld's
/// index order, which puts the linker's own functions first, then the
/// tags'. Inputs with GC or typed-reference types keep every type:
/// their types and code refer to type indices that are not relocated.
pub fn retain(uses: Uses<'_, '_>) -> anyhow::Result<()> {
    let Uses {
        opts,
        objects,
        active,
        functions,
        signature_prefix,
        live_tags,
        live_globals,
        global_imports,
        tables,
        type_maps,
        types,
        imports,
        tag_imports,
        import_order,
        stubs,
        wrappers,
        tls_type,
        void_type,
        ctors,
        tls,
        void_later,
    } = uses;
    let inputs = || (objects.iter().zip(active)).filter(|(_, active)| **active);
    if inputs().any(|(object, _)| object.modern_types()) {
        return Ok(());
    }
    let mut order = Vec::with_capacity(types.values.len());
    let mut new = vec![u32::MAX; types.values.len()];
    fn add(new: &mut [u32], order: &mut Vec<u32>, ty: u32) {
        let slot = &mut new[ty as usize];
        if *slot == u32::MAX {
            *slot = order.len() as u32;
            order.push(ty);
        }
    }
    // Each input's live functions, found by bisection: `functions` is
    // sorted, and a walk would cost more than the rest of this pass.
    let mut groups = Vec::new();
    let mut start = signature_prefix;
    while let Some(&(oi, _)) = functions.get(start) {
        let end = start + functions[start..].partition_point(|f| f.0 == oi);
        groups.push((oi, &functions[start..end]));
        start = end;
    }
    for &(oi, group) in &groups {
        objects[oi].type_relocs(|ci, index| {
            if group.binary_search(&(oi, ci)).is_ok() {
                add(&mut new, &mut order, type_maps[oi][index as usize]);
            }
        });
    }
    // Retained custom metadata can name otherwise unused types too. Its
    // relocation must never receive the sentinel for a collected type.
    for (oi, object) in objects.iter().enumerate().filter(|(oi, o)| active[*oi] && o.custom_type_relocs) {
        for custom in object.custom.iter().filter(|c| !c.chunk.discarded && opts.keep_custom(&c.name)) {
            object.relocs(&custom.chunk).each_of_kind(6, |index| {
                add(&mut new, &mut order, type_maps[oi][index as usize]);
            });
        }
    }
    if let Some(import_order) = import_order {
        for &(kind, index) in import_order {
            let (_, ty) = if kind == 0 { &imports[index as usize] } else { &tag_imports[index as usize] };
            add(&mut new, &mut order, *ty);
        }
    } else {
        for &(_, ty) in imports.iter().chain(tag_imports.iter()) {
            add(&mut new, &mut order, ty);
        }
    }
    for global in global_imports.iter() {
        if let Some(ty) = bald_wasm_value_types::concrete(global.ty) {
            add(&mut new, &mut order, ty);
        }
    }
    for table in tables.imports.iter().map(|(_, ty)| ty).chain(&tables.definitions) {
        if let Some(ty) = bald_wasm_value_types::concrete(table.element) {
            add(&mut new, &mut order, ty);
        }
    }
    for &(oi, gi) in live_globals {
        let object = &objects[oi];
        if let Some(ty) = bald_wasm_value_types::concrete(object.global_types[gi]) {
            add(&mut new, &mut order, type_maps[oi][ty as usize]);
        }
        object.relocs(&object.defined_globals[gi]).each_of_kind(6, |index| {
            add(&mut new, &mut order, type_maps[oi][index as usize]);
        });
        for reference in object.global_refs[gi].iter().filter(|r| r.kind == 6) {
            if object.relocs(&object.defined_globals[gi]).iter().any(|r| r.offset == reference.start) {
                continue;
            }
            add(&mut new, &mut order, type_maps[oi][reference.index as usize]);
        }
    }
    if ctors {
        add(&mut new, &mut order, *void_type);
    }
    if tls {
        add(&mut new, &mut order, *tls_type);
    }
    for &(oi, ci) in &functions[..signature_prefix] {
        add(&mut new, &mut order, type_maps[oi][objects[oi].functions[ci] as usize]);
    }
    for stub in stubs.iter() {
        add(&mut new, &mut order, stub.ty);
    }
    if void_later {
        add(&mut new, &mut order, *void_type);
    }
    for &(oi, group) in &groups {
        let (row, types) = (&type_maps[oi], &objects[oi].functions);
        // Most inputs use only types that earlier ones did.
        if row.iter().all(|&ty| new[ty as usize] != u32::MAX) {
            continue;
        }
        for &(_, ci) in group {
            add(&mut new, &mut order, row[types[ci] as usize]);
        }
    }
    for &(ty, _) in wrappers.iter() {
        add(&mut new, &mut order, ty);
    }
    for &(oi, ti) in live_tags {
        add(&mut new, &mut order, type_maps[oi][objects[oi].tags[ti] as usize]);
    }
    if order.len() == types.values.len() && order.iter().enumerate().all(|(i, &ty)| ty == i as u32) {
        return Ok(());
    }
    let mut values = std::mem::take(&mut types.values);
    types.values = order.iter().map(|&ty| std::mem::take(&mut values[ty as usize])).collect();
    let map = |ty: &mut u32| *ty = new[*ty as usize];
    for map_row in type_maps.iter_mut() {
        map_row.iter_mut().for_each(map);
    }
    imports.iter_mut().for_each(|(_, ty)| map(ty));
    tag_imports.iter_mut().for_each(|(_, ty)| map(ty));
    stubs.iter_mut().for_each(|stub| map(&mut stub.ty));
    wrappers.iter_mut().for_each(|(ty, _)| map(ty));
    for global in global_imports.iter_mut() {
        global.ty = bald_wasm_value_types::remap_value(global.ty, &new)?;
    }
    for table in tables.imports.iter_mut().map(|(_, ty)| ty).chain(&mut tables.definitions) {
        table.element = bald_wasm_value_types::remap_value(table.element, &new)?;
    }
    map(tls_type);
    map(void_type);
    Ok(())
}
