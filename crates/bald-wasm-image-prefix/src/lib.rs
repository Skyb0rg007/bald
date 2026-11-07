#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use bald_wasm_binary::binary::{blob, name, section, uint};
use std::collections::BTreeMap;

fn memory_type(p: &mut Vec<u8>, opts: &bald_wasm_options::Options, initial: u64, maximum: Option<u64>, memory64: bool) {
    uint(
        p,
        u32::from(maximum.is_some())
            | (u32::from(opts.shared_memory()) << 1)
            | (u32::from(memory64) << 2)
            | (u32::from(opts.page_size != 65536) << 3),
    );
    bald_binary_write::write_uleb128(p, initial);
    if let Some(max) = maximum {
        bald_binary_write::write_uleb128(p, max);
    }
    if opts.page_size != 65536 {
        uint(p, 0);
    }
}

pub struct Prefix<'ctx, 'a> {
    pub opts: &'ctx bald_wasm_options::Options,
    pub objects: &'ctx [bald_wasm_object::object::Object<'a>],
    pub data: &'ctx [(usize, usize)],
    pub active: &'ctx [bool],
    pub data_end: u64,
    pub table_size: u64,
    pub libraries: &'ctx [bald_wasm_dso::dso::Library],
    pub exports: &'ctx std::collections::BTreeMap<String, (usize, usize)>,
    pub symbols: &'ctx [(usize, usize)],
    pub dynamic_got: &'ctx std::collections::BTreeMap<(usize, usize), u32>,
    pub types: bald_wasm_types::types::Types,
    pub imports: &'ctx [(bald_wasm_object::object::Import<'a>, u32)],
    pub global_imports: &'ctx [bald_wasm_object::object::Import<'a>],
    pub tag_imports: &'ctx [(bald_wasm_object::object::Import<'a>, u32)],
    pub import_order: Option<&'ctx [(u8, u32)]>,
    pub tables: &'ctx bald_wasm_tables::tables::Tables<'a>,
    pub maximum: Option<u64>,
    pub memory64: bool,
    pub initial: u64,
    pub function_count: u32,
    pub signature_prefix: usize,
    pub functions: &'ctx [(usize, usize)],
    pub type_maps: &'ctx [Vec<u32>],
    pub weak_functions: &'ctx [bald_wasm_object::object::Stub],
    /// The type of `__wasm_init_tls`, when the module has it.
    pub tls_type: Option<u32>,
    pub emit_ctors: bool,
    pub void_type: u32,
    pub wrappers: &'ctx [(u32, Vec<u8>)],
    pub emit_memory_init: bool,
    pub emit_data_relocs: bool,
    pub emit_global_relocs: bool,
    pub live_tags: &'ctx std::collections::BTreeSet<(usize, usize)>,
}
pub fn emit(input: Prefix<'_, '_>) -> Result<(Vec<u8>, Vec<u8>)> {
    let Prefix {
        opts,
        objects,
        data,
        active,
        data_end,
        table_size,
        libraries,
        exports,
        symbols,
        dynamic_got,
        types,
        imports,
        global_imports,
        tag_imports,
        import_order,
        tables,
        maximum,
        memory64,
        initial,
        function_count,
        functions,
        signature_prefix,
        type_maps,
        weak_functions,
        tls_type,
        emit_ctors,
        void_type,
        wrappers,
        emit_memory_init,
        emit_data_relocs,
        emit_global_relocs,
        live_tags,
    } = input;
    let mut output = b"\0asm\x01\0\0\0".to_vec();
    let mut p = vec![];
    // Like wasm-ld, a non-PIC link that leaves symbols to the loader still
    // describes itself to it, with no relocatable memory of its own.
    if opts.pic() || opts.import_dynamic() || !libraries.is_empty() {
        let alignment = data
            .iter()
            .map(|&(oi, di)| objects[oi].data[di].alignment())
            .chain(
                objects
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| active[*i])
                    .flat_map(|(_, object)| object.symbols.iter())
                    .filter_map(|s| s.common().then_some(s.alignment)),
            )
            .max()
            .unwrap_or(0);
        let mut info = vec![];
        let (memory_size, table_entries) =
            if opts.pic() { (data_end, table_size) } else { (0, table_size.saturating_sub(opts.table_base)) };
        uint(&mut info, memory_size.try_into().context("dynamic memory exceeds dylink.0 size limit")?);
        uint(&mut info, alignment);
        uint(&mut info, table_entries.try_into()?);
        uint(&mut info, 0);
        name(&mut p, "dylink.0");
        p.push(1);
        blob(&mut p, &info);
        if !libraries.is_empty() {
            info.clear();
            uint(&mut info, libraries.len() as u32);
            for library in libraries {
                name(&mut info, &library.name);
            }
            p.push(2);
            blob(&mut p, &info);
        }
        if !opts.runtime_paths.is_empty() {
            info.clear();
            uint(&mut info, opts.runtime_paths.len().try_into()?);
            for path in &opts.runtime_paths {
                name(&mut info, path);
            }
            p.push(5);
            blob(&mut p, &info);
        }
        let tls_exports: Vec<_> =
            exports.iter().filter(|(_, r)| objects[r.0].symbols[r.1].flags & 0x100 != 0).collect();
        if !tls_exports.is_empty() {
            info.clear();
            uint(&mut info, tls_exports.len() as u32);
            for (field, r) in tls_exports {
                name(&mut info, field);
                uint(&mut info, objects[r.0].symbols[r.1].flags & (0x100 | 3 | 4));
            }
            p.push(3);
            blob(&mut p, &info);
        }
        let mut weak = BTreeMap::new();
        // As in wasm-ld, one strong reference in any input makes a missing
        // symbol strong, whichever reference represents it. Built on first
        // use: most links import nothing weakly.
        let strong_names = std::cell::OnceCell::new();
        let strongly_referenced = |symbol: &str| {
            strong_names
                .get_or_init(|| {
                    (objects.iter().zip(active))
                        .filter(|(_, active)| **active)
                        .flat_map(|(o, _)| &o.symbols)
                        .filter(|s| s.undefined() && !s.weak() && !s.local())
                        .map(|s| s.name)
                        .collect::<std::collections::HashSet<_>>()
                })
                .contains(symbol)
        };
        // A function imported only through GOT.func has no symbol of its
        // own in the output but, as in wasm-ld, still gets its import info.
        // A shared-library definition resolves an otherwise weak reference;
        // the loader must require that definition rather than allow it absent.
        for r in symbols.iter().chain(dynamic_got.keys()) {
            let sym = &objects[r.0].symbols[r.1];
            if !sym.weak()
                || !sym.undefined()
                || strongly_referenced(sym.name)
                || libraries.iter().any(|library| library.exports.contains_key(sym.name))
            {
                continue;
            }
            // A non-PIC link stubs weak undefined functions instead.
            if sym.kind == 0 && opts.pic() {
                let import = &objects[r.0].imports[sym.index as usize];
                weak.insert((import.module, import.name), sym.flags);
            }
            if sym.kind == 1 {
                // The loader resolves GOT entries by symbol name in env.
                weak.insert(("env", sym.name), sym.flags);
            }
        }
        if !weak.is_empty() {
            info.clear();
            uint(&mut info, weak.len() as u32);
            for ((module, field), flags) in weak {
                name(&mut info, module);
                name(&mut info, field);
                uint(&mut info, flags);
            }
            p.push(4);
            blob(&mut p, &info);
        }
        section(&mut output, 0, &p);
        p.clear();
    }
    // As in wasm-ld, a module without types or functions has neither section.
    if !types.values.is_empty() {
        uint(&mut p, types.values.len() as u32);
        for ty in types.values {
            p.extend(ty);
        }
        section(&mut output, 1, &p);
    }
    if !imports.is_empty()
        || !global_imports.is_empty()
        || !tag_imports.is_empty()
        || !tables.imports.is_empty()
        || opts.import_memory.is_some()
    {
        p.clear();
        uint(
            &mut p,
            imports.len() as u32
                + global_imports.len() as u32
                + tag_imports.len() as u32
                + u32::from(opts.import_memory.is_some())
                + tables.imports.len() as u32,
        );
        // As in wasm-ld: the memory, then the table, the loader's bases,
        // the other imports and the GOT. Indices count each kind separately,
        // so the order of kinds is free.
        if let Some((module, field)) = &opts.import_memory {
            name(&mut p, module);
            name(&mut p, field);
            p.push(2);
            memory_type(&mut p, opts, initial, maximum, memory64);
        }
        for (import, ty) in &tables.imports {
            name(&mut p, import.module);
            name(&mut p, import.name);
            p.push(1);
            ty.write(&mut p);
        }
        let bases = global_imports
            .iter()
            .take_while(|import| {
                import.module == "env"
                    && matches!(
                        import.name,
                        "__stack_pointer" | "__init_stack_pointer" | "__memory_base" | "__table_base"
                    )
            })
            .count();
        let global = |p: &mut Vec<u8>, import: &bald_wasm_object::object::Import<'_>| {
            name(p, import.module);
            name(p, import.name);
            p.push(3);
            bald_wasm_value_types::write_global(p, import.ty);
        };
        for import in &global_imports[..bases] {
            global(&mut p, import);
        }
        let mut typed = |kind, import: &bald_wasm_object::object::Import<'_>, ty| {
            name(&mut p, import.module);
            name(&mut p, import.name);
            p.push(kind);
            if kind == 4 {
                p.push(0);
            }
            uint(&mut p, ty);
        };
        if let Some(order) = import_order {
            for &(kind, index) in order {
                let (import, ty) = if kind == 0 { &imports[index as usize] } else { &tag_imports[index as usize] };
                typed(kind, import, *ty);
            }
        } else {
            for (import, ty) in imports {
                typed(0, import, *ty);
            }
            for (import, ty) in tag_imports {
                typed(4, import, *ty);
            }
        }
        for import in &global_imports[bases..] {
            global(&mut p, import);
        }
        section(&mut output, 2, &p);
    }
    // Always offer the constructor dispatcher. Like wasm-ld it is called by
    // startup code, not installed as a start section that could run it twice.
    p.clear();
    uint(&mut p, function_count);
    if emit_ctors {
        uint(&mut p, void_type);
    }
    if let Some(tls_type) = tls_type {
        uint(&mut p, tls_type);
    }
    for &(i, ci) in &functions[..signature_prefix] {
        uint(&mut p, type_maps[i][objects[i].functions[ci] as usize]);
    }
    for &bald_wasm_object::object::Stub { ty, .. } in weak_functions {
        uint(&mut p, ty);
    }
    for _ in 0..(u32::from(emit_memory_init)
        + u32::from(emit_data_relocs)
        + u32::from(emit_global_relocs) * (1 + u32::from(emit_memory_init)))
    {
        uint(&mut p, void_type);
    }
    for &(i, ci) in &functions[signature_prefix..] {
        uint(&mut p, type_maps[i][objects[i].functions[ci] as usize]);
    }
    for (ty, _) in wrappers {
        uint(&mut p, *ty);
    }
    if function_count != 0 {
        section(&mut output, 3, &p);
    }
    if !tables.definitions.is_empty() {
        p.clear();
        uint(&mut p, tables.definitions.len() as u32);
        for ty in &tables.definitions {
            ty.write(&mut p);
        }
        section(&mut output, 4, &p);
    }
    p.clear();
    uint(&mut p, 1);
    memory_type(&mut p, opts, initial, maximum, memory64);
    if opts.import_memory.is_none() {
        section(&mut output, 5, &p);
    }
    if !live_tags.is_empty() {
        p.clear();
        uint(&mut p, live_tags.len() as u32);
        for &(oi, ti) in live_tags {
            p.push(0);
            uint(&mut p, type_maps[oi][objects[oi].tags[ti] as usize]);
        }
        section(&mut output, 13, &p);
    }
    Ok((output, p))
}
