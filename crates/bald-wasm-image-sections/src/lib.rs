#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{name, pointer, section, uint};
use bald_wasm_options::SyntheticGlobal;
use hashbrown::HashSet;
use std::collections::{BTreeMap, BTreeSet};

mod export_order;

pub struct Input<'ctx, 'a> {
    pub active: &'ctx Vec<bool>,
    pub features: &'ctx BTreeSet<String>,
    pub synthetic_globals: Vec<(SyntheticGlobal, bool)>,
    pub stack_top: u64,
    pub memory64: bool,
    pub pointer_type: u8,
    pub tls_base: u64,
    pub tls_size: u64,
    /// The TLS block's alignment (log2), when the output has TLS data.
    pub tls_alignment: Option<u32>,
    pub live_globals: &'ctx [(usize, usize)],
    pub data: &'ctx [Ref],
    pub code_offsets: &'ctx bald_wasm_compress::compress::locations::Locations,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub synthetic_wrapper_ids: &'ctx hashbrown::HashMap<bald_wasm_options::SyntheticFunction, u32>,
    pub wrapper_ids: &'ctx hashbrown::HashMap<Ref, u32>,
    pub global_imports: &'ctx Vec<bald_wasm_object::object::Import<'a>>,
    pub want_ctors: bool,
    /// Each synthetic function's index, present only when it is emitted.
    pub ctors_id: Option<u32>,
    pub runtime_exports: BTreeSet<String>,
    pub tls_id: Option<u32>,
    pub synthetic_global_ids: &'ctx hashbrown::HashMap<SyntheticGlobal, u32>,
    pub init_memory_id: Option<u32>,
    pub init_flag: u64,
    pub global_relocs_id: Option<u32>,
    pub data_relocs_id: Option<u32>,
    pub start_id: Option<u32>,
    pub tables: &'ctx bald_wasm_tables::tables::Tables<'a>,
    pub table_functions: Vec<u64>,
    pub passive_elements: &'ctx Vec<(usize, usize, &'ctx bald_wasm_const_expr::Element)>,
    pub table64: bool,
    pub imports: &'ctx Vec<(bald_wasm_object::object::Import<'a>, u32)>,
    pub function_count: u32,
    pub patcher: &'ctx bald_wasm_patch::Patcher<'ctx, 'a>,
    pub output: &'ctx mut Vec<u8>,
    pub p: &'ctx mut Vec<u8>,
}
pub fn emit(input: Input<'_, '_>) -> Result<(usize, u8)> {
    let Input {
        active,
        features,
        synthetic_globals,
        stack_top,
        memory64,
        pointer_type,
        tls_base,
        tls_size,
        tls_alignment,
        live_globals,
        data,
        code_offsets,
        exports,
        wrapper_ids,
        synthetic_wrapper_ids,
        global_imports,
        want_ctors,
        ctors_id,
        runtime_exports,
        tls_id,
        synthetic_global_ids,
        init_memory_id,
        init_flag,
        global_relocs_id,
        data_relocs_id,
        start_id,
        tables,
        table_functions,
        passive_elements,
        table64,
        imports,
        function_count,
        patcher,
        output,
        p,
    } = input;
    let opts = patcher.opts;
    let objects = patcher.objects;
    let type_maps = patcher.type_maps;
    let values = patcher.values;
    let got = patcher.got;
    let dynamic_got = patcher.dynamic_got;
    let table_ids = patcher.table_ids;
    let resolve = |r| patcher.resolve(r);
    let is_stub = |v| patcher.is_stub(v);
    let mut export_rows = Vec::new();
    if let Some(name) = &opts.export_memory {
        ensure!(!exports.contains_key(name) && !runtime_exports.contains(name), "conflicting export name: {name}");
        export_rows.push((name.clone(), 2, 0));
    }
    // --export-all exports the table wasm-ld defines (not one imported).
    let export_table = opts.export_table || (opts.export_all && !opts.pic() && !opts.import_table);
    if let Some(table) = tables.indirect.filter(|_| export_table) {
        ensure!(
            opts.export_memory.as_deref() != Some("__indirect_function_table"),
            "conflicting export name: __indirect_function_table"
        );
        if let Some(r) = exports.get("__indirect_function_table") {
            ensure!(
                objects[r.0].symbols[r.1].kind == 5 && values.get(r) == Some(&u64::from(table)),
                "conflicting export name: __indirect_function_table"
            );
        } else {
            export_rows.push(("__indirect_function_table".into(), 1, table));
        }
    }
    let startup_tls_base = opts.startup_tls_base(&synthetic_globals);
    let mut globals = Vec::<(u32, Vec<u8>)>::new();
    for (global, mutable) in synthetic_globals {
        let (mutable, value) = match global {
            SyntheticGlobal::StackPointer => (true, stack_top),
            // Cooperative threading's immutable initial stack pointer, and
            // the main thread's TLS block, or 0 without TLS, as in wasm-ld.
            SyntheticGlobal::InitStackPointer => (false, stack_top),
            // PIC output sets it at startup.
            SyntheticGlobal::InitTlsBase => (true, if tls_size == 0 || opts.pic() { 0 } else { tls_base }),
            SyntheticGlobal::MemoryBase => (mutable, 0),
            SyntheticGlobal::TableBase => (mutable, opts.table_base),
            // Set at startup with shared memory and for PIC TLS.
            SyntheticGlobal::TlsBase => (mutable, if opts.shared_memory() || startup_tls_base { 0 } else { tls_base }),
            SyntheticGlobal::TlsSize => (false, tls_size),
            // As in wasm-ld, a TLS segment sets it even when it is empty.
            SyntheticGlobal::TlsAlign => (false, tls_alignment.map_or(0, |log2| 1u64 << log2)),
        };
        let mut init = Vec::new();
        pointer(&mut init, value, memory64);
        globals.push((u32::from(pointer_type) | (u32::from(mutable) << 8), init));
    }
    for &(oi, gi) in live_globals {
        let chunk = &objects[oi].defined_globals[gi];
        let patched = patcher.patch(oi, chunk, None, None, code_offsets)?;
        let mut init = Vec::new();
        let mut last = 0;
        let relocated: HashSet<_> = objects[oi].relocs(chunk).iter().map(|rel| rel.offset).collect();
        for reference in &objects[oi].global_refs[gi] {
            if relocated.contains(&reference.start) {
                continue;
            }
            init.extend_from_slice(&patched[last..reference.start]);
            if reference.kind == 6 {
                bald_binary_write::write_sleb128(
                    &mut init,
                    i64::from(*type_maps[oi].get(reference.index as usize).context("invalid initializer type index")?),
                );
            } else {
                let si = objects[oi].initializer_symbol(reference)?;
                let target = resolve((oi, si));
                let value = if objects[target.0].symbols[target.1].kind == 0 {
                    patcher.function_value(target).context("missing initializer function")?
                } else {
                    values[&target]
                };
                uint(&mut init, value.try_into()?);
            }
            last = reference.end;
        }
        init.extend_from_slice(&patched[last..]);
        globals.push((bald_wasm_value_types::remap_value(objects[oi].global_types[gi], &type_maps[oi])?, init));
    }
    let mut got_rows: Vec<_> = got.iter().filter(|(r, _)| !dynamic_got.contains_key(r)).collect();
    got_rows.sort_unstable_by_key(|(_, index)| **index);
    for (&r, _) in got_rows {
        let mut value = values[&r];
        if objects[r.0].symbols[r.1].kind == 0 {
            value = if is_stub(value) {
                0
            } else {
                *table_ids.for_symbol(Some(r), value).expect("missing function table index")
            };
        }
        let mut init = Vec::new();
        pointer(&mut init, value, memory64);
        globals.push((
            u32::from(pointer_type)
                | (u32::from(opts.pic() || (opts.shared_memory() && objects[r.0].symbols[r.1].flags & 0x100 != 0))
                    << 8),
            init,
        ));
    }
    // As in wasm-ld, exports follow its symbol table's order, which also
    // numbers the globals that export data addresses.
    let ctors = "__wasm_call_ctors";
    let asked = opts.export_all
        || opts.entry.as_deref() == Some(ctors)
        || (opts.exports.iter().chain(&opts.export_if_defined)).any(|n| n == ctors);
    let ordered_exports = exports.len()
        + export_rows.iter().filter(|(_, kind, _)| *kind != 2).count()
        + runtime_exports.len()
        + usize::from(want_ctors && asked)
        + usize::from(data_relocs_id.is_some())
        + usize::from(opts.export_all && (global_relocs_id.is_some() || init_memory_id.is_some()));
    let mut order = export_order::ExportOrder::new(opts, objects, active, ordered_exports > 1);
    if exports.iter().any(|(name, &(oi, _))| {
        objects[oi].name == "<linker-defined symbols>" && (name.starts_with("__start_") || name.starts_with("__stop_"))
    }) {
        order.section_order(data.iter().map(|&(oi, di)| objects[oi].data_names[di]));
    }
    let symbol_rank = |r: Ref| order.rank(bald_wasm_wrap::wrap::output_name(opts, objects[r.0].symbols[r.1].name));
    let mut exports: Vec<_> = exports.into_iter().collect();
    exports.sort_by_key(|&(_, r)| symbol_rank(r));
    let export_ranks: hashbrown::HashMap<String, _> =
        (exports.iter()).map(|(name, r)| (name.clone(), symbol_rank(*r))).collect();
    let emit_export = |(name, r): (String, Ref),
                       globals: &mut Vec<(u32, Vec<u8>)>,
                       rows: &mut Vec<(String, u8, u32)>|
     -> Result<()> {
        let s = &objects[r.0].symbols[r.1];
        let value = *values.get(&r).context("missing export value")?;
        match s.kind {
            0 => rows.push((name, 0, wrapper_ids.get(&r).copied().unwrap_or(value.try_into()?))),
            1 => {
                let id = global_imports.len() as u32 + globals.len() as u32;
                let mut init = Vec::new();
                // As in wasm-ld, TLS exports are offsets from __tls_base,
                // with or without a per-thread TLS block.
                let value = if s.flags & 0x100 != 0 { value.wrapping_sub(tls_base) } else { value };
                ensure!(memory64 || u32::try_from(value).is_ok(), "export {name} address does not fit wasm32");
                pointer(&mut init, value, memory64);
                globals.push((u32::from(pointer_type), init));
                rows.push((name, 3, id));
            }
            2 => rows.push((name, 3, value.try_into()?)),
            4 => rows.push((name, 4, value.try_into()?)),
            5 => rows.push((name, 1, value.try_into()?)),
            _ => bail!("unsupported export {name}"),
        }
        Ok(())
    };
    if opts.export_all && opts.shared_memory() && init_memory_id.is_some() {
        let flag = "__wasm_init_memory_flag";
        ensure!(
            !export_ranks.contains_key(flag) && opts.export_memory.as_deref() != Some(flag),
            "conflicting export name: {flag}"
        );
        // The flag is made by memory layout before section bounds. Both
        // export order and the globals carrying their addresses follow it.
        let rank = order.rank(flag);
        let before = exports.partition_point(|(name, _)| export_ranks[name] < rank);
        let mut exports = exports.into_iter();
        for export in exports.by_ref().take(before) {
            emit_export(export, &mut globals, &mut export_rows)?;
        }
        let id = global_imports.len() as u32 + globals.len() as u32;
        let mut init = Vec::new();
        pointer(&mut init, init_flag, memory64);
        globals.push((u32::from(pointer_type), init));
        export_rows.push((flag.into(), 3, id));
        for export in exports {
            emit_export(export, &mut globals, &mut export_rows)?;
        }
    } else {
        for export in exports {
            emit_export(export, &mut globals, &mut export_rows)?;
        }
    }
    let synthetic_export = |rows: &mut Vec<(String, u8, u32)>, name: &str, kind, index| -> Result<()> {
        ensure!(
            !export_ranks.contains_key(name) && opts.export_memory.as_deref() != Some(name),
            "conflicting export name: {name}"
        );
        let index = if kind == 0 {
            bald_wasm_options::SyntheticFunction::of(name)
                .and_then(|function| synthetic_wrapper_ids.get(&function))
                .copied()
                .unwrap_or(index)
        } else {
            index
        };
        rows.push((name.into(), kind, index));
        Ok(())
    };
    if let Some(id) = data_relocs_id {
        synthetic_export(&mut export_rows, "__wasm_apply_data_relocs", 0, id)?;
    }
    // wasm-ld's synthetic functions are exported by --export-all.
    if let Some(id) = global_relocs_id.filter(|_| opts.export_all) {
        synthetic_export(&mut export_rows, "__wasm_apply_global_relocs", 0, id)?;
    }
    if let Some(id) = start_id.filter(|_| opts.export_all) {
        synthetic_export(&mut export_rows, "__wasm_start", 0, id)?;
    }
    if let Some(id) = init_memory_id.filter(|_| opts.export_all) {
        synthetic_export(&mut export_rows, "__wasm_init_memory", 0, id)?;
    }
    // As in wasm-ld, output exports its constructors only when asked: as
    // the entry (a shared library's default), or by name. Code calling
    // __wasm_call_ctors (a reactor's _initialize) does not export it.
    if let Some(ctors_id) = ctors_id.filter(|_| want_ctors && asked) {
        ensure!(opts.export_memory.as_deref() != Some(ctors), "conflicting export name: {ctors}");
        if !export_rows.iter().any(|(n, _, _)| n == ctors) {
            export_rows.push(("__wasm_call_ctors".into(), 0, ctors_id));
        }
    }
    for name in runtime_exports {
        let (kind, index) = if name == "__wasm_init_tls" {
            (0, tls_id.context("__wasm_init_tls is exported but not defined")?)
        } else if name == "__indirect_function_table" {
            // As in wasm-ld, only a module with a table can export it.
            let Some(table) = tables.indirect else {
                ensure!(!opts.exports.contains(&name), "symbol exported via --export not found: {name}");
                continue;
            };
            if export_table {
                continue;
            }
            (1, table)
        } else {
            let id = synthetic_global_ids[&SyntheticGlobal::of(&name).expect("a synthetic global's name")];
            // Like wasm-ld, --export-all and --export-dynamic leave out the
            // mutable globals the linker makes (the stack pointer, the
            // shared-memory TLS base) unless the inputs allow mutable globals.
            if globals[id as usize].0 & 0x100 != 0
                && !features.contains("mutable-globals")
                && !(opts.exports.iter().chain(&opts.export_if_defined)).any(|n| n == &name)
            {
                continue;
            }
            (3, global_imports.len() as u32 + id)
        };
        let index = if kind == 0 {
            bald_wasm_options::SyntheticFunction::of(&name)
                .and_then(|function| synthetic_wrapper_ids.get(&function))
                .copied()
                .unwrap_or(index)
        } else {
            index
        };
        export_rows.push((name, kind, index));
    }
    // As in wasm-ld, a mutable global crosses the module boundary only
    // with the mutable-globals feature. GOT entries are the loader's ABI.
    if opts.check_features && !features.contains("mutable-globals") {
        for import in global_imports {
            ensure!(
                import.ty & 0x100 == 0 || bald_wasm_object::object::GotModule::of(import.module).is_some(),
                "mutable global imported but 'mutable-globals' feature not present in inputs: `{}`. \
                 Use --no-check-features to suppress.",
                import.name
            );
        }
        for (n, _, index) in export_rows.iter().filter(|(_, kind, _)| *kind == 3) {
            let index = *index as usize;
            let ty = match global_imports.get(index) {
                Some(import) => import.ty,
                None => globals[index - global_imports.len()].0,
            };
            ensure!(
                ty & 0x100 == 0,
                "mutable global exported but 'mutable-globals' feature not present in inputs: `{n}`. \
                 Use --no-check-features to suppress."
            );
        }
    }
    let output_global_count = global_imports.len() + globals.len();
    if !globals.is_empty() {
        p.clear();
        uint(p, globals.len() as u32);
        for (ty, init) in globals {
            bald_wasm_value_types::write_global(p, ty);
            p.extend(init);
        }
        section(output, 6, p);
    }
    let export_rank = |(name, kind, _): &(String, u8, u32)| {
        if *kind == 2 { (0, 0, 0) } else { export_ranks.get(name).copied().unwrap_or_else(|| order.rank(name)) }
    };
    if wrapper_ids.is_empty() && synthetic_wrapper_ids.is_empty() {
        export_rows.sort_by_key(export_rank);
    } else {
        export_rows.sort_by_key(|row| {
            let wrapped = row.1 == 0
                && (wrapper_ids.values().any(|id| *id == row.2)
                    || synthetic_wrapper_ids.values().any(|id| *id == row.2));
            (wrapped, export_rank(row))
        });
    }
    // Explicit exports and the entry retain unused ABI definitions. Automatic
    // export-all/dynamic rows publish their values without making them used.
    let abi_exports = if opts.emit_relocs {
        export_rows
            .iter()
            .filter(|(name, _, _)| {
                name.starts_with("__")
                    && (opts.entry.as_ref() == Some(name)
                        || opts.exports.iter().chain(&opts.export_if_defined).any(|requested| requested == name))
            })
            .fold(0, |mask, (name, _, _)| {
                mask | bald_wasm_options::AbiSymbol::of(name, opts).map_or(0, |abi| abi.bit())
            })
    } else {
        0
    };
    // As in wasm-ld, a module that exports nothing has no export section.
    if !export_rows.is_empty() {
        p.clear();
        uint(p, export_rows.len() as u32);
        for (n, k, i) in export_rows {
            name(p, &n);
            p.push(k);
            uint(p, i);
        }
        section(output, 7, p);
    }
    // The start function runs whichever of them exist.
    let start = start_id.or(init_memory_id).or(global_relocs_id);
    if let Some(start) = start {
        p.clear();
        uint(p, start);
        section(output, 8, p);
    }
    let declare_functions = objects.iter().enumerate().any(|(i, o)| active[i] && o.declares_functions());
    if !table_functions.is_empty() || declare_functions || !passive_elements.is_empty() {
        p.clear();
        uint(p, passive_elements.len() as u32 + u32::from(!table_functions.is_empty()) + u32::from(declare_functions));
        for &(oi, _, element) in passive_elements {
            element.write(p, &type_maps[oi], |si| {
                Ok(u32::try_from(
                    patcher
                        .function_value(resolve((oi, si as usize)))
                        .context("passive element references a discarded symbol")?,
                )?)
            })?;
        }
        if !table_functions.is_empty() {
            let index = tables.indirect.unwrap();
            uint(p, if index == 0 { 0 } else { 2 });
            if index != 0 {
                uint(p, index);
            }
            if opts.pic() {
                p.push(0x23);
                let table_base32 = global_imports.iter().position(|i| i.name == "__table_base32");
                uint(
                    p,
                    if memory64 && !table64 {
                        table_base32.context("wasm64 table32 PIC element segment requires __table_base32")? as u32
                    } else {
                        global_imports
                            .iter()
                            .position(|i| i.module == "env" && i.name == "__table_base")
                            .context("PIC element segment requires __table_base")? as u32
                    },
                );
                p.push(0x0b);
            } else {
                pointer(p, opts.table_base, table64);
            }
            if index != 0 {
                p.push(0);
            }
            uint(p, table_functions.len() as u32);
            for f in table_functions {
                uint(p, f.try_into()?);
            }
        }
        if declare_functions {
            uint(p, 3); // declarative function segment, no runtime table
            p.push(0);
            uint(p, imports.len() as u32 + function_count);
            for i in 0..imports.len() as u32 + function_count {
                uint(p, i);
            }
        }
        section(output, 9, p);
    }
    Ok((output_global_count, abi_exports))
}
