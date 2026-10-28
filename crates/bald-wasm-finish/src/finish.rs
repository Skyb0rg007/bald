use crate::Options;
use anyhow::Result;
use bald_ragged_table::RaggedTable;
use bald_wasm_output::output::Linked;
use hashbrown::HashSet;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub struct Finish<'ctx, 'a> {
    pub active: Vec<bool>,
    pub archive_pool: Option<bald_wasm_inputs::inputs::ArchivePool>,
    pub ctors_id: u32,
    pub data_end: u64,
    pub data_relocs_id: u32,
    pub emit_ctors: bool,
    pub emit_data_relocs: bool,
    pub emit_global_relocs: bool,
    pub emit_memory_init: bool,
    pub features: BTreeMap<String, u8>,
    pub function_count: u32,
    pub function_ids: RaggedTable<Option<u32>>,
    pub functions: Vec<(usize, usize)>,
    pub global_imports: Vec<bald_wasm_object::object::Import<'a>>,
    pub global_relocs_id: u32,
    pub got: BTreeMap<(usize, usize), u32>,
    pub imports: Vec<(bald_wasm_object::object::Import<'a>, u32)>,
    pub init_memory_id: u32,
    pub objects: &'ctx Vec<bald_wasm_object::object::Object<'a>>,
    pub opts: &'ctx Options,
    pub output: Vec<u8>,
    pub output_data_count: u32,
    pub output_global_count: usize,
    pub output_segments: Vec<bald_wasm_segments::segments::Output<'a>>,
    pub passive_data: Vec<(usize, usize)>,
    pub staged: Option<bald_wasm_output::output::Staged>,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_global_ids: hashbrown::HashMap<String, u32>,
    pub timer: &'ctx mut bald_timing::Timer,
    pub tls_id: Option<u32>,
    pub tls_base: u64,
    pub values: bald_wasm_values::values::SymbolValues,
    pub weak_functions: Vec<bald_wasm_object::object::Stub>,
    pub weak_start: u32,
    pub synthetic_wrapper_ids: hashbrown::HashMap<&'static str, u32>,
    pub wrapper_ids: hashbrown::HashMap<(usize, usize), u32>,
}

pub fn finish(input: Finish<'_, '_>) -> Result<Linked> {
    let Finish {
        active,
        archive_pool,
        ctors_id,
        data_end,
        data_relocs_id,
        emit_ctors,
        emit_data_relocs,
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
        mut output,
        output_data_count,
        output_global_count,
        output_segments,
        passive_data,
        staged,
        symbols,
        synthetic_global_ids,
        timer,
        tls_id,
        tls_base,
        values,
        weak_functions,
        weak_start,
        wrapper_ids,
        synthetic_wrapper_ids,
    } = input;
    if !opts.relocatable && !opts.trace_symbols.is_empty() {
        for name in [
            Some("__wasm_call_ctors"),
            (!opts.pic()).then(|| opts.stack_pointer_name()),
        ]
        .into_iter()
        .flatten()
        {
            if opts.trace_symbols.contains(name) {
                opts.trace_line(format!("<internal>: definition of {name}"));
            }
        }
    }
    if opts.keep_metadata("name") {
        let (maps, literal) = {
            let mut literal = HashSet::new();
            let mut names = vec![None; imports.len() + function_count as usize];
            // Like wasm-ld, an imported function is named after its symbol,
            // not after an explicit import name; the first symbol names an
            // import that several share.
            for r in &symbols {
                let sym = &objects[r.0].symbols[r.1];
                if sym.kind == 0
                    && sym.undefined()
                    && let Some(&index) = values.get(r)
                    && (index as usize) < imports.len()
                {
                    names[index as usize].get_or_insert(Cow::Borrowed(
                        bald_wasm_wrap::wrap::output_name(opts, sym.name),
                    ));
                }
            }
            for (name, (import, _)) in names.iter_mut().zip(&imports) {
                name.get_or_insert(Cow::Borrowed(import.name));
            }
            let literal_functions = if let Some(pool) = archive_pool.as_deref().filter(|pool| {
                functions.len() >= 4096
                    && pool.current_num_threads() > 1
                    && functions
                        .first()
                        .zip(functions.last())
                        .is_some_and(|(a, b)| a.0 != b.0)
            }) {
                crate::function_names::collect(
                    &mut names,
                    imports.len(),
                    objects,
                    &function_ids,
                    &functions,
                    opts.demangle,
                    pool,
                )
            } else {
                crate::function_names::collect_serial(
                    &mut names,
                    objects,
                    &function_ids,
                    &functions,
                    opts.demangle,
                )
            };
            literal.extend(literal_functions.into_iter().map(|index| (1, index)));
            // --wrap gives the original definition the wrapper's symbol name
            // and a `__real_` alias; wasm-ld still names that body after the
            // wrapped symbol.
            if !opts.wrap.is_empty() {
                for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                    for s in &object.symbols {
                        if s.kind == 0
                            && !s.undefined()
                            && let Some(name) = s
                                .name
                                .strip_prefix("__real_")
                                .filter(|name| opts.wrap.contains(*name))
                            && let Some(index) = (s.index as usize)
                                .checked_sub(object.imports.len())
                                .and_then(|ci| function_ids[oi].get(ci).copied().flatten())
                            && !literal.contains(&(1, index))
                        {
                            names[index as usize] = Some(Cow::Borrowed(name));
                        }
                    }
                }
            }
            // wasm-ld shows the `main` that takes arguments as `main`, even
            // without --demangle.
            for name in names.iter_mut().flatten() {
                if name == crate::metadata::MAIN_ARGC_ARGV {
                    *name = Cow::Borrowed("main");
                }
            }
            // wasm-ld names the stub of an ignored strong reference
            // undefined_stub, not after the symbol (it shares one per
            // signature).
            for (index, stub) in weak_functions.iter().enumerate() {
                let symbol = &objects[stub.symbol.0].symbols[stub.symbol.1];
                names[weak_start as usize + index] = Some(if stub.weak {
                    format!("undefined_weak:{}", symbol.name).into()
                } else {
                    Cow::Borrowed("undefined_stub")
                });
            }
            if let Some(tls_id) = tls_id {
                names[tls_id as usize] = Some("__wasm_init_tls".into());
            }
            if emit_memory_init {
                names[init_memory_id as usize] = Some("__wasm_init_memory".into());
            }
            if emit_data_relocs {
                names[data_relocs_id as usize] = Some("__wasm_apply_data_relocs".into());
            }
            if emit_global_relocs {
                names[global_relocs_id as usize] = Some("__wasm_apply_global_relocs".into());
                if emit_memory_init {
                    names[global_relocs_id as usize + 1] = Some("__wasm_start".into());
                }
            }
            if emit_ctors {
                names[ctors_id as usize] = Some("__wasm_call_ctors".into());
            }
            for (&r, &index) in &wrapper_ids {
                names[index as usize] =
                    Some(format!("{}.command_export", objects[r.0].symbols[r.1].name).into());
            }
            for (name, &index) in &synthetic_wrapper_ids {
                names[index as usize] = Some(format!("{name}.command_export").into());
            }
            let mut global_names = vec![None; output_global_count];
            for (i, g) in global_imports.iter().enumerate() {
                global_names[i] = Some(g.name.into());
            }
            for (name, &index) in &synthetic_global_ids {
                global_names[global_imports.len() + index as usize] = Some(name.as_str().into());
            }
            for &r in &symbols {
                let sym = &objects[r.0].symbols[r.1];
                if sym.kind == 2 {
                    let slot = &mut global_names[values[&r] as usize];
                    if let Some(debug) = objects[r.0].debug_names.get(&(7, sym.index)) {
                        *slot = Some((*debug).into());
                        if opts.demangle {
                            literal.insert((7, values[&r] as u32));
                        }
                    } else {
                        *slot = Some(sym.name.into());
                    }
                }
            }
            for (&r, &index) in &got {
                let sym = &objects[r.0].symbols[r.1];
                global_names[index as usize].get_or_insert_with(|| {
                    format!(
                        "GOT.{}.internal.{}",
                        if sym.kind == 0 { "func" } else { "data" },
                        crate::metadata::display_name(sym.name, opts.demangle)
                    )
                    .into()
                });
            }
            let mut data_names = vec![None; output_data_count as usize];
            for (index, &(oi, di)) in passive_data.iter().enumerate() {
                data_names[index] = Some(objects[oi].data_names[di].into());
            }
            if opts.pic() && !opts.shared_memory {
                // Cooperative threading's TLS templates follow the combined
                // data, which is there when anything else is stored.
                let templates = opts.cooperative_threading;
                let combined = if templates || opts.pie {
                    (output_segments.iter()).any(|s| s.runtime.index.is_some() && !s.runtime.tls)
                } else {
                    data_end != 0
                };
                if combined {
                    data_names[passive_data.len()] = Some(".data".into());
                }
                for segment in output_segments
                    .iter()
                    .filter(|s| templates && s.runtime.tls)
                {
                    if let Some(index) = segment.runtime.index {
                        data_names[index as usize] = Some(segment.name.as_str().into());
                    }
                }
            } else {
                for segment in &output_segments {
                    if let Some(index) = segment.runtime.index {
                        data_names[index as usize] = Some(segment.name.as_str().into());
                    }
                }
            }
            // wasm-ld names no tables.
            let maps = [(1, names), (7, global_names), (9, data_names)];
            (maps, literal)
        };
        crate::metadata::names(&mut output, opts, &maps, &literal, archive_pool.as_deref());
    }
    timer.phase("wasm-names");
    crate::metadata::append(&mut output, objects, &active, features, opts);
    if opts.print_map || opts.map.is_some() {
        let segment_index = crate::segments::AddressIndex::new(&output_segments);
        let mut rows: Vec<_> = objects
            .iter()
            .enumerate()
            .filter(|(oi, _)| active[*oi])
            .flat_map(|(oi, object)| (0..object.symbols.len()).map(move |si| (oi, si)))
            .filter_map(|r| {
                let s = &objects[r.0].symbols[r.1];
                // Undefined data has no input storage, including weak zero
                // values. Only its defining object's map row owns storage.
                if !matches!(s.kind, 0..=2)
                    || (s.kind == 1 && s.undefined())
                    || objects[r.0].name.starts_with("<linker-")
                {
                    return None;
                }
                let value = values.get(&r).copied().or_else(|| {
                    (s.kind == 0 && !s.undefined())
                        .then(|| {
                            (s.index as usize)
                                .checked_sub(objects[r.0].imports.len())
                                .and_then(|ci| function_ids[r.0].get(ci).copied().flatten())
                                .map(u64::from)
                        })
                        .flatten()
                })?;
                if s.kind == 0
                    && s.undefined()
                    && value >= u64::from(weak_start)
                    && value < u64::from(weak_start) + weak_functions.len() as u64
                {
                    return None;
                }
                let location = if s.kind == 0 {
                    crate::reports::Location::Function(value as u32)
                } else if s.kind == 1 {
                    let segment = segment_index.containing(value).map(|i| &output_segments[i]);
                    let template =
                        segment.is_some_and(|o| opts.cooperative_threading && o.runtime.tls);
                    let (index, offset) = if opts.pic() && !opts.shared_memory && !template {
                        (
                            segment
                                .filter(|s| s.runtime.index.is_some())
                                .map(|_| passive_data.len() as u32),
                            value,
                        )
                    } else {
                        (
                            segment.and_then(|o| o.runtime.index),
                            segment.map_or(0, |o| value - o.runtime.address),
                        )
                    };
                    crate::reports::Location::Data {
                        segment: index,
                        offset,
                        address: if s.flags & 0x100 != 0 {
                            value.wrapping_sub(tls_base)
                        } else {
                            value
                        },
                    }
                } else {
                    crate::reports::Location::Index(value)
                };
                let mut row = crate::reports::MapSymbol::new(&objects[r.0], r.1, location, || {
                    segment_index
                        .containing(value)
                        .map_or(".bss", |i| output_segments[i].name.as_str())
                });
                if let Some(name) = row.name.strip_prefix("signature_mismatch:") {
                    row.source = "<internal>".into();
                    row.input = name.to_owned();
                    row.name = name.to_owned();
                }
                Some(row)
            })
            .collect();
        let mut internal = |name: String, index| {
            rows.push(crate::reports::MapSymbol::internal(
                name,
                crate::reports::Location::Function(index),
            ))
        };
        for (emit, name, index) in [
            (emit_ctors, "__wasm_call_ctors", ctors_id),
            (emit_memory_init, "__wasm_init_memory", init_memory_id),
            (emit_data_relocs, "__wasm_apply_data_relocs", data_relocs_id),
            (
                emit_global_relocs,
                "__wasm_apply_global_relocs",
                global_relocs_id,
            ),
            (
                emit_global_relocs && emit_memory_init,
                "__wasm_start",
                global_relocs_id + 1,
            ),
        ] {
            if emit {
                internal(name.into(), index);
            }
        }
        if let Some(index) = tls_id {
            internal("__wasm_init_tls".into(), index);
        }
        for (i, stub) in weak_functions.iter().enumerate() {
            let name = if stub.weak {
                objects[stub.symbol.0].symbols[stub.symbol.1]
                    .name
                    .to_owned()
            } else {
                "undefined_stub".into()
            };
            internal(name, weak_start + i as u32);
        }
        for (&r, &index) in &wrapper_ids {
            internal(
                format!("{}.command_export", objects[r.0].symbols[r.1].name),
                index,
            );
        }
        for (name, &index) in &synthetic_wrapper_ids {
            internal(format!("{name}.command_export"), index);
        }
        for (name, &index) in &synthetic_global_ids {
            rows.push(crate::reports::MapSymbol::internal(
                name.clone(),
                crate::reports::Location::Index(global_imports.len() as u64 + u64::from(index)),
            ));
        }
        crate::reports::map(opts, &output, imports.len() as u32, rows)?;
    }
    Ok(Linked {
        bytes: output,
        staged,
        placed: None,
    })
}
