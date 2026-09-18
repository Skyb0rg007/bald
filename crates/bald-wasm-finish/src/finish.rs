use crate::Options;
use anyhow::Result;
use bald_ragged_table::RaggedTable;
use hashbrown::HashSet;
use std::collections::BTreeMap;

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
pub use crate::definitions::Definitions;

use bald_wasm_output::output::Linked;
pub struct Finish<'ctx, 'a> {
    pub active: Vec<bool>,
    pub archive_pool: Option<bald_wasm_inputs::inputs::ArchivePool>,
    pub code_offset: u32,
    pub ctors_id: u32,
    pub data_end: u64,
    pub data_relocs_id: u32,
    pub emit_ctors: bool,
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
    pub segments: Vec<bald_wasm_runtime::runtime::Segment>,
    pub staged: Option<bald_wasm_output::output::Staged>,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_global_ids: hashbrown::HashMap<String, u32>,
    pub tables: bald_wasm_tables::tables::Tables<'a>,
    pub timer: &'ctx mut bald_timing::Timer,
    pub tls_id: u32,
    pub values: bald_wasm_values::values::SymbolValues,
    pub weak_functions: Vec<((usize, usize), u32)>,
    pub weak_start: u32,
    pub wrapper_ids: hashbrown::HashMap<(usize, usize), u32>,
}

pub fn finish(input: Finish<'_, '_>) -> Result<Linked> {
    let Finish {
        active,
        archive_pool,
        code_offset,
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
        mut output,
        output_data_count,
        output_global_count,
        output_segments,
        passive_data,
        segments: _,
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
    } = input;
    let mut validation = None;
    let mut prepared = None;
    if opts.keep_metadata("name") {
        let collect_names = || {
            let mut literal = HashSet::new();
            let mut names = vec![None; imports.len() + function_count as usize];
            for (i, (import, _)) in imports.iter().enumerate() {
                names[i] = Some(std::borrow::Cow::Borrowed(import.name));
            }
            if let Some(pool) = archive_pool.as_deref().filter(|pool| {
                functions.len() >= 4096
                    && pool.current_num_threads() > 1
                    && functions
                        .first()
                        .zip(functions.last())
                        .is_some_and(|(a, b)| a.0 != b.0)
            }) {
                literal.extend(
                    crate::function_names::collect(
                        &mut names,
                        imports.len(),
                        objects,
                        &function_ids,
                        &functions,
                        opts.demangle,
                        pool,
                    )
                    .into_iter()
                    .map(|index| (1, index)),
                );
            } else {
                // Visit each symbol once. The first alias supplies the fallback name;
                // explicit debug names below still override it.
                for (oi, object) in objects.iter().enumerate() {
                    for symbol in object.symbols.iter().filter(|symbol| symbol.kind == 0) {
                        if let Some(index) = (symbol.index as usize)
                            .checked_sub(object.imports.len())
                            .and_then(|ci| function_ids[oi].get(ci))
                            .copied()
                            .flatten()
                        {
                            names[index as usize].get_or_insert_with(|| symbol.name.into());
                        }
                    }
                }
                for &(oi, ci) in &functions {
                    let index = function_ids[oi][ci].expect("missing function index");
                    if let Some(debug) = objects[oi]
                        .debug_names
                        .get(&(1, (ci + objects[oi].imports.len()) as u32))
                    {
                        names[index as usize] = Some((*debug).into());
                        if opts.demangle {
                            literal.insert((1, index));
                        }
                    }
                }
            }
            for (index, (r, _)) in weak_functions.iter().enumerate() {
                names[weak_start as usize + index] = Some(objects[r.0].symbols[r.1].name.into());
            }
            if opts.shared_memory {
                names[tls_id as usize] = Some("__wasm_init_tls".into());
            }
            if emit_memory_init {
                names[init_memory_id as usize] = Some("__wasm_init_memory".into());
            }
            if opts.pic() {
                names[data_relocs_id as usize] = Some("__wasm_apply_data_relocs".into());
            }
            if emit_global_relocs {
                names[global_relocs_id as usize] = Some("__wasm_apply_global_relocs".into());
            }
            if emit_ctors {
                names[ctors_id as usize] = Some("__wasm_call_ctors".into());
            }
            for (&r, &index) in &wrapper_ids {
                names[index as usize] =
                    Some(format!("{}.command_export", objects[r.0].symbols[r.1].name).into());
            }
            let mut global_names = vec![None; output_global_count];
            for (i, g) in global_imports.iter().enumerate() {
                global_names[i] = Some(g.name.into());
            }
            for (name, &index) in &synthetic_global_ids {
                global_names[global_imports.len() + index as usize] = Some(name.as_str().into());
            }
            let mut table_names = vec![None; tables.imports.len() + tables.definitions.len()];
            for (i, (t, _)) in tables.imports.iter().enumerate() {
                table_names[i] = Some(t.name.into());
            }
            if let Some(index) = tables.indirect {
                table_names[index as usize] = Some(crate::tables::INDIRECT.into());
            }
            for &r in &symbols {
                let sym = &objects[r.0].symbols[r.1];
                if sym.kind == 2 {
                    global_names[values[&r] as usize].get_or_insert_with(|| sym.name.into());
                }
                if sym.kind == 2
                    && let Some(debug) = objects[r.0].debug_names.get(&(7, sym.index))
                {
                    global_names[values[&r] as usize] = Some((*debug).into());
                    if opts.demangle {
                        literal.insert((7, values[&r] as u32));
                    }
                }
                if sym.kind == 5 {
                    table_names[values[&r] as usize].get_or_insert_with(|| sym.name.into());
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
                if data_end != 0 {
                    data_names[passive_data.len()] = Some(".data".into());
                }
            } else {
                for segment in &output_segments {
                    if let Some(index) = segment.runtime.index {
                        data_names[index as usize] = Some(segment.name.as_str().into());
                    }
                }
            }
            let maps = [
                (1, names),
                (5, table_names),
                (7, global_names),
                (9, data_names),
            ];
            (maps, literal)
        };
        if let Some(pool) = archive_pool.as_deref().filter(|pool| {
            staged.is_none() && code_offset >= 256 * 1024 && pool.current_num_threads() > 2
        }) {
            // Types and code are immutable now. Include name collection, not
            // just rendering, in the work overlapped with body validation.
            let (checked, tail) = pool.join(
                || {
                    if code_offset >= 2 * 1024 * 1024 {
                        let (checked, file) = pool.join(
                            || crate::validate::with_pool(&output, pool),
                            || crate::output::Prepared::new(&opts.output, &output),
                        );
                        // Delay I/O errors until normal publication, after all
                        // validation and fatal-warning checks have completed.
                        prepared = Some(file);
                        checked
                    } else {
                        crate::validate::with_pool(&output, pool)
                    }
                },
                || {
                    let (maps, literal) = collect_names();
                    let mut tail = Vec::new();
                    crate::metadata::names(&mut tail, opts, &maps, &literal, Some(pool));
                    tail
                },
            );
            validation = Some((output.len(), checked));
            output.extend(tail);
        } else {
            let (maps, literal) = collect_names();
            let mut mangled_bytes = 0usize;
            let overlap = staged.is_none()
                && opts.demangle
                && output.len() >= 128 * 1024
                && maps
                    .iter()
                    .filter(|(kind, _)| matches!(kind, 1 | 7))
                    .any(|(kind, names)| {
                        names.iter().enumerate().any(|(index, symbol)| {
                            let Some(symbol) = symbol else { return false };
                            if symbol.starts_with("_Z") && !literal.contains(&(*kind, index as u32))
                            {
                                mangled_bytes = mangled_bytes.saturating_add(symbol.len());
                            }
                            mangled_bytes >= 64 * 1024
                        })
                    });
            if let Some(pool) = archive_pool
                .as_deref()
                .filter(|pool| overlap && pool.current_num_threads() >= 2)
            {
                // Only custom metadata is appended from this point. Validate the
                // immutable core while the same bounded pool renders its names.
                let (checked, tail) = pool.join(
                    || crate::validate::with_pool(&output, pool),
                    || {
                        let mut tail = Vec::new();
                        crate::metadata::names(&mut tail, opts, &maps, &literal, Some(pool));
                        tail
                    },
                );
                validation = Some((output.len(), checked));
                output.extend(tail);
            } else {
                crate::metadata::names(&mut output, opts, &maps, &literal, archive_pool.as_deref());
            }
        }
    }
    timer.phase(if validation.is_some() {
        "wasm-names-and-validation"
    } else {
        "wasm-names"
    });
    crate::metadata::append(&mut output, objects, &active, features, opts);
    if validation.is_none()
        && code_offset >= 64 * 1024
        && let Some(pool) = archive_pool
            .as_deref()
            .filter(|pool| pool.current_num_threads() > 1)
    {
        // Reuse workers already started by input or archive processing. The
        // validator still checks its job sizes before distributing bodies.
        // Keep the immutable output on its existing pool for substantial-code
        // validation. Return any error through the normal publication path.
        validation = Some((output.len(), crate::validate::with_pool(&output, pool)));
        timer.phase("wasm-core-validation");
    }
    if opts.print_map || opts.map.is_some() {
        let segment_index = crate::segments::AddressIndex::new(&output_segments);
        let rows = symbols
            .iter()
            .map(|&r| {
                let s = &objects[r.0].symbols[r.1];
                let value = values[&r];
                let location = if s.kind == 0 {
                    crate::reports::Location::Function(value as u32)
                } else if s.kind == 1 {
                    let segment = segment_index.containing(value).map(|i| &output_segments[i]);
                    let (index, offset) = if opts.pic() && !opts.shared_memory {
                        ((data_end != 0).then_some(0), value)
                    } else {
                        (
                            segment.and_then(|o| o.runtime.index),
                            segment.map_or(0, |o| value - o.runtime.address),
                        )
                    };
                    crate::reports::Location::Data {
                        segment: index,
                        offset,
                        address: value,
                    }
                } else {
                    crate::reports::Location::Index(value)
                };
                crate::reports::MapSymbol {
                    location,
                    size: s.size,
                    name: s.name.to_owned(),
                    source: objects[r.0].name.clone(),
                }
            })
            .collect();
        crate::reports::map(opts, &output, imports.len() as u32, rows)?;
    }
    Ok(Linked {
        bytes: output,
        validation,
        staged,
        prepared,
    })
}
