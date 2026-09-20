use crate::reachable::Reachable;
use crate::{Options, object::*};
use anyhow::{Context, Result, bail, ensure};
use bald_wasm_binary::binary::{blob, name, section, uint};
use hashbrown::HashMap;
use std::collections::{BTreeMap, BTreeSet};

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
use crate::definitions::Definitions;

use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_resolution::link::resolve;
use bald_wasm_select::select::add_export;
use bald_wasm_select::select::function_signature_is;
use bald_wasm_select::select::recover_signature_mismatches;
pub struct LiveInputs<'ctx, 'a> {
    pub active: Vec<bool>,
    pub archive_pool: Option<ArchivePool>,
    pub definition_stubs: hashbrown::HashSet<(usize, usize)>,
    pub defs: Definitions<'a>,
    pub diagnostics: &'ctx bald_args_diagnostics::Diagnostics,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub opts: &'ctx Options,
    pub roots: Vec<String>,
    pub storage: &'a bald_input_storage::LinkStorage,
    pub suppressed_exports: hashbrown::HashSet<String>,
    pub timer: &'ctx mut bald_timing::Timer,
}
pub struct Live<'a> {
    pub linker_names: BTreeSet<String>,
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub constructors: Vec<(u32, (usize, usize))>,
    pub defs: Definitions<'a>,
    pub dtors: Option<(usize, usize)>,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub live_code: bald_wasm_values::reachable::Reachable,
    pub live_data: bald_wasm_values::reachable::Reachable,
    pub live_globals: BTreeSet<(usize, usize)>,
    pub live_symbols: bald_wasm_values::reachable::Reachable,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub memory64: bool,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub pointer_type: u8,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub runtime_exports: BTreeSet<String>,
    pub section_bounds: hashbrown::HashMap<String, &'a str>,
    pub signature_stubs: hashbrown::HashSet<(usize, usize)>,
    pub synthetic_object: usize,
    pub table64: bool,
    pub tls_type: u32,
    pub type_maps: Vec<Vec<u32>>,
    pub types: bald_wasm_types::types::Types,
    pub void_type: u32,
    pub want_ctors: bool,
}

pub fn run<'ctx, 'a>(input: LiveInputs<'ctx, 'a>) -> Result<Live<'a>> {
    let LiveInputs {
        mut active,
        archive_pool,
        definition_stubs,
        mut defs,
        diagnostics,
        libraries,
        mut objects,
        opts,
        roots,
        storage,
        suppressed_exports,
        timer,
    } = input;
    let memory64 = opts.memory64.unwrap_or_else(|| {
        objects
            .iter()
            .enumerate()
            .any(|(i, o)| active[i] && o.memory64)
            || (!active.iter().any(|a| *a) && libraries.iter().any(|lib| lib.memory64))
    });
    for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        ensure!(
            object.memory64 == memory64,
            "memory width mismatch in {}",
            object.name
        );
    }
    // Data-only and hand-written LLVM objects may retain a table32
    // placeholder even when the compiled code uses table64. A wide table is
    // required if any input requests it; final instruction validation checks
    // that live code agrees with the selected table type.
    let table64 = objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .any(|(_, object)| {
            object
                .tables
                .iter()
                .any(|table| table.name == bald_wasm_types::table_type::INDIRECT && table.ty == 4)
        });
    for library in &libraries {
        ensure!(
            library.memory64 == memory64,
            "memory width mismatch in shared library {}",
            library.name
        );
    }
    let pointer_type = if memory64 { 0x7e } else { 0x7f };
    let address_limit = if memory64 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    let mut linker_names: BTreeSet<String> = [
        "__heap_base",
        "__heap_end",
        "__data_end",
        "__global_base",
        "__stack_low",
        "__stack_high",
        "__dso_handle",
        "__wasm_first_page_end",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if opts.pic() {
        for name in [
            "__heap_base",
            "__heap_end",
            "__stack_low",
            "__stack_high",
            "__wasm_first_page_end",
        ] {
            linker_names.remove(name);
        }
    }
    let mut section_bounds = HashMap::new();
    for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for section in &object.data_names {
            if !section.is_empty()
                && section
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                && !section.as_bytes()[0].is_ascii_digit()
            {
                for prefix in ["__start_", "__stop_"] {
                    let symbol = format!("{prefix}{section}");
                    linker_names.insert(symbol.clone());
                    section_bounds.insert(symbol, *section);
                }
            }
        }
    }
    linker_names.retain(|name| !defs.contains_key(name.as_str()));
    let synthetic_object = objects.len();
    if !linker_names.is_empty() {
        let mut symbols = Vec::new();
        uint(&mut symbols, linker_names.len() as u32);
        for name_ in &linker_names {
            symbols.push(1);
            uint(&mut symbols, 0x204);
            name(&mut symbols, name_);
            uint(&mut symbols, 0);
            uint(&mut symbols, 0);
            uint(&mut symbols, 0);
        }
        let mut metadata = Vec::new();
        name(&mut metadata, "linking");
        uint(&mut metadata, 2);
        metadata.push(8);
        blob(&mut metadata, &symbols);
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        section(&mut bytes, 0, &metadata);
        objects.push(crate::reports::parse(
            opts,
            "<linker-defined symbols>".into(),
            storage.retain(bytes),
        )?);
        active.push(true);
        for (si, symbol) in objects[synthetic_object].symbols.iter().enumerate() {
            defs.insert(symbol.name, (synthetic_object, si));
        }
    }
    let mut resolution_cache = crate::values::ResolutionCache::new(
        objects
            .iter()
            .enumerate()
            .map(|(i, o)| if active[i] { o.symbols.len() } else { 0 }),
    );
    // Selection already proves that each winning definition resolves to
    // itself. Reuse that proof instead of hashing its spelling again. Wrapped
    // aliases may retain a key that differs from the target's current name.
    for (&name, &r) in defs.iter() {
        let symbol = &objects[r.0].symbols[r.1];
        if opts.wrap.is_empty() || symbol.local() || symbol.name == name {
            resolution_cache.set(r, r);
        }
    }
    let resolved_aliases = archive_pool
        .as_deref()
        .filter(|pool| {
            pool.current_num_threads() > 1
                && objects.iter().map(|o| o.symbols.len()).sum::<usize>() >= 16 * 1024
        })
        .map(|pool| resolution_cache.prefill(pool, |r| resolve(&objects, &defs, r)));
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.local() && matches!(s.kind, 2 | 4 | 5))
        {
            let target = resolution_cache.resolve((i, si), || resolve(&objects, &defs, (i, si)));
            let other = &objects[target.0].symbols[target.1];
            ensure!(s.kind == other.kind, "symbol kind mismatch for {}", s.name);
            if s.kind == 5 {
                ensure!(
                    o.table_types[s.index as usize].compatible(
                        &objects[target.0].table_types[other.index as usize],
                        s.name,
                        &o.type_info,
                        &objects[target.0].type_info
                    ),
                    "table type mismatch for {}",
                    s.name
                );
            }
            if s.kind == 4 {
                let ty = |object: &Object, index: usize| {
                    if index < object.tag_imports.len() {
                        object.tag_imports[index].ty
                    } else {
                        object.tags[index - object.tag_imports.len()]
                    }
                };
                ensure!(
                    o.type_info.equivalent(
                        ty(o, s.index as usize),
                        &objects[target.0].type_info,
                        ty(&objects[target.0], other.index as usize)
                    ),
                    "tag type mismatch for {}",
                    s.name
                );
            }
            if s.kind == 2 {
                let ty = |object: &Object, index: usize| {
                    if index < object.globals.len() {
                        object.globals[index].ty
                    } else {
                        object.global_types[index - object.globals.len()]
                    }
                };
                ensure!(
                    crate::types::same_value(
                        ty(o, s.index as usize),
                        &o.type_info,
                        ty(&objects[target.0], other.index as usize),
                        &objects[target.0].type_info
                    ),
                    "global type mismatch for {}",
                    s.name
                );
            }
        }
    }
    let mut signature_stubs = recover_signature_mismatches(
        &mut objects,
        &active,
        &defs,
        diagnostics,
        storage,
        Some(&resolution_cache),
        resolved_aliases.as_deref(),
    )?;
    drop(resolved_aliases);
    signature_stubs.extend(definition_stubs);
    let runtime_names = ["__wasm_init_tls", "__tls_base", "__tls_size", "__tls_align"];
    let mut runtime_exports = BTreeSet::new();
    let mut exports: BTreeMap<String, Ref> = BTreeMap::new();
    let mut want_ctors = opts.pic();
    for name in roots {
        if opts.pic() && name == "__wasm_apply_data_relocs" && !defs.contains_key(name.as_str()) {
            continue;
        }
        if opts.shared_memory
            && runtime_names.contains(&name.as_str())
            && !defs.contains_key(name.as_str())
        {
            runtime_exports.insert(name);
            continue;
        }
        if name == "__wasm_call_ctors" && !defs.contains_key(name.as_str()) {
            want_ctors = true;
            continue;
        }
        exports.insert(
            crate::wrap::export_name(opts, &name),
            *defs
                .get(name.as_str())
                .with_context(|| format!("exported symbol not defined: {name}"))?,
        );
    }
    if opts.shared_memory && opts.export_all {
        runtime_exports.extend(runtime_names.map(str::to_owned));
    }
    for name in opts
        .export_if_defined
        .iter()
        .filter(|name| !suppressed_exports.contains(*name))
    {
        if name == "__wasm_call_ctors" && !defs.contains_key(name.as_str()) {
            want_ctors = true;
            continue;
        }
        if opts.shared_memory
            && runtime_names.contains(&name.as_str())
            && !defs.contains_key(name.as_str())
        {
            runtime_exports.insert(name.clone());
            continue;
        }
        if let Some(&r) = defs.get(name.as_str()) {
            add_export(&mut exports, crate::wrap::export_name(opts, name), r)?;
        }
    }
    let mut queue: Vec<Ref> = exports
        .values()
        .copied()
        .chain(
            opts.undefined
                .iter()
                .filter_map(|name| defs.get(name.as_str()).copied()),
        )
        .collect();
    let dtors = defs.get("__wasm_call_dtors").copied();
    if let Some(r) = dtors {
        ensure!(
            function_signature_is(&objects, r, &[])?,
            "destructor dispatcher must have type () -> ()"
        );
        queue.push(r);
    }
    timer.phase("wasm-roots");
    // Archive extraction, LTO, and synthetic object creation are complete: the
    // object/item indices remain stable throughout reachability.
    let resolve = |r| resolution_cache.resolve(r, || crate::link::resolve(&objects, &defs, r));
    // Static output orders functions, symbols and data independently of GC
    // discovery. Keep the ordered representation for PIC diagnostics/GOTs and
    // small links, whose sparse lists are cheaper than scanning all slots.
    let dense_reachability = !opts.pic()
        && objects
            .iter()
            .map(|object| object.symbols.len())
            .sum::<usize>()
            >= 16 * 1024;
    let mut live_code = Reachable::new(
        objects.iter().map(|object| object.code.len()),
        dense_reachability,
    );
    let mut live_data = Reachable::new(
        objects.iter().map(|object| object.data.len()),
        dense_reachability,
    );
    let mut live_globals = BTreeSet::new();
    let mut live_tags = BTreeSet::new();
    let mut constructors = Vec::new();
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o.symbols.iter().enumerate() {
            if s.kind == 3 || o.discarded(s) {
                continue;
            }
            let export = !(opts.pic() && i == synthetic_object && s.name != "__dso_handle")
                && !s.undefined()
                && !s.local()
                && (s.flags & 0x20 != 0
                    || opts.export_all
                    || (opts.export_dynamic && s.flags & 4 == 0));
            // Deliberately honor local NO_STRIP as well as global retention.
            // See the minimized compatibility test and PARITY.md policy note.
            let keep = s.flags & 0x80 != 0 || (!opts.gc && s.kind == 5);
            if !export && !keep {
                continue;
            }
            let r = resolve((i, si));
            if export {
                add_export(
                    &mut exports,
                    crate::wrap::output_name(opts, s.name).into(),
                    r,
                )?;
                queue.push(r);
            }
            if keep {
                queue.push(r);
            }
        }
        // Explicit export indices include imported functions. Preserve the
        // first matching alias, including symbols skipped by the root scan.
        let mut export_symbols = Vec::new();
        if !o.exports.is_empty() {
            export_symbols.resize(o.imports.len() + o.functions.len(), None);
            for (si, symbol) in o.symbols.iter().enumerate().filter(|(_, s)| s.kind == 0) {
                if let Some(slot) = export_symbols.get_mut(symbol.index as usize) {
                    slot.get_or_insert(si);
                }
            }
        }
        for (name, index) in &o.exports {
            let si = export_symbols
                .get(*index as usize)
                .copied()
                .flatten()
                .context("export has no function symbol")?;
            let r = resolve((i, si));
            add_export(&mut exports, crate::wrap::export_name(opts, name), r)?;
            queue.push(r);
        }
        for (_, element) in o.runtime_elements() {
            for value in &element.values {
                for &(_, si) in &value.symbols {
                    queue.push((i, si as usize));
                }
            }
        }
        for &(priority, si) in &o.constructors {
            if o.discarded(&o.symbols[si]) {
                continue;
            }
            let r = resolve((i, si));
            ensure!(
                function_signature_is(&objects, r, &[])?,
                "constructor must have type () -> ()"
            );
            constructors.push((priority, r));
            queue.push(r);
        }
        for (ci, c) in o.code.iter().enumerate() {
            if !opts.gc && !c.discarded {
                live_code.insert((i, ci));
                queue.extend(
                    o.relocs(c)
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index())),
                );
            }
        }
        if !opts.gc {
            for (ti, discarded) in o.discarded_tags.iter().enumerate() {
                if !discarded {
                    live_tags.insert((i, ti));
                }
            }
            for (gi, global) in o.defined_globals.iter().enumerate() {
                if global.discarded {
                    continue;
                }
                live_globals.insert((i, gi));
                for reference in &o.global_refs[gi] {
                    if reference.kind != 6 {
                        queue.push((i, o.initializer_symbol(reference)?));
                    }
                }
                queue.extend(
                    o.relocs(global)
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index())),
                );
            }
        }
        for (di, d) in o.data.iter().enumerate() {
            if (!opts.gc || d.retain) && !d.discarded {
                live_data.insert((i, di));
                queue.extend(
                    o.relocs(d)
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index())),
                );
            }
        }
    }
    let mut live_symbols = Reachable::new(
        objects.iter().map(|object| object.symbols.len()),
        dense_reachability,
    );
    if let Some(pool) = archive_pool
        .as_deref()
        .filter(|pool| opts.gc && dense_reachability && pool.current_num_threads() > 1)
    {
        // Parallel prefill has resolved every selected symbol. Freeze the
        // entries while workers share them, then retain the cache for layout.
        let frozen = resolution_cache.freeze();
        let complete = reachability::mark(
            &objects,
            &active,
            &defs,
            &frozen,
            synthetic_object,
            &section_bounds,
            &queue,
            pool,
            &mut live_symbols,
            &mut live_code,
            &mut live_data,
            &mut live_globals,
            &mut live_tags,
        );
        resolution_cache = frozen.thaw();
        if complete {
            queue.clear();
        }
    }
    // Failed proofs leave the original roots and memberships intact, so the
    // ordered walk still selects the established first diagnostic.
    let resolve = |r| resolution_cache.resolve(r, || crate::link::resolve(&objects, &defs, r));
    while let Some(r) = queue.pop() {
        let r = resolve(r);
        if !live_symbols.insert(r) {
            continue;
        }
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        if s.undefined() {
            continue;
        }
        ensure!(
            !o.discarded(s),
            "reference to discarded COMDAT local symbol {}",
            s.name
        );
        if r.0 == synthetic_object
            && let Some(section) = section_bounds.get(s.name)
        {
            for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                for (di, name) in object.data_names.iter().enumerate() {
                    let chunk = &object.data[di];
                    if name == section && !chunk.discarded && live_data.insert((oi, di)) {
                        queue.extend(
                            object
                                .relocs(chunk)
                                .iter()
                                .filter(|rel| rel.kind != 6)
                                .map(|rel| (oi, rel.index())),
                        );
                    }
                }
            }
        }
        if s.common() || s.absolute() {
            continue;
        }
        let chunk = match s.kind {
            0 => {
                let ci = s.index as usize - o.imports.len();
                if !live_code.insert((r.0, ci)) {
                    continue;
                }
                &o.code[ci]
            }
            1 => {
                let di = s.index as usize;
                if !live_data.insert((r.0, di)) {
                    continue;
                }
                &o.data[di]
            }
            4 => {
                live_tags.insert((r.0, s.index as usize - o.tag_imports.len()));
                continue;
            }
            2 => {
                let gi = s.index as usize - o.globals.len();
                if !live_globals.insert((r.0, gi)) {
                    continue;
                }
                for reference in &o.global_refs[gi] {
                    if reference.kind != 6 {
                        queue.push((r.0, o.initializer_symbol(reference)?));
                    }
                }
                &o.defined_globals[gi]
            }
            5 => continue,
            _ => bail!("unsupported live symbol {}", s.name),
        };
        queue.extend(
            o.relocs(chunk)
                .iter()
                .filter(|r| r.kind != 6)
                .map(|rel| (r.0, rel.index())),
        );
    }
    if opts.shared {
        // Live public weak definitions must remain available to the loader,
        // including when symbolic binding removes their GOT imports.
        for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
            for (si, symbol) in object.symbols.iter().enumerate() {
                let r = (oi, si);
                if symbol.undefined()
                    || !symbol.weak()
                    || symbol.flags & 4 != 0
                    || object.discarded(symbol)
                    || resolve(r) != r
                {
                    continue;
                }
                let live = live_symbols.contains(&r)
                    || match symbol.kind {
                        0 => {
                            live_code.contains(&(oi, symbol.index as usize - object.imports.len()))
                        }
                        1 if !symbol.common() && !symbol.absolute() => {
                            live_data.contains(&(oi, symbol.index as usize))
                        }
                        2 => live_globals
                            .contains(&(oi, symbol.index as usize - object.globals.len())),
                        4 => live_tags
                            .contains(&(oi, symbol.index as usize - object.tag_imports.len())),
                        _ => false,
                    };
                if live {
                    live_symbols.insert(r);
                    add_export(&mut exports, symbol.name.to_owned(), r)?;
                }
            }
        }
    }
    let mut types = crate::types::Types::default();
    let mut type_maps = vec![Vec::new(); objects.len()];
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        type_maps[i] = types.intern_input(&o.type_info)?;
    }
    let void_type = types.intern(&[0x60, 0, 0])?;
    let tls_type = if opts.shared_memory {
        types.intern(&[0x60, 1, pointer_type, 0])?
    } else {
        void_type
    };
    timer.phase("wasm-gc");

    Ok(Live {
        linker_names,
        active,
        address_limit,
        archive_pool,
        constructors,
        defs,
        dtors,
        exports,
        libraries,
        live_code,
        live_data,
        live_globals,
        live_symbols,
        live_tags,
        memory64,
        objects,
        pointer_type,
        resolution_cache,
        runtime_exports,
        section_bounds,
        signature_stubs,
        synthetic_object,
        table64,
        tls_type,
        type_maps,
        types,
        void_type,
        want_ctors,
    })
}

use bald_wasm_reachability::reachability;
