#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_binary::binary::{blob, name, section, uint};
use bald_wasm_object::object::Object;
use hashbrown::HashMap;
use std::collections::{BTreeMap, BTreeSet};

use bald_wasm_binary::Ref;
use bald_wasm_gc_types::{LiveInputs, Prepared, SelectionState};
use bald_wasm_resolution::link::resolve;
use bald_wasm_select::select::{add_export, function_signature_is, recover_signature_mismatches};
use bald_wasm_types::table_type::INDIRECT;

pub fn prepare<'ctx, 'a>(input: LiveInputs<'ctx, 'a>) -> Result<Prepared<'ctx, 'a>> {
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
    let memory64 = opts.memory64.unwrap_or(false);
    for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        ensure!(
            !object.memory64 || opts.memory64.is_some(),
            "{}: must specify -mwasm64 to process wasm64 object files",
            member(&object.name)
        );
        ensure!(
            object.memory64 == memory64,
            "memory width mismatch in {}",
            member(&object.name)
        );
    }
    // Older wasm64 objects use i32 call_indirect operands. Preserve an
    // explicitly declared table32 ABI; otherwise default to the target width.
    let table64 = memory64
        && !objects.iter().enumerate().any(|(i, o)| {
            active[i]
                && o.tables
                    .iter()
                    .enumerate()
                    .any(|(ti, table)| table.name == INDIRECT && !o.table_types[ti].wide)
        });
    for library in &libraries {
        ensure!(
            library.memory64 == memory64,
            "memory width mismatch in shared library {}",
            library.name
        );
    }
    let pointer_type = if memory64 { 0x7e } else { 0x7f };
    if !opts.relocatable {
        for (name, kind) in [
            (opts.stack_pointer_name(), 2),
            ("__memory_base", 2),
            ("__table_base", 2),
            (INDIRECT, 5),
        ] {
            let synthesized = if name == INDIRECT {
                objects
                    .iter()
                    .enumerate()
                    .any(|(i, o)| active[i] && o.tables.iter().any(|table| table.name == INDIRECT))
            } else if matches!(name, "__memory_base" | "__table_base") {
                opts.pic()
                    || objects.iter().enumerate().any(|(i, o)| {
                        active[i] && o.symbols.iter().any(|s| s.name == name && s.kind == 2)
                    })
            } else {
                true
            };
            if synthesized && let Some(&(oi, si)) = defs.get(name) {
                ensure!(
                    objects[oi].symbols[si].kind == kind,
                    "symbol type mismatch: {name} (input definition conflicts with <internal>)"
                );
            }
        }
    }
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
            "__global_base",
        ] {
            linker_names.remove(name);
        }
    }
    if opts.shared {
        linker_names.remove("__data_end");
    }
    // Current wasm-ld bounds the read-only data outside shared libraries.
    if !opts.shared {
        for name in ["__rodata_start", "__rodata_end"] {
            linker_names.insert(name.to_owned());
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
        objects.push(bald_wasm_reports::reports::parse(
            opts,
            "<linker-defined symbols>".into(),
            storage.retain(bytes),
        )?);
        active.push(true);
        for (si, symbol) in objects[synthetic_object].symbols.iter().enumerate() {
            defs.insert(symbol.name, (synthetic_object, si));
        }
    }
    let mut resolution_cache = bald_wasm_values::values::ResolutionCache::new(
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
    let mut ctors_used = false;
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o.symbols.iter().enumerate() {
            if !s.local() && s.name == "__wasm_call_ctors" {
                ensure!(
                    s.undefined() || s.weak() || opts.allow_multiple_definition,
                    "duplicate symbol: __wasm_call_ctors in {} and <internal>",
                    member(&o.name)
                );
                ctors_used = true;
            }
            if s.local() || !matches!(s.kind, 2 | 4 | 5) {
                continue;
            }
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
                    bald_wasm_types::types::same_value(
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
    let runtime_names = [
        "__wasm_init_tls",
        opts.tls_base_name(),
        "__tls_size",
        "__tls_align",
    ];
    let mut runtime_exports = BTreeSet::new();
    let mut exports: BTreeMap<String, Ref> = BTreeMap::new();
    // --export-all exports __wasm_call_ctors, which wasm-ld always defines.
    let mut want_ctors = opts.pic() || opts.export_all || ctors_used;
    // Undefined runtime entry points are synthesized instead of exported.
    let mut synthesized = |name: &str| {
        if defs.contains_key(name) {
            false
        } else if name == "__wasm_call_ctors" {
            want_ctors = true;
            true
        } else if (opts.multithreaded() && runtime_names.contains(&name))
            // wasm-ld defines __tls_base without shared memory too.
            || (name == "__tls_base" && !opts.relocatable && !opts.cooperative_threading)
            // wasm-ld always defines a non-PIC stack pointer, and the
            // indirect function table whenever the module has one; its
            // non-PIC __memory_base and __table_base are globals too.
            || (!opts.pic()
                && (name == opts.stack_pointer_name()
                    || matches!(name, "__memory_base" | "__table_base") || (name == INDIRECT && !opts.import_table)))
        {
            runtime_exports.insert(name.to_owned());
            true
        } else {
            false
        }
    };
    // wasm-ld exports a function with an explicit export name only under
    // that name, which the walk's export-section scan adds, even when it is
    // also named by --export or --export-if-defined.
    let renamed = |(object, symbol): Ref| {
        let s = &objects[object].symbols[symbol];
        s.kind == 0 && (objects[object].exports.iter()).any(|&(_, index)| index == s.index)
    };
    // The entry's definition before any --wrap.
    let entry_name = |name: &str| {
        if opts.wrap.contains(name) && defs.contains_key(format!("__real_{name}").as_str()) {
            format!("__real_{name}")
        } else {
            name.to_owned()
        }
    };
    // A --wrap'ed name looks up its wrapper, which wasm-ld does not find
    // when no input defines it.
    let defined = |(object, symbol): Ref| !objects[object].symbols[symbol].undefined();
    // A shared library's export is a definition to wasm-ld: --export and
    // --entry find it, and export nothing, the name staying an import.
    let shared = |name: &str| libraries.iter().any(|lib| lib.exports.contains_key(name));
    // wasm-ld stops at a missing entry before it checks the exports.
    if let Some(entry) = opts
        .entry
        .as_deref()
        .filter(|entry| roots.iter().any(|n| n == entry))
    {
        ensure!(
            ((entry == "__wasm_call_ctors"
                || entry == opts.stack_pointer_name()
                || (opts.multithreaded() && runtime_names.contains(&entry)))
                && synthesized(entry))
                || defs
                    .get(&entry_name(entry))
                    .is_some_and(|&r| r.0 != synthetic_object && defined(r))
                || shared(entry),
            "entry symbol not defined (pass --no-entry to suppress): {entry}"
        );
    }
    // wasm-ld exports the entry it found before wrapping: the wrapped
    // definition under its own name. It keeps the wrapper, which the name
    // now finds, too, and an --export of the name exports the wrapper.
    let mut wrapped_entry = None;
    let mut entry_exported = false;
    if let Some(entry) = opts
        .entry
        .as_deref()
        .filter(|entry| opts.wrap.contains(*entry))
        && roots.iter().any(|n| n == entry)
        && let Some(&r) = defs.get(entry_name(entry).as_str())
    {
        exports.insert(entry.to_owned(), r);
        entry_exported = true;
        wrapped_entry = defs.get(entry).copied().filter(|&r| defined(r));
    }
    for name in roots {
        if name == "__wasm_call_dtors"
            && !opts.exports.contains(&name)
            && opts.entry.as_deref() != Some(name.as_str())
        {
            continue;
        }
        if synthesized(&name)
            || entry_exported
                && opts.entry.as_deref() == Some(name.as_str())
                && opts.wrap.contains(&name)
                && !opts.exports.contains(&name)
        {
            continue;
        }
        let Some(&r) = defs.get(name.as_str()).filter(|&&r| defined(r)) else {
            if shared(&name) {
                continue;
            }
            // The other roots are stub-library dependencies, which wasm-ld
            // requires whatever the unresolved-symbol policy.
            ensure!(
                opts.entry.as_deref() == Some(name.as_str()) || opts.exports.contains(&name),
                "undefined symbol: {name}. Required by a stub library symbol"
            );
            let entry = opts.entry.as_deref() == Some(name.as_str()) && !entry_exported;
            // wasm-ld 18 defines a weak undefined function in a final non-PIC
            // link as a hidden stub, which --export finds but cannot export.
            let mut references = objects
                .iter()
                .zip(&active)
                .filter(|(_, active)| **active)
                .flat_map(|(o, _)| &o.symbols)
                .filter(|s| s.undefined() && s.name == name)
                .peekable();
            if !entry
                && !opts.pic()
                && !opts.relocatable
                && references.peek().is_some()
                && references.all(|s| s.kind == 0 && s.weak())
            {
                continue;
            }
            // wasm-ld 18 holds a missing --export (not the entry) to the
            // unresolved-symbol policy: ignored, imported or warned about.
            let report =
                entry || !(opts.ignore_undefined || opts.import_dynamic || opts.warn_unresolved);
            if entry {
                bail!("entry symbol not defined (pass --no-entry to suppress): {name}");
            }
            if report {
                bail!("symbol exported via --export not found: {name}");
            }
            if !(opts.ignore_undefined || opts.import_dynamic) {
                diagnostics.warn(format_args!(
                    "symbol exported via --export not found: {name}"
                ));
            }
            continue;
        };
        if !renamed(r) {
            exports.insert(bald_wasm_wrap::wrap::export_name(opts, &name), r);
        }
    }
    for name in opts
        .export_if_defined
        .iter()
        .filter(|name| !suppressed_exports.contains(*name))
    {
        if synthesized(name) {
            continue;
        }
        if let Some(&r) = defs.get(name.as_str())
            && defined(r)
            && !renamed(r)
        {
            add_export(
                &mut exports,
                bald_wasm_wrap::wrap::export_name(opts, name),
                r,
            )?;
        }
    }
    if opts.multithreaded() && opts.export_all {
        runtime_exports.extend(runtime_names.map(str::to_owned));
    }
    // Without shared memory, wasm-ld defines an immutable __tls_base, the
    // start of the TLS block, when it is used or --export-all asks for it.
    if opts.export_all
        && !opts.relocatable
        && !opts.cooperative_threading
        && !defs.contains_key("__tls_base")
    {
        runtime_exports.insert("__tls_base".to_owned());
    }
    // wasm-ld 23 defines a non-PIC __memory_base and __table_base, as
    // immutable globals, for --export-all, for an export naming them (above),
    // or for a reference to them (see bald-wasm-imports).
    if !opts.pic() && !opts.relocatable && opts.export_all {
        for base in ["__memory_base", "__table_base"] {
            if !defs.contains_key(base) {
                runtime_exports.insert(base.to_owned());
            }
        }
    }
    // Current wasm-ld's non-PIC __stack_pointer has default visibility, so
    // --export-dynamic exports it as --export-all does (when the inputs allow
    // mutable globals; see bald-wasm-image-sections).
    if !opts.pic()
        && !opts.relocatable
        && (opts.export_all || opts.export_dynamic)
        && !defs.contains_key(opts.stack_pointer_name())
    {
        runtime_exports.insert(opts.stack_pointer_name().to_owned());
    }
    // As in wasm-ld, -u only extracts archive members: it does not keep the
    // symbol alive for garbage collection.
    let mut queue: Vec<Ref> = exports.values().copied().chain(wrapped_entry).collect();
    let dtors = opts
        .command_dtors(ctors_used)
        .then(|| defs.get("__wasm_call_dtors").copied())
        .flatten();
    if let Some(r) = dtors {
        ensure!(
            function_signature_is(&objects, r, &[])?,
            "destructor dispatcher must have type () -> ()"
        );
        queue.push(r);
    }
    // As in wasm-ld, cooperative threading keeps the definitions of the
    // functions its startup code calls to set and find the TLS block.
    if opts.cooperative_threading && !opts.relocatable {
        for name in ["__wasm_set_tls_base", "__wasm_get_tls_base"] {
            queue.extend(defs.get(name).copied().filter(|&r| defined(r)));
        }
    }
    timer.phase("wasm-roots");
    Ok(Prepared {
        selection: SelectionState {
            linker_names,
            active,
            address_limit,
            archive_pool,
            defs,
            dtors,
            exports,
            libraries,
            memory64,
            objects,
            pointer_type,
            resolution_cache,
            runtime_exports,
            section_bounds,
            signature_stubs,
            synthetic_object,
            table64,
            want_ctors,
        },
        queue,
        opts,
        timer,
    })
}
