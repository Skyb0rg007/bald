#![forbid(unsafe_code)]
mod table;
use anyhow::{Result, bail, ensure};
use bald_wasm_values::reachable::Reachable;
use std::collections::{BTreeSet, HashSet};

use bald_wasm_gc_types::{Live, Prepared, SelectionState};
use bald_wasm_object::object::{Chunk, Object, Symbol};
use bald_wasm_reachability::reachability;
use bald_wasm_resolution::link::function_type_index;
use bald_wasm_select::select::{add_export, add_function_export};

#[derive(Clone, Copy)]
enum ExportSymbol {
    Empty,
    First(usize),
    RetainedAlias(usize),
    Nominated(usize),
}
const _: () = assert!(std::mem::size_of::<ExportSymbol>() == std::mem::size_of::<Option<usize>>());

/// Queue the symbols a live chunk references; type-index relocations are not edges.
fn push_relocs(queue: &mut Vec<(usize, usize)>, object: &Object<'_>, oi: usize, chunk: &Chunk<'_>) {
    queue.extend(object.relocs(chunk).iter().filter(|r| !matches!(r.kind, 6 | 9)).map(|r| (oi, r.index())));
}

/// Queue an object's constructors and mark its retained segments live.
fn local_no_strip(object: &Object<'_>, s: &Symbol<'_>) -> bool {
    s.kind != 3
        && s.local()
        && s.flags & 0x80 != 0
        // A local export_name never roots its function, including Clang's NO_STRIP.
        && !(s.kind == 0 && object.exports.iter().any(|&(_, index)| index == s.index))
}

fn root_file(queue: &mut Vec<(usize, usize)>, live_data: &mut Reachable, object: &Object<'_>, oi: usize) {
    for &(_, si) in &object.constructors {
        if !object.discarded(&object.symbols[si]) {
            queue.push((oi, si));
        }
    }
    // Deliberately honor local NO_STRIP in a live file, unlike wasm-ld, which
    // roots only global symbols. It never makes the file live by itself.
    for (si, s) in object.symbols.iter().enumerate() {
        if local_no_strip(object, s) && !object.discarded(s) {
            queue.push((oi, si));
        }
    }
    for (di, d) in object.data.iter().enumerate() {
        if d.retain && !d.discarded && live_data.insert((oi, di)) {
            push_relocs(queue, object, oi, d);
        }
    }
}

/// Undefine the live section bounds of sections without a live segment.
/// Returns whether any was undefined.
fn unbound_sections(selection: &mut SelectionState<'_>, live_symbols: &Reachable, live_data: &Reachable) -> bool {
    let synthetic = selection.synthetic_object;
    let mut live_bounds: Vec<(&str, &str)> = (selection.section_bounds.iter())
        .filter(|(name, _)| {
            selection.defs.get(name.as_str()).is_some_and(|&r| r.0 == synthetic && live_symbols.contains(&r))
        })
        .map(|(name, &section)| (name.as_str(), section))
        .collect();
    if live_bounds.is_empty() {
        return false;
    }
    let live_sections: HashSet<&str> =
        (live_data.iter()).map(|(oi, di)| selection.objects[oi].data_names[di]).collect();
    live_bounds.retain(|(_, section)| !live_sections.contains(section));
    if live_bounds.is_empty() {
        return false;
    }
    let names: HashSet<String> = live_bounds.iter().map(|(name, _)| (*name).to_owned()).collect();
    for name in &names {
        selection.defs.remove(name);
        selection.section_bounds.remove(name);
        selection.linker_names.remove(name);
    }
    for (oi, object) in selection.objects.iter_mut().enumerate() {
        for (si, symbol) in object.symbols.iter_mut().enumerate() {
            if symbol.local() || !names.contains(symbol.name) {
                continue;
            }
            if oi == synthetic {
                // A weak hidden reference neither binds nor makes others strong.
                symbol.flags = 0x15;
            }
            selection.resolution_cache.set((oi, si), (oi, si));
        }
    }
    true
}

pub fn walk<'ctx, 'a>(prepared: Prepared<'ctx, 'a>) -> Result<Live<'a>> {
    let Prepared { mut selection, mut queue, opts, diagnostics, timer } = prepared;
    // Links that may define section bounds keep their roots, to walk again
    // without the bounds of sections no live segment is in.
    let retry = (!selection.section_bounds.is_empty()).then(|| (queue.clone(), selection.exports.clone()));
    // Archive extraction, LTO, and synthetic object creation are complete: the
    // object/item indices remain stable throughout reachability.
    let resolve = |r| {
        selection
            .resolution_cache
            .resolve(r, || bald_wasm_resolution::link::resolve(&selection.objects, &selection.defs, r))
    };
    // Wrapping redirects references, while object exports keep the original body.
    let original_export = |r: (usize, usize)| {
        let s = &selection.objects[r.0].symbols[r.1];
        s.name
            .strip_prefix("__wrap_")
            .filter(|name| opts.wrap.contains(*name))
            .and_then(|name| selection.defs.get(format!("__real_{name}").as_str()).copied())
            .filter(|&alias| {
                !s.undefined() && alias.0 == r.0 && selection.objects[alias.0].symbols[alias.1].index == s.index
            })
    };
    // Static output orders functions, symbols and data independently of GC
    // discovery. Keep the ordered representation for PIC diagnostics/GOTs and
    // small links, whose sparse lists are cheaper than scanning all slots.
    let dense_reachability =
        !opts.pic() && selection.objects.iter().map(|object| object.symbols.len()).sum::<usize>() >= 16 * 1024;
    let mut live_code = Reachable::new(selection.objects.iter().map(|object| object.code.len()), dense_reachability);
    let mut live_data = Reachable::new(selection.objects.iter().map(|object| object.data.len()), dense_reachability);
    let mut live_globals = BTreeSet::new();
    let mut live_tags = BTreeSet::new();
    let mut pending = Vec::new();
    for (i, o) in selection.objects.iter().enumerate().filter(|(i, _)| selection.active[*i]) {
        // Explicit export indices include imported functions. Preserve the
        // first matching alias, including symbols skipped by the root scan.
        let mut export_symbols = Vec::new();
        if !o.exports.is_empty() {
            export_symbols.resize(o.imports.len() + o.functions.len(), ExportSymbol::Empty);
            for (si, symbol) in o.symbols.iter().enumerate().filter(|(_, s)| s.kind == 0 && !s.local()) {
                if let Some(slot) = export_symbols.get_mut(symbol.index as usize) {
                    match slot {
                        ExportSymbol::Empty => *slot = ExportSymbol::First(si),
                        ExportSymbol::First(first)
                            if o.symbols[*first].flags & 0x20 == 0
                                && !symbol.undefined()
                                && !o.discarded(symbol)
                                && (original_export((i, si)).is_some() || resolve((i, si)) == (i, si)) =>
                        {
                            *slot = ExportSymbol::RetainedAlias(si);
                        }
                        ExportSymbol::First(_) | ExportSymbol::RetainedAlias(_) | ExportSymbol::Nominated(_) => {}
                    }
                }
            }
        }
        for (si, s) in o.symbols.iter().enumerate() {
            if s.kind == 3 || o.discarded(s) {
                continue;
            }
            let mut dynamic_definition = None;
            // PIC output defines only __dso_handle, __wasm_first_page_end and
            // the section bounds of the linker's data symbols, and a PIE
            // __data_end and the __rodata_* bounds too.
            let export = !(opts.pic()
                && i == selection.synthetic_object
                && !(matches!(s.name, "__dso_handle" | "__wasm_first_page_end")
                    || s.name.starts_with("__start_")
                    || s.name.starts_with("__stop_")
                    || (matches!(s.name, "__data_end" | "__rodata_start" | "__rodata_end") && !opts.shared())))
                && !s.undefined()
                && !s.local()
                && ((s.flags & 0x20 != 0 && (original_export((i, si)).is_some() || resolve((i, si)) == (i, si)))
                    || opts.export_all
                    || (opts.export_dynamic && {
                        // Export the chosen definition's visibility, rather
                        // than a discarded weak copy's input visibility.
                        let r = original_export((i, si)).unwrap_or_else(|| resolve((i, si)));
                        dynamic_definition = Some(r);
                        selection.objects[r.0].symbols[r.1].flags & 4 == 0
                    }));
            // Local NO_STRIP roots with its file (see `root_file`), so it
            // cannot promote a deferred archive member.
            let keep = (s.flags & 0x80 != 0 && !s.local() && resolve((i, si)) == (i, si))
                || (!opts.gc && (!s.undefined() || s.kind == 5));
            if !export && !keep {
                continue;
            }
            let original = original_export((i, si));
            let r = original.or(dynamic_definition).unwrap_or_else(|| resolve((i, si)));
            // A --wrap'ed definition now names a wrapper that may be missing.
            // As in wasm-ld, which exports only definitions, that does not
            // export or pull in the undefined wrapper.
            let export = export && !selection.objects[r.0].symbols[r.1].undefined();
            if !export && !keep {
                continue;
            }
            // A nominated alias exports its own resolved body under that
            // body's explicit name, even if the original named symbol lost.
            let owner = &selection.objects[r.0];
            let winner = &owner.symbols[r.1];
            let renamed =
                (winner.kind == 0).then(|| owner.exports.iter().find(|&&(_, index)| index == winner.index)).flatten();
            if export && let Some((body_name, _)) = renamed {
                if r.0 == i
                    && let Some(slot) = export_symbols.get_mut(winner.index as usize)
                {
                    // Coalesce all nominations of this body before touching
                    // the output map. Large --export-all links often name
                    // several aliases of each explicitly named function.
                    if !matches!(slot, ExportSymbol::Nominated(_)) {
                        *slot = ExportSymbol::Nominated(r.1);
                    }
                } else {
                    add_function_export(&mut selection.exports, &selection.objects, body_name.to_string(), r)?;
                }
            } else if export {
                add_export(
                    &mut selection.exports,
                    bald_wasm_wrap::wrap::output_name(opts, if original.is_some() { winner.name } else { s.name })
                        .into(),
                    r,
                )?;
            }
            queue.push(r);
        }
        for (name, index) in &o.exports {
            let (si, retained_alias) = match export_symbols.get(*index as usize) {
                Some(ExportSymbol::First(si)) => (*si, false),
                Some(ExportSymbol::RetainedAlias(si) | ExportSymbol::Nominated(si)) => (*si, true),
                // Signature recovery may remove this body and its old index.
                _ => continue,
            };
            // Object export names do not promote locals into the global
            // symbol table, or make their bodies roots of the link.
            if o.symbols[si].local() {
                continue;
            }
            let original = original_export((i, si));
            let r = original.unwrap_or_else(|| resolve((i, si)));
            // A losing definition contributes no name unless another alias
            // retains its body and the first alias did not itself own the
            // explicit export. A losing export_name definition never lends
            // its name to a different prevailing alias.
            if !retained_alias && original.is_none() && !o.symbols[si].undefined() && r != (i, si) {
                continue;
            }
            add_function_export(&mut selection.exports, &selection.objects, (*name).to_owned(), r)?;
            queue.push(r);
        }
        for (_, element) in o.runtime_elements() {
            for value in &element.values {
                for &(_, si) in &value.symbols {
                    queue.push((i, si as usize));
                }
            }
        }
        // An archive member's constructors and retained segments wait until
        // one of its definitions is live, as in wasm-ld.
        let defer = opts.gc && o.lazy;
        if defer
            && (!o.constructors.is_empty()
                || o.data.iter().any(|d| d.retain)
                || o.symbols.iter().any(|s| local_no_strip(o, s)))
        {
            pending.push(i);
        }
        if !defer {
            root_file(&mut queue, &mut live_data, o, i);
        }
        if !opts.gc {
            for (ci, c) in o.code.iter().enumerate() {
                if !c.discarded {
                    live_code.insert((i, ci));
                    push_relocs(&mut queue, o, i, c);
                }
            }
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
                        queue.push((i, o.global_symbol(gi, reference)?));
                    }
                }
                push_relocs(&mut queue, o, i, global);
            }
        }
        if !opts.gc {
            for custom in &o.custom {
                // DWARF describes discarded COMDAT locals too. It does not
                // retain those definitions; emission writes their tombstones.
                if !custom.chunk.discarded && !custom.name.starts_with(".debug_") && opts.keep_custom(&custom.name) {
                    push_relocs(&mut queue, o, i, &custom.chunk);
                }
            }
            for (di, d) in o.data.iter().enumerate() {
                if !d.discarded {
                    live_data.insert((i, di));
                    push_relocs(&mut queue, o, i, d);
                }
            }
        }
    }
    let mut live_symbols =
        Reachable::new(selection.objects.iter().map(|object| object.symbols.len()), dense_reachability);
    if let Some(pool) =
        selection.archive_pool.as_deref().filter(|pool| opts.gc && dense_reachability && pool.current_num_threads() > 1)
    {
        // Parallel prefill has resolved every selected symbol. Freeze the
        // entries while workers share them, then retain the cache for layout.
        let frozen = selection.resolution_cache.freeze();
        let complete = reachability::mark(
            &selection.objects,
            &selection.defs,
            &frozen,
            &queue,
            pool,
            &mut live_symbols,
            &mut live_code,
            &mut live_data,
            &mut live_globals,
            &mut live_tags,
        );
        selection.resolution_cache = frozen.thaw();
        if complete {
            queue.clear();
        }
    }
    // Failed proofs leave the roots and memberships intact, so the ordered
    // walk still reports the first diagnostic deterministically.
    let resolve = |r| {
        selection
            .resolution_cache
            .resolve(r, || bald_wasm_resolution::link::resolve(&selection.objects, &selection.defs, r))
    };
    let mut promoted = vec![false; selection.objects.len()];
    loop {
        while let Some(r) = queue.pop() {
            let r = resolve(r);
            if !live_symbols.insert(r) {
                continue;
            }
            let o = &selection.objects[r.0];
            let s = &o.symbols[r.1];
            if s.undefined() {
                continue;
            }
            ensure!(!o.discarded(s), "reference to discarded COMDAT local symbol {}", s.name);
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
                            queue.push((r.0, o.global_symbol(gi, reference)?));
                        }
                    }
                    &o.defined_globals[gi]
                }
                5 => continue,
                _ => bail!("unsupported live symbol {}", s.name),
            };
            push_relocs(&mut queue, o, r.0, chunk);
        }
        // A deferred archive member with a live definition roots the rest.
        let waiting = pending.len();
        pending.retain(|&oi| {
            let o = &selection.objects[oi];
            let live = (o.symbols.iter().enumerate()).any(|(si, s)| !s.undefined() && live_symbols.contains(&(oi, si)));
            if live {
                promoted[oi] = true;
                root_file(&mut queue, &mut live_data, o, oi);
            }
            !live
        });
        if pending.len() == waiting {
            break;
        }
    }
    // As in wasm-ld, __start_SEC and __stop_SEC keep no segment alive: they
    // bound the live segments named SEC, and with none they are undefined.
    if let Some((mut queue, mut exports)) = retry
        && unbound_sections(&mut selection, &live_symbols, &live_data)
    {
        // Collected bounds are now missing symbols, including when an
        // explicit export originally found their provisional definition.
        // Real input references are rediscovered in the retained code.
        let collected_bound = |r: (usize, usize)| {
            let symbol = &selection.objects[r.0].symbols[r.1];
            r.0 == selection.synthetic_object
                && symbol.undefined()
                && (symbol.name.starts_with("__start_") || symbol.name.starts_with("__stop_"))
        };
        for &r in exports.values().filter(|&&r| collected_bound(r)) {
            let name = selection.objects[r.0].symbols[r.1].name;
            ensure!(
                opts.entry.as_deref() != Some(name),
                "entry symbol not defined (pass --no-entry to suppress): {name}"
            );
            if opts.exports.iter().any(|export| export == name) {
                ensure!(
                    !opts.reports_unresolved() || opts.warn_unresolved,
                    "symbol exported via --export not found: {name}"
                );
                if opts.reports_unresolved() {
                    diagnostics.warn(format_args!("symbol exported via --export not found: {name}"));
                }
            }
        }
        queue.retain(|&r| !collected_bound(r));
        exports.retain(|_, r| !collected_bound(*r));
        selection.exports = exports;
        return walk(Prepared { selection, queue, opts, diagnostics, timer });
    }
    let resolve = |r| {
        selection
            .resolution_cache
            .resolve(r, || bald_wasm_resolution::link::resolve(&selection.objects, &selection.defs, r))
    };
    // Constructors run in input order within a priority, as in wasm-ld.
    let mut constructors = Vec::new();
    for (i, o) in selection.objects.iter().enumerate().filter(|(i, _)| selection.active[*i]) {
        if opts.gc && o.lazy && !promoted[i] {
            continue;
        }
        for &(priority, si) in &o.constructors {
            if o.discarded(&o.symbols[si]) {
                continue;
            }
            let r = resolve((i, si));
            // wasm-ld drops a constructor's results but cannot pass arguments.
            ensure!(
                selection.objects[r.0]
                    .type_info
                    .function(function_type_index(&selection.objects, r)?)?
                    .params()
                    .is_empty(),
                "constructor functions cannot take arguments: {}",
                selection.objects[r.0].symbols[r.1].name
            );
            constructors.push((priority, r));
        }
    }
    if opts.shared() {
        // Live public weak definitions must remain available to the loader,
        // including when symbolic binding removes their GOT imports.
        for (oi, object) in selection.objects.iter().enumerate().filter(|(i, _)| selection.active[*i]) {
            for (si, symbol) in object.symbols.iter().enumerate() {
                let r = (oi, si);
                if symbol.undefined()
                    || !symbol.weak()
                    || symbol.flags & 4 != 0
                    || object.discarded(symbol)
                    || resolve(r) != r
                    || (symbol.kind == 0 && object.exports.iter().any(|&(_, index)| index == symbol.index))
                {
                    continue;
                }
                let live = live_symbols.contains(&r)
                    || match symbol.kind {
                        0 => live_code.contains(&(oi, symbol.index as usize - object.imports.len())),
                        1 if !symbol.common() && !symbol.absolute() => live_data.contains(&(oi, symbol.index as usize)),
                        2 => live_globals.contains(&(oi, symbol.index as usize - object.globals.len())),
                        4 => live_tags.contains(&(oi, symbol.index as usize - object.tag_imports.len())),
                        _ => false,
                    };
                if live {
                    live_symbols.insert(r);
                    // An explicit export name replaces the weak symbol name too.
                    if symbol.kind == 0 && object.exports.iter().any(|&(_, index)| index == symbol.index) {
                        continue;
                    }
                    add_export(
                        &mut selection.exports,
                        bald_wasm_wrap::wrap::output_name(opts, symbol.name).to_owned(),
                        r,
                    )?;
                }
            }
        }
    }
    let mut types = bald_wasm_types::types::Types::default();
    let mut type_maps = vec![Vec::new(); selection.objects.len()];
    for (i, o) in selection.objects.iter().enumerate().filter(|(i, _)| selection.active[*i]) {
        type_maps[i] = types.intern_input(&o.type_info)?;
    }
    let void_type = types.intern(&[0x60, 0, 0])?;
    let tls_type = if opts.multithreaded() { types.intern(&[0x60, 1, selection.pointer_type, 0])? } else { void_type };
    let get_tls_base_type =
        if opts.cooperative_threading() { Some(types.intern(&[0x60, 0, 1, selection.pointer_type])?) } else { None };
    timer.phase("wasm-gc");

    if selection.memory64 {
        selection.table64 = table::wide(&selection.objects, &selection.active, &live_code)?;
    }
    Ok(Live {
        selection,
        constructors,
        live_code,
        live_data,
        live_globals,
        live_symbols,
        live_tags,
        tls_type,
        get_tls_base_type,
        type_maps,
        types,
        void_type,
    })
}
