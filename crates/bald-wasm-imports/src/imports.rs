use crate::definitions::Definitions;
use crate::{
    Options,
    object::{Import, Object, Stub, Symbol},
};
use anyhow::{Result, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_dso::interface::ExternalKind;
use bald_wasm_metadata::metadata::display_name;
use bald_wasm_resolution::link::{function_type_index, same_function_type, signature_mismatch};
use bald_wasm_select::select::{add_export, function_signature_is};
use hashbrown::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

pub struct ImportsInputs<'ctx, 'a> {
    pub active: Vec<bool>,
    pub defs: Definitions<'a>,
    pub diagnostics: &'ctx bald_args_diagnostics::Diagnostics,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub live_code: bald_wasm_values::reachable::Reachable,
    pub live_data: bald_wasm_values::reachable::Reachable,
    pub live_symbols: bald_wasm_values::reachable::Reachable,
    pub memory64: bool,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub opts: &'ctx Options,
    pub pointer_type: u8,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub shared_definitions: hashbrown::HashMap<String, usize>,
    pub table64: bool,
    pub timer: &'ctx mut bald_timing::Timer,
    pub type_maps: Vec<Vec<u32>>,
    pub want_ctors: bool,
    pub stubs: hashbrown::HashMap<String, Vec<String>>,
    pub linker_names: BTreeSet<String>,
}
pub struct Imports<'a> {
    pub active: Vec<bool>,
    /// Shared memory's TLS synthetics that garbage collection dropped, as
    /// wasm-ld's --print-gc-sections names them.
    pub collected_tls: Vec<&'static str>,
    pub defs: Definitions<'a>,
    pub dynamic_got: BTreeMap<(usize, usize), u32>,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub global_imports: Vec<bald_wasm_object::object::Import<'a>>,
    pub imports: Vec<(bald_wasm_object::object::Import<'a>, u32)>,
    pub init_tls: bool,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub live_code: bald_wasm_values::reachable::Reachable,
    pub live_data: bald_wasm_values::reachable::Reachable,
    pub memory64: bool,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub pointer_type: u8,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_global_ids: hashbrown::HashMap<String, u32>,
    pub synthetic_globals: Vec<(String, bool)>,
    pub table64: bool,
    pub tag_imports: Vec<(bald_wasm_object::object::Import<'a>, u32)>,
    pub type_maps: Vec<Vec<u32>>,
    pub values: bald_wasm_values::values::SymbolValues,
    pub want_ctors: bool,
    pub weak_functions: Vec<Stub>,
}

pub fn run<'ctx, 'a>(input: ImportsInputs<'ctx, 'a>) -> Result<Imports<'a>> {
    let ImportsInputs {
        active,
        defs,
        diagnostics,
        mut exports,
        libraries,
        live_code,
        live_data,
        live_symbols,
        memory64,
        objects,
        opts,
        pointer_type,
        resolution_cache,
        shared_definitions,
        table64,
        timer,
        type_maps,
        mut want_ctors,
        stubs,
        linker_names,
    } = input;
    let resolve = |r| {
        resolution_cache.resolve(r, || {
            bald_wasm_resolution::link::resolve(&objects, &defs, r)
        })
    };
    let mut imports = Vec::<(Import, u32)>::new();
    // Like wasm-ld, each undefined symbol has one import module and name,
    // and symbols share an import only when its module, name and type agree.
    let mut import_ids = HashMap::new();
    let mut import_symbols = HashMap::<&str, (u32, u32)>::new();
    let function_import_names = function_import_names(&objects, &active, &defs)?;
    let mut symbols = live_symbols.into_sorted_positions();
    // Like wasm-ld, PIC links import an undefined function only when code
    // calls it; taking its address goes through a GOT.func import alone.
    // Built on first use: most links have no undefined function to ask about.
    let called_directly = std::cell::OnceCell::new();
    let called_directly = || {
        called_directly.get_or_init(|| {
            live_code
                .iter()
                .flat_map(|(oi, ci)| {
                    objects[oi]
                        .relocs(&objects[oi].code[ci])
                        .iter()
                        .filter(|rel| rel.kind == 0)
                        .map(move |rel| resolve((oi, rel.index())))
                        .collect::<Vec<_>>()
                })
                .collect::<hashbrown::HashSet<_>>()
        })
    };
    // As in wasm-ld, one strong reference in any input makes a missing
    // symbol strong, even when garbage collection drops the code that makes
    // it. Built on first use: most links have no weak reference to ask about.
    let strong_names = std::cell::OnceCell::new();
    let weak = |s: &Symbol| {
        s.weak()
            && !strong_names
                .get_or_init(|| {
                    let weakly_referenced: HashSet<&str> = (symbols.iter())
                        .map(|r| &objects[r.0].symbols[r.1])
                        .filter(|s| s.undefined() && s.weak())
                        .map(|s| s.name)
                        .collect();
                    (objects.iter().zip(&active))
                        .filter(|(_, active)| **active)
                        .flat_map(|(o, _)| &o.symbols)
                        .filter(|s| s.undefined() && !s.weak() && !s.local())
                        .filter(|s| weakly_referenced.contains(s.name))
                        .map(|s| s.name)
                        .collect::<HashSet<_>>()
                })
                .contains(s.name)
    };
    let mut address_only = hashbrown::HashSet::new();
    let mut values = crate::values::SymbolValues::for_sorted_keys(objects.len(), &symbols);
    let mut synthetic_globals = Vec::new();
    let mut synthetic_global_ids = HashMap::new();
    let mut weak_functions = Vec::new();
    // Whether live code uses __wasm_init_tls.
    let mut init_tls = false;
    // References that share an import but not its type, reported after
    // signature conflicts, which wasm-ld words as such.
    let mut import_mismatches = Vec::new();
    let mut tag_imports = Vec::<(Import, u32)>::new();
    let mut tag_import_ids = HashMap::new();
    let mut tag_symbols = HashMap::<&str, u32>::new();
    let mut global_imports = Vec::<Import>::new();
    // Synthetic and GOT imports by (module, name); global symbols as above.
    let mut global_import_ids = HashMap::new();
    let mut global_symbol_ids = HashMap::new();
    let mut global_symbols = HashMap::<&str, u32>::new();
    let mut dynamic_got = BTreeMap::new();
    let mut synthetic_refs = Vec::new();
    // Like wasm-ld, the stack pointer is imported only when code uses it,
    // or always without garbage collection, which keeps every synthetic.
    let stack_pointer = || {
        !opts.gc
            || symbols.iter().any(|r| {
                let s = &objects[r.0].symbols[r.1];
                s.kind == 2 && s.undefined() && s.name == "__stack_pointer"
            })
    };
    if opts.pic() {
        for (name, mutable) in [
            ("__memory_base", false),
            ("__table_base", false),
            ("__stack_pointer", true),
        ] {
            if name == "__stack_pointer" && !stack_pointer() {
                continue;
            }
            global_import_ids.insert(("env", name), global_imports.len() as u32);
            global_imports.push(Import {
                module: "env",
                name,
                ty: u32::from(pointer_type) | (u32::from(mutable) << 8),
            });
        }
    }
    if opts.pic() && memory64 && !table64 {
        global_imports.push(Import {
            module: "env",
            name: "__table_base32",
            ty: 0x7f,
        });
    }
    // Shared and PIE links import what the loader can provide, but like
    // wasm-ld 19+ they only accept an undefined symbol under the same
    // policies as any other link, or under --unresolved-symbols=import-dynamic.
    let dynamic = opts.import_dynamic || opts.pic();
    let report_dynamic = opts.pic() && !opts.import_dynamic && !opts.ignore_undefined;
    let mut dynamic_unresolved = Vec::new();
    // Like wasm-ld, report each object that refers to an undefined symbol,
    // in input order.
    // A missing --wrap wrapper is undefined in the object that wrapping adds
    // for it, so name the objects whose live code or data call it instead.
    let undefined = |r: (usize, usize)| {
        let name = objects[r.0].symbols[r.1].name;
        let mut referrers = BTreeSet::from([r.0]);
        if bald_wasm_wrap::wrap::is_missing_wrapper(&objects[r.0]) {
            let callers: BTreeSet<_> = (live_code.iter())
                .map(|(oi, ci)| (oi, &objects[oi].code[ci]))
                .chain(live_data.iter().map(|(oi, di)| (oi, &objects[oi].data[di])))
                .filter(|&(oi, chunk)| {
                    (objects[oi].relocs(chunk).iter())
                        .any(|rel| rel.kind != 6 && resolve((oi, rel.index())) == r)
                })
                .map(|(oi, _)| oi)
                .collect();
            if !callers.is_empty() {
                referrers = callers;
            }
        }
        (referrers.into_iter())
            .map(|oi| {
                let message = format!("{}: undefined symbol: {name}", member(&objects[oi].name));
                (oi, message)
            })
            .collect::<Vec<_>>()
    };
    let mut check_dynamic = |symbol: &Symbol<'a>, r, allowed: bool| {
        if report_dynamic && !allowed && !weak(symbol) {
            dynamic_unresolved.extend(undefined(r));
        }
    };
    let warn_unresolved = opts.warn_unresolved && !opts.ignore_undefined && !dynamic;
    let mut warned = BTreeSet::new();
    let mut warn = |symbol: &Symbol, r| {
        if warn_unresolved && !weak(symbol) {
            for (_, message) in undefined(r) {
                if warned.insert(message.clone()) {
                    diagnostics.warn(format_args!("{message}"));
                }
            }
        }
    };
    let mut unresolved_errors = BTreeSet::new();
    // --import-undefined imports only functions; as in wasm-ld, other
    // undefined symbols are imported only when the policy does not make them
    // errors (--allow-undefined, ignore-all, or with a warning).
    let allow_undefined_other = opts.allow_undefined && (opts.ignore_undefined || warn_unresolved);
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        if !s.undefined() {
            continue;
        }
        let shared = shared_definitions.get(s.name);
        if let Some(&index) = shared {
            let library = &libraries[index];
            let export = &library.exports[s.name];
            ensure!(
                export.flags & 0x100 == 0
                    || (opts.shared_memory && s.kind == 1 && s.flags & 0x100 != 0),
                "dynamic TLS import {} requires a TLS declaration and --shared-memory",
                s.name
            );
            let compatible = match s.kind {
                0 => {
                    export.kind == ExternalKind::Func
                        && (!opts.check_shared_signatures
                            || library.types.equivalent(
                                export.type_index,
                                &o.type_info,
                                function_type_index(&objects, *r)?,
                            ))
                }
                1 => export.kind == ExternalKind::Global && export.ty == u32::from(pointer_type),
                2 => {
                    export.kind == ExternalKind::Global
                        && crate::types::same_value(
                            export.ty,
                            &library.types,
                            o.globals[s.index as usize].ty,
                            &o.type_info,
                        )
                }
                4 => {
                    export.kind == ExternalKind::Tag
                        && library.types.equivalent(
                            export.type_index,
                            &o.type_info,
                            o.tag_imports[s.index as usize].ty,
                        )
                }
                _ => false,
            };
            ensure!(
                compatible,
                "shared-library symbol type mismatch for {} in {}",
                s.name,
                library.name
            );
        }
        match (s.kind, s.name) {
            (0, "__wasm_call_ctors") => want_ctors = true,
            (2, name @ ("__memory_base" | "__table_base" | "__stack_pointer")) if opts.pic() => {
                // LLVM objects may declare base globals mutable. The PIC ABI
                // supplies immutable bases; the stack pointer remains mutable.
                let index = global_import_ids[&("env", name)];
                ensure!(
                    o.globals[s.index as usize].ty & 0xff == u32::from(pointer_type)
                        && (name != "__stack_pointer"
                            || o.globals[s.index as usize].ty & 0x100 != 0),
                    "invalid PIC global type for {name} in {}: {:#x}, expected {:#x}",
                    member(&o.name),
                    o.globals[s.index as usize].ty,
                    global_imports[index as usize].ty
                );
                values.insert(*r, u64::from(index));
            }
            (0, "__wasm_init_tls") if opts.shared_memory => {
                ensure!(
                    function_signature_is(&objects, *r, &[if memory64 { 0x7e } else { 0x7f }])?,
                    "invalid __wasm_init_tls signature"
                );
                init_tls = true;
            }
            (
                2,
                name @ ("__stack_pointer" | "__memory_base" | "__table_base" | "__tls_base"
                | "__tls_size" | "__tls_align"),
            ) => {
                ensure!(
                    opts.shared_memory || !matches!(name, "__tls_size" | "__tls_align"),
                    "{name} requires --shared-memory"
                );
                let mutable = o.globals[s.index as usize].ty & 0x100 != 0;
                if opts.shared_memory && name.starts_with("__tls_") {
                    ensure!(
                        mutable == (name == "__tls_base"),
                        "invalid mutability for {name}"
                    );
                }
                ensure!(
                    o.globals[s.index as usize].ty
                        == u32::from(pointer_type) | (u32::from(mutable) << 8),
                    "invalid {name} type: {:#x}",
                    o.globals[s.index as usize].ty
                );
                let next = synthetic_globals.len() as u32;
                let id = *synthetic_global_ids
                    .entry(name.to_owned())
                    .or_insert_with(|| {
                        synthetic_globals.push((name.to_owned(), mutable));
                        next
                    });
                ensure!(
                    name != "__stack_pointer" || mutable,
                    "stack pointer must be mutable"
                );
                ensure!(
                    synthetic_globals[id as usize].1 == mutable,
                    "global type mismatch for {name}"
                );
                synthetic_refs.push((*r, id));
            }
            (5, "__indirect_function_table") => {}
            (5, _) => {
                let allowed = shared.is_some()
                    || allow_undefined_other
                    || opts.allowed_undefined.contains(s.name)
                    || s.flags & 0x40 != 0;
                if !(allowed || dynamic) {
                    unresolved_errors.extend(undefined(*r));
                }
                check_dynamic(s, *r, allowed);
                if allowed && !opts.allowed_undefined.contains(s.name) && s.flags & 0x40 == 0 {
                    warn(s, *r);
                }
            }
            (1, name) if linker_names.contains(name) => {}
            // Like wasm-ld, a dynamic link leaves weak undefined data for the
            // loader to supply rather than fixing its address at zero.
            (1, _)
                if (weak(s) && !dynamic)
                    || (!dynamic
                        && (opts.ignore_undefined
                            || warn_unresolved
                            || opts.allowed_undefined.contains(s.name))) =>
            {
                if !opts.allowed_undefined.contains(s.name) {
                    warn(s, *r);
                }
                values.insert(*r, 0);
            }
            (1, _) if dynamic => {
                check_dynamic(
                    s,
                    *r,
                    shared.is_some() || opts.allowed_undefined.contains(s.name),
                );
                let key = ("GOT.mem", s.name);
                let index = *global_import_ids.entry(key).or_insert_with(|| {
                    let index = global_imports.len() as u32;
                    global_imports.push(Import {
                        module: "GOT.mem",
                        name: s.name,
                        ty: 0x100 | u32::from(pointer_type),
                    });
                    index
                });
                dynamic_got.insert(*r, index);
                values.insert(*r, 0);
            }
            // As in wasm-ld, only an explicit import name exempts an undefined
            // function; its import module just names where the import comes
            // from. PIC links import ignored functions instead of stubbing
            // them, so the dynamic loader can still supply them.
            (0, _)
                if (weak(s) && !opts.pic())
                    || (((opts.ignore_undefined && !dynamic) || warn_unresolved)
                        && !opts.allow_undefined
                        && !opts.allowed_undefined.contains(s.name)
                        && !stubs.contains_key(s.name)
                        && s.flags & 0x40 == 0) =>
            {
                warn(s, *r);
                let ty = type_maps[r.0][o.imports[s.index as usize].ty as usize];
                weak_functions.push((*r, ty, weak(s)));
            }
            (0, _)
                if dynamic
                    || opts.allow_undefined
                    || opts.allowed_undefined.contains(s.name)
                    || stubs.contains_key(s.name)
                    || s.flags & 0x40 != 0 =>
            {
                check_dynamic(
                    s,
                    *r,
                    shared.is_some()
                        || opts.allow_undefined
                        || opts.allowed_undefined.contains(s.name)
                        || stubs.contains_key(s.name)
                        || s.flags & 0x40 != 0,
                );
                ensure!(
                    !weak(s) || opts.pic(),
                    "undefined weak function {} is unsupported",
                    s.name
                );
                if opts.pic() && !called_directly().contains(r) {
                    address_only.insert(*r);
                    continue;
                }
                let import = &o.imports[s.index as usize];
                let ty = type_maps[r.0][import.ty as usize];
                let index = if let Some(&(index, old_ty)) = import_symbols.get(s.name) {
                    if old_ty != ty {
                        import_mismatches.push(s.name);
                    }
                    index
                } else {
                    let (module, name) = function_import_names
                        .get(s.name)
                        .map_or((import.module, import.name), |&(module, name, _)| {
                            (module, name.unwrap_or(import.name))
                        });
                    let index = *import_ids.entry((module, name, ty)).or_insert_with(|| {
                        let import = Import {
                            module,
                            name,
                            ..import.clone()
                        };
                        imports.push((import, ty));
                        imports.len() as u32 - 1
                    });
                    import_symbols.insert(s.name, (index, ty));
                    index
                };
                values.insert(*r, u64::from(index));
            }
            // Globals, tags and tables follow the function policy: only an
            // explicit import name (not a module alone) exempts them.
            (2, _)
                if dynamic
                    || allow_undefined_other
                    || opts.allowed_undefined.contains(s.name)
                    || s.flags & 0x40 != 0 =>
            {
                check_dynamic(
                    s,
                    *r,
                    shared.is_some()
                        || allow_undefined_other
                        || opts.allowed_undefined.contains(s.name)
                        || s.flags & 0x40 != 0,
                );
                if !opts.allowed_undefined.contains(s.name) && s.flags & 0x40 == 0 {
                    warn(s, *r);
                }
                let import = &o.globals[s.index as usize];
                let ty = bald_wasm_value_types::remap_value(import.ty, &type_maps[r.0])?;
                // As in wasm-ld, the first reference names the import.
                let index = if let Some(&index) = global_symbols.get(s.name) {
                    ensure!(
                        global_imports[index as usize].ty == ty,
                        "global import type mismatch for {}",
                        s.name
                    );
                    index
                } else {
                    let key = (import.module, import.name, ty);
                    let index = *global_symbol_ids.entry(key).or_insert_with(|| {
                        global_imports.push(Import {
                            ty,
                            ..import.clone()
                        });
                        global_imports.len() as u32 - 1
                    });
                    global_symbols.insert(s.name, index);
                    index
                };
                values.insert(*r, u64::from(index));
            }
            (4, _)
                if dynamic
                    || allow_undefined_other
                    || opts.allowed_undefined.contains(s.name)
                    || s.flags & 0x40 != 0 =>
            {
                check_dynamic(
                    s,
                    *r,
                    shared.is_some()
                        || allow_undefined_other
                        || opts.allowed_undefined.contains(s.name)
                        || s.flags & 0x40 != 0,
                );
                if !opts.allowed_undefined.contains(s.name) && s.flags & 0x40 == 0 {
                    warn(s, *r);
                }
                let import = &o.tag_imports[s.index as usize];
                let ty = type_maps[r.0][import.ty as usize];
                let index = if let Some(&index) = tag_symbols.get(s.name) {
                    ensure!(
                        tag_imports[index as usize].1 == ty,
                        "tag type mismatch for {}",
                        s.name
                    );
                    index
                } else {
                    let key = (import.module, import.name, ty);
                    let index = *tag_import_ids.entry(key).or_insert_with(|| {
                        tag_imports.push((import.clone(), ty));
                        tag_imports.len() as u32 - 1
                    });
                    tag_symbols.insert(s.name, index);
                    index
                };
                values.insert(*r, u64::from(index));
            }
            _ => unresolved_errors.extend(undefined(*r)),
        }
    }
    signature_conflicts(&objects, &active, resolve)?;
    if let Some(name) = import_mismatches.first() {
        anyhow::bail!("import signature mismatch for {name}");
    }
    // Such a function has no index of its own; GOT relocations use its
    // GOT.func import.
    if !address_only.is_empty() {
        symbols.retain(|r| !address_only.contains(r));
    }
    let dynamic_errors = !opts.warn_unresolved && !dynamic_unresolved.is_empty();
    for (oi, message) in dynamic_unresolved {
        if !opts.warn_unresolved {
            unresolved_errors.insert((oi, message));
        } else if warned.insert(message.clone()) {
            diagnostics.warn(format_args!("{message}"));
        }
    }
    ensure!(
        unresolved_errors.is_empty(),
        "{}{}",
        diagnostics
            .apply_error_limit(unresolved_errors.into_iter().map(|(_, m)| m).collect())
            .join("\n"),
        if dynamic_errors {
            "\nnote: --shared and --pie links import undefined symbols only with \
             --unresolved-symbols=import-dynamic"
        } else {
            ""
        }
    );
    // As in wasm-ld, neither PIC output nor a symbol that
    // --unresolved-symbols=import-dynamic imports admits an absolute table
    // index or memory address in a live chunk, in code or in data.
    if opts.pic() || opts.import_dynamic {
        let imported = |r: (usize, usize)| {
            let s = &objects[r.0].symbols[r.1];
            s.undefined()
                && match s.kind {
                    0 => values.get(&r).is_some(),
                    1 => dynamic_got.contains_key(&r),
                    _ => false,
                }
        };
        // wasm-ld scans each object's functions, then its data segments.
        let mut chunks: Vec<_> = (live_code.iter())
            .map(|(oi, ci)| (oi, &objects[oi].code[ci]))
            .chain(live_data.iter().map(|(oi, di)| (oi, &objects[oi].data[di])))
            .collect();
        chunks.sort_by_key(|&(oi, _)| oi);
        let mut errors = Vec::new();
        for (oi, chunk) in chunks {
            for rel in objects[oi].relocs(chunk) {
                let kind = match rel.kind {
                    1 => "TABLE_INDEX_SLEB",
                    3 => "MEMORY_ADDR_LEB",
                    4 => "MEMORY_ADDR_SLEB",
                    14 => "MEMORY_ADDR_LEB64",
                    15 => "MEMORY_ADDR_SLEB64",
                    18 => "TABLE_INDEX_SLEB64",
                    _ => continue,
                };
                if opts.pic() || imported(resolve((oi, rel.index()))) {
                    errors.push(format!(
                        "{}: relocation R_WASM_{kind} cannot be used against symbol `{}`; \
                         recompile with -fPIC",
                        member(&objects[oi].name),
                        display_name(objects[oi].symbols[rel.index()].name, opts.demangle)
                    ));
                }
            }
        }
        ensure!(
            errors.is_empty(),
            "{}",
            diagnostics.apply_error_limit(errors).join("\n")
        );
    }
    if opts.pic() {
        // Compilers do not put these in code; wasm-ld would write them
        // without the memory or table base.
        for (oi, ci) in live_code.iter() {
            ensure!(
                !objects[oi]
                    .relocs(&objects[oi].code[ci])
                    .iter()
                    .any(|r| matches!(r.kind, 2 | 5 | 16 | 19)),
                "PIC output requires position-independent code; compile with -fPIC"
            );
        }
        let mut imported_addresses = BTreeSet::new();
        for (oi, chunk) in live_code
            .iter()
            .map(|(oi, ci)| (oi, &objects[oi].code[ci]))
            .chain(live_data.iter().map(|(oi, di)| (oi, &objects[oi].data[di])))
        {
            for rel in objects[oi].relocs(chunk) {
                if !matches!(rel.kind, 2 | 5 | 7 | 13 | 16 | 19) {
                    continue;
                }
                let r = resolve((oi, rel.index()));
                let s = &objects[r.0].symbols[r.1];
                // bald defines these functions itself, so like any local
                // definition they need a GOT.func import only when a shared
                // library exports them.
                let synthetic = || {
                    s.kind == 0
                        && match s.name {
                            "__wasm_call_ctors" => true,
                            "__wasm_init_tls" => opts.shared_memory,
                            _ => false,
                        }
                };
                if matches!(s.kind, 0 | 1)
                    && !s.absolute()
                    && ((s.undefined() && !synthetic())
                        || (opts.shared && !opts.symbolic && !s.local() && s.flags & 4 == 0))
                    && !dynamic_got.contains_key(&r)
                {
                    imported_addresses.insert(r);
                }
            }
        }
        for r in imported_addresses {
            let s = &objects[r.0].symbols[r.1];
            if !s.undefined() {
                // Even --no-export-dynamic must expose definitions needed by GOT lookup.
                add_export(
                    &mut exports,
                    crate::wrap::output_name(opts, s.name).into(),
                    r,
                )?;
            }
            let index = global_imports.len() as u32;
            global_imports.push(Import {
                module: if s.kind == 0 { "GOT.func" } else { "GOT.mem" },
                name: s.name,
                ty: 0x100 | u32::from(pointer_type),
            });
            dynamic_got.insert(r, index);
        }
    }
    // As in wasm-ld, non-PIC output takes a dynamically imported function's
    // address from a GOT.func import, which __wasm_apply_data_relocs stores
    // in data; code cannot take it without -fPIC (checked above).
    if opts.import_dynamic && !opts.pic() {
        let imported = |r: (usize, usize)| {
            let s = &objects[r.0].symbols[r.1];
            s.kind == 0 && s.undefined() && values.get(&r).is_some()
        };
        let mut imported_addresses = BTreeSet::new();
        for (oi, di) in live_data.iter() {
            let d = &objects[oi].data[di];
            for rel in objects[oi].relocs(d) {
                let r = resolve((oi, rel.index()));
                if !d.tls
                    && matches!(rel.kind, 2 | 19)
                    && imported(r)
                    && !dynamic_got.contains_key(&r)
                {
                    imported_addresses.insert(r);
                }
            }
        }
        for r in imported_addresses {
            dynamic_got.insert(r, global_imports.len() as u32);
            global_imports.push(Import {
                module: "GOT.func",
                name: objects[r.0].symbols[r.1].name,
                ty: 0x100 | u32::from(pointer_type),
            });
        }
    }
    // An export can name the non-PIC stack pointer even when no code uses
    // it, and --export-all and --export-dynamic export it, as in wasm-ld
    // (see bald-wasm-gc-roots). Without garbage collection wasm-ld keeps it
    // anyway.
    let named = |name| (opts.exports.iter().chain(&opts.export_if_defined)).any(|n| n == name);
    if !opts.pic()
        && !opts.relocatable
        && (named("__stack_pointer") || opts.export_all || opts.export_dynamic || !opts.gc)
        && !defs.contains_key("__stack_pointer")
        && !synthetic_global_ids.contains_key("__stack_pointer")
    {
        synthetic_global_ids.insert("__stack_pointer".into(), synthetic_globals.len() as u32);
        synthetic_globals.push(("__stack_pointer".into(), true));
    }
    // wasm-ld 23's non-PIC __memory_base and __table_base, which it defines
    // after its stack pointer for --export-all or an export naming them.
    for base in ["__memory_base", "__table_base"] {
        if !opts.pic()
            && !opts.relocatable
            && (opts.export_all || named(base))
            && !defs.contains_key(base)
            && !synthetic_global_ids.contains_key(base)
        {
            synthetic_global_ids.insert(base.into(), synthetic_globals.len() as u32);
            synthetic_globals.push((base.into(), false));
        }
    }
    if (opts.export_all || named("__tls_base"))
        && !opts.relocatable
        && !opts.shared_memory
        && !defs.contains_key("__tls_base")
        && !synthetic_global_ids.contains_key("__tls_base")
    {
        synthetic_global_ids.insert("__tls_base".into(), synthetic_globals.len() as u32);
        synthetic_globals.push(("__tls_base".into(), false));
    }
    // Without shared memory wasm-ld's __tls_base is an immutable constant.
    // PIC TLS lives in the module's own data, though, so there it is
    // __memory_base plus the TLS block's offset, set at startup in a
    // mutable global (see Options::startup_tls_base). wasm-ld 23 leaves out
    // __memory_base (PARITY.md); an --export-all __tls_base that nothing
    // uses stays its constant.
    if !opts.shared_memory && !opts.relocatable && !defs.contains_key("__tls_base") {
        let startup = opts.pic()
            && (synthetic_refs
                .iter()
                .any(|&(_, id)| synthetic_globals[id as usize].0 == "__tls_base")
                || symbols
                    .iter()
                    .any(|r| objects[r.0].symbols[r.1].flags & 0x100 != 0)
                || live_data.iter().any(|(oi, di)| objects[oi].data[di].tls));
        let next = synthetic_globals.len() as u32;
        let id = match synthetic_global_ids.get("__tls_base") {
            Some(&id) => Some(id),
            None if startup => {
                synthetic_global_ids.insert("__tls_base".into(), next);
                synthetic_globals.push(("__tls_base".into(), true));
                Some(next)
            }
            None => None,
        };
        if let Some(id) = id {
            synthetic_globals[id as usize].1 = startup;
        }
    }
    // As in wasm-ld, garbage collection drops shared memory's TLS
    // synthetics that nothing uses or exports. wasm-ld still keeps
    // __tls_base for __wasm_init_memory, when there is one, although
    // --print-gc-sections lists it.
    let mut collected_tls = Vec::new();
    if opts.shared_memory && !opts.relocatable {
        let kept = |name| {
            !opts.gc || opts.export_all || named(name) || opts.entry.as_deref() == Some(name)
        };
        init_tls |= kept("__wasm_init_tls");
        if !init_tls {
            collected_tls.push("__wasm_init_tls");
        }
        let init_memory = live_data
            .iter()
            .any(|(oi, di)| !objects[oi].runtime_data(di))
            || (symbols.iter()).any(|r| objects[r.0].symbols[r.1].common());
        for (name, mutable) in [
            ("__tls_base", true),
            ("__tls_size", false),
            ("__tls_align", false),
        ] {
            if synthetic_global_ids.contains_key(name) {
                continue;
            }
            if !kept(name) {
                collected_tls.push(name);
                if !(name == "__tls_base" && init_memory) {
                    continue;
                }
            }
            synthetic_global_ids.insert(name.to_owned(), synthetic_globals.len() as u32);
            synthetic_globals.push((name.to_owned(), mutable));
        }
    }
    for (r, index) in synthetic_refs {
        values.insert(r, u64::from(global_imports.len() as u32 + index));
    }
    let weak_functions = if weak_functions.is_empty() {
        Vec::new()
    } else {
        bald_wasm_stubs::order_stubs(&objects, &live_code, &live_data, resolve, weak_functions)
    };
    timer.phase("wasm-imports");
    Ok(Imports {
        active,
        collected_tls,
        defs,
        dynamic_got,
        exports,
        global_imports,
        imports,
        init_tls,
        libraries,
        live_code,
        live_data,
        memory64,
        objects,
        pointer_type,
        resolution_cache,
        symbols,
        synthetic_global_ids,
        synthetic_globals,
        table64,
        tag_imports,
        type_maps,
        values,
        want_ctors,
        weak_functions,
    })
}

/// The import module and explicit import name of each undefined function,
/// with the input of its first reference.
type FunctionImportNames<'a> = HashMap<&'a str, (&'a str, Option<&'a str>, usize)>;

/// Like wasm-ld, every reference to a function shares its one import: an
/// explicit import name or module must agree with the references before it,
/// and a reference without an explicit name takes the one given elsewhere.
fn function_import_names<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    defs: &Definitions<'a>,
) -> Result<FunctionImportNames<'a>> {
    let mut names = FunctionImportNames::new();
    for (oi, o) in objects.iter().enumerate().filter(|&(oi, _)| active[oi]) {
        for s in &o.symbols {
            if s.kind != 0 || !s.undefined() || s.local() || defs.contains_key(s.name) {
                continue;
            }
            let import = &o.imports[s.index as usize];
            let name = (s.flags & 0x40 != 0).then_some(import.name);
            let (module, first_name, first) =
                names.entry(s.name).or_insert((import.module, name, oi));
            if let Some(name) = name {
                let existing = *first_name.get_or_insert(name);
                ensure!(
                    existing == name,
                    "import name mismatch for symbol: {}\n>>> defined as {existing} in {}\n\
                     >>> defined as {name} in {}",
                    s.name,
                    member(&objects[*first].name),
                    member(&o.name)
                );
            }
            ensure!(
                *module == import.module,
                "import module mismatch for symbol: {}\n>>> defined as {module} in {}\n\
                 >>> defined as {} in {}",
                s.name,
                member(&objects[*first].name),
                import.module,
                member(&o.name)
            );
        }
    }
    Ok(names)
}

/// As in current wasm-ld, nothing can stand in for a function that code
/// calls with two signatures and nothing defines, weak or not. wasm-ld
/// keeps a variant per signature an object calls it with, live or not, and
/// names the first two.
fn signature_conflicts(
    objects: &[Object<'_>],
    active: &[bool],
    resolve: impl Fn((usize, usize)) -> (usize, usize),
) -> Result<()> {
    let unresolved = || {
        (objects.iter().enumerate())
            .filter(|&(oi, _)| active[oi])
            .flat_map(|(oi, o)| {
                (o.symbols.iter().enumerate())
                    .filter(|(_, s)| s.kind == 0 && s.undefined() && !s.local())
                    .map(move |(si, s)| (s.name, (oi, si)))
            })
            .filter(|&(_, r)| resolve(r) == r)
    };
    // Signatures rarely disagree, so look for direct calls only then.
    let mut first = HashMap::new();
    let mut mixed = HashSet::new();
    for (name, r) in unresolved() {
        let &mut other = first.entry(name).or_insert(r);
        if !same_function_type(objects, other, r)? {
            mixed.insert(name);
        }
    }
    if mixed.is_empty() {
        return Ok(());
    }
    let mut called = HashMap::new();
    let mut reported = HashSet::new();
    let mut errors = Vec::new();
    for (name, r) in unresolved().filter(|(name, _)| mixed.contains(name)) {
        if !objects[r.0].is_called_directly(r.1) {
            continue;
        }
        let &mut other = called.entry(name).or_insert(r);
        if !same_function_type(objects, other, r)? && reported.insert(name) {
            errors.push(signature_mismatch(objects, name, other, r)?);
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(())
}
