#![forbid(unsafe_code)]
//! Check the kind and import spelling of unresolved symbols, and function ABIs.
use anyhow::{Result, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::{Import, Object};
use bald_wasm_resolution::link::{same_function_type, signature_mismatch};
use hashbrown::{HashMap, HashSet};

/// Kind, TLS attribute, import module, explicit name and first referring input.
pub type ImportNames<'a> = HashMap<&'a str, (u8, bool, &'a str, Option<&'a str>, usize)>;

/// An explicit import spelling applies to every declaration of its symbol.
pub fn spelling<'a>(names: &ImportNames<'a>, symbol: &str, import: &Import<'a>) -> Import<'a> {
    let Some(&(_, _, module, name, _)) = names.get(symbol) else {
        return import.clone();
    };
    Import {
        module,
        name: name.unwrap_or(import.name),
        ..import.clone()
    }
}

/// Whether any merged declaration supplies an explicit import name.
pub fn explicit_name(
    names: &ImportNames<'_>,
    symbol: &bald_wasm_object::object::Symbol<'_>,
) -> bool {
    symbol.flags & 0x40 != 0
        || (symbol.kind == 0
            && names
                .get(symbol.name)
                .is_some_and(|entry| entry.3.is_some()))
}

/// Like wasm-ld, every reference to a symbol shares its one import: an
/// explicit import name or module must agree with the references before it,
/// and a reference without an explicit name takes the one given elsewhere.
pub fn import_names<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    defs: &Definitions<'a>,
) -> Result<ImportNames<'a>> {
    // Unresolved imports already share their spelling check. Only a constrained
    // declaration resolved by a later definition needs additional history.
    let constrained: HashSet<_> = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(_, object)| {
            object
                .import_constraints
                .iter()
                .map(|&si| object.symbols[si].name)
        })
        .filter(|name| defs.contains_key(name))
        .collect();
    if constrained.is_empty() {
        collect_names::<false>(objects, active, defs, &constrained)
    } else {
        collect_names::<true>(objects, active, defs, &constrained)
    }
}

fn collect_names<'a, const ORDERED: bool>(
    objects: &[Object<'a>],
    active: &[bool],
    defs: &Definitions<'a>,
    constrained: &HashSet<&str>,
) -> Result<ImportNames<'a>> {
    let mut names = ImportNames::new();
    let mut defined = HashSet::new();
    for (oi, o) in objects.iter().enumerate().filter(|&(oi, _)| active[oi]) {
        for s in &o.symbols {
            if ORDERED && !s.undefined() && !s.local() && constrained.contains(s.name) {
                defined.insert(s.name);
            }
            if !s.undefined()
                || s.local()
                || if ORDERED {
                    defined.contains(s.name)
                        || (defs.contains_key(s.name) && !constrained.contains(s.name))
                } else {
                    defs.contains_key(s.name)
                }
            {
                continue;
            }
            let imports: &[_] = match s.kind {
                0 => &o.imports,
                2 => &o.globals,
                4 => &o.tag_imports,
                5 => &o.tables,
                _ => &[],
            };
            let import = imports.get(s.index as usize);
            let import_module = import.map_or("", |i| i.module);
            let name = import.filter(|_| s.flags & 0x40 != 0).map(|i| i.name);
            let tls = s.kind == 1 && s.flags & 0x100 != 0;
            let (kind, first_tls, module, first_name, first) =
                names
                    .entry(s.name)
                    .or_insert((s.kind, tls, import_module, name, oi));
            ensure!(*kind == s.kind, "symbol kind mismatch for {}", s.name);
            ensure!(*first_tls == tls, "TLS attribute mismatch for {}", s.name);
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
                *module == import_module,
                "import module mismatch for symbol: {}\n>>> defined as {module} in {}\n\
                 >>> defined as {} in {}",
                s.name,
                member(&objects[*first].name),
                import_module,
                member(&o.name)
            );
        }
    }
    if ORDERED {
        names.retain(|name, _| !defs.contains_key(name));
    }
    Ok(names)
}

/// Cooperative TLS entry points have an ABI even when an input defines them.
pub fn check_tls_signature(
    objects: &[Object<'_>],
    r: (usize, usize),
    memory64: bool,
    name: &str,
) -> Result<()> {
    let pointer = if memory64 { 0x7e } else { 0x7f };
    let ty = objects[r.0]
        .type_info
        .function(bald_wasm_resolution::link::function_type_index(objects, r)?)?;
    let set = name == "__wasm_set_tls_base";
    let pointers = [pointer];
    let params = if set { &pointers[..] } else { &[][..] };
    let results = if set { &[][..] } else { &pointers[..] };
    ensure!(
        ty.params() == params && ty.results() == results,
        "function signature mismatch: {name}\n>>> defined as {} in <internal>\n>>> defined as {} in {}",
        if set {
            format!("({}) -> void", if memory64 { "i64" } else { "i32" })
        } else {
            format!("() -> {}", if memory64 { "i64" } else { "i32" })
        },
        bald_wasm_resolution::link::signature_text(objects, r)?,
        member(&objects[r.0].name)
    );
    Ok(())
}

/// Function-index uses in live initializers cannot be served by GOT.func alone.
pub fn initializer_functions(
    objects: &[Object<'_>],
    active: &[bool],
    globals: &std::collections::BTreeSet<(usize, usize)>,
    resolve: impl Fn((usize, usize)) -> (usize, usize),
    functions: &mut HashSet<(usize, usize)>,
) {
    for &(oi, gi) in globals {
        for reference in objects[oi].global_refs[gi].iter().filter(|r| r.kind == 0) {
            if let Ok(si) = objects[oi].global_symbol(gi, reference) {
                functions.insert(resolve((oi, si)));
            }
        }
    }
    for (oi, object) in objects.iter().enumerate().filter(|(oi, _)| active[*oi]) {
        for (_, element) in object.runtime_elements() {
            for value in &element.values {
                functions.extend(
                    value
                        .symbols
                        .iter()
                        .filter(|&&(kind, _)| kind == 0)
                        .map(|&(_, si)| resolve((oi, si as usize))),
                );
            }
        }
    }
}

/// As in current wasm-ld, nothing can stand in for a function that code
/// calls with two signatures and nothing defines, weak or not. wasm-ld
/// keeps a variant per signature an object calls it with, live or not, and
/// names the first two.
pub fn signature_conflicts(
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

/// A side module exports its weak body, while calls use the loader's winner.
/// wasm-ld applies this even under -Bsymbolic.
pub fn weak_calls<'a>(
    opts: &bald_wasm_options::Options,
    objects: &[Object<'a>],
    symbols: &[(usize, usize)],
    _called: &HashSet<(usize, usize)>,
    type_maps: &[Vec<u32>],
    imports: &mut Vec<(Import<'a>, u32)>,
) -> Result<()> {
    for &r in symbols {
        let s = &objects[r.0].symbols[r.1];
        if preemptible(s) {
            let ty = type_maps[r.0]
                [bald_wasm_resolution::link::function_type_index(objects, r)? as usize];
            imports.push((
                Import {
                    module: "env",
                    name: bald_wasm_wrap::wrap::output_name(opts, s.name),
                    ty: 0,
                },
                ty,
            ));
        }
    }
    Ok(())
}

fn preemptible(s: &bald_wasm_object::object::Symbol<'_>) -> bool {
    s.kind == 0 && s.weak() && !s.undefined() && !s.local() && s.flags & 4 == 0
}

pub fn weak_call_indices(
    opts: &bald_wasm_options::Options,
    objects: &[Object<'_>],
    symbols: &[(usize, usize)],
    imports: &[(Import<'_>, u32)],
) -> HashMap<(usize, usize), u32> {
    let names: HashMap<_, _> = imports
        .iter()
        .enumerate()
        .filter(|(_, (i, _))| i.module == "env")
        .map(|(index, (i, _))| (i.name, index as u32))
        .collect();
    symbols
        .iter()
        .filter_map(|&r| {
            let s = &objects[r.0].symbols[r.1];
            preemptible(s)
                .then(|| {
                    names
                        .get(bald_wasm_wrap::wrap::output_name(opts, s.name))
                        .map(|&index| (r, index))
                })
                .flatten()
        })
        .collect()
}

/// Functions referenced by direct calls and constant-expression initializers.
pub fn direct_calls(
    objects: &[Object<'_>],
    active: &[bool],
    code: impl Iterator<Item = (usize, usize)>,
    globals: &std::collections::BTreeSet<(usize, usize)>,
    resolve: impl Fn((usize, usize)) -> (usize, usize),
) -> HashSet<(usize, usize)> {
    let mut functions = code
        .flat_map(|(oi, ci)| {
            objects[oi]
                .relocs(&objects[oi].code[ci])
                .iter()
                .filter(|rel| rel.kind == 0)
                .map(|rel| resolve((oi, rel.index())))
                .collect::<Vec<_>>()
        })
        .collect();
    initializer_functions(objects, active, globals, resolve, &mut functions);
    functions
}
