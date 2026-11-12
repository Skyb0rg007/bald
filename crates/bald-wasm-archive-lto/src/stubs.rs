//! Activate stub dependencies without making weak references extract providers.
use bald_archive_extract::IdState;
use bald_archive_providers::{IdMemberOrder, IdProviderQueue};
use bald_wasm_names::names::Names;
use hashbrown::{HashMap, HashSet};

#[allow(clippy::too_many_arguments)]
pub fn activate(
    stubs: &mut HashMap<String, Vec<String>>,
    wrapped: &[String],
    weak: &HashSet<usize>,
    roots: &mut Vec<String>,
    names: &mut Names<'_>,
    native: &IdState,
    needed: &mut HashSet<usize>,
    extraction: &IdMemberOrder,
    queue: &mut IdProviderQueue,
) {
    // Empty stub tables cost no frontier scan. Each activated list is drained
    // once, but retains its key to continue allowing that symbol's import.
    while !stubs.is_empty() {
        let mut dependencies = Vec::new();
        for &id in needed.iter().chain(weak.iter().filter(|&&id| !native.is_defined(id))) {
            let name = names.get(id);
            let name = name
                .strip_prefix("__real_")
                .filter(|name| wrapped.iter().any(|wrapped| wrapped == name))
                .unwrap_or(name);
            if let Some(pending) = stubs.get_mut(name) {
                dependencies.append(pending);
            }
        }
        let mut changed = false;
        for name in dependencies {
            if !roots.contains(&name) {
                roots.push(name.clone());
            }
            let id = names.intern(&name);
            if !native.is_defined(id) && needed.insert(id) {
                queue.push(extraction, id);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

/// Stub spellings can name an explicit import field instead of its IR symbol.
pub fn inherit(stubs: &mut HashMap<String, Vec<String>>, object: &bald_wasm_object::object::Object<'_>) {
    if stubs.is_empty() {
        return;
    }
    for symbol in object.symbols.iter().filter(|s| s.kind == 0 && s.undefined()) {
        if !stubs.contains_key(symbol.name)
            && let Some(dependencies) = stubs.get(object.imports[symbol.index as usize].name).cloned()
        {
            stubs.insert(symbol.name.to_owned(), dependencies);
        }
    }
}

/// LTO may create libcalls only after optimizing away their stub dependencies.
pub fn preserve_runtime(
    lto: &bald_wasm_lto::lto::Lto<'_>,
    stubs: &mut HashMap<String, Vec<String>>,
    roots: &mut Vec<String>,
) -> anyhow::Result<bool> {
    if stubs.is_empty() {
        return Ok(false);
    }
    let before = roots.len();
    for name in lto.runtime_libcalls(None)? {
        if let Some(dependencies) = stubs.get_mut(&name) {
            for dependency in dependencies.drain(..) {
                if !roots.contains(&dependency) {
                    roots.push(dependency);
                }
            }
        }
    }
    Ok(roots.len() != before)
}

/// Keep the original IR binding even when optimization removes its only use.
/// These declarations retire with the generated objects on the next LTO round.
pub fn strong_references<'a>(
    lto: &bald_wasm_lto::lto::Lto<'_>,
    objects: &[bald_wasm_object::object::Object<'a>],
    active: &[bool],
) -> Vec<bald_wasm_object::object::Object<'a>> {
    let mut strong: HashSet<&[u8]> = lto
        .input_symbols()
        .flatten()
        .filter(|(_, flags)| flags & 0x700 == 0x400)
        .map(|(name, _)| name.as_ref())
        .collect();
    let mut declarations = Vec::new();
    for (object, _) in objects.iter().zip(active).filter(|(_, active)| **active) {
        let symbols: Vec<_> = object
            .symbols
            .iter()
            .filter(|s| s.undefined() && s.weak() && !s.local() && strong.remove(s.name.as_bytes()))
            .collect();
        if symbols.is_empty() {
            continue;
        }
        let mut proxy = bald_wasm_object::object::Object {
            name: format!("<LTO strong references {}>", object.name),
            memory64: object.memory64,
            type_info: object.type_info.clone(),
            ..Default::default()
        };
        for symbol in symbols {
            let mut symbol = symbol.clone();
            symbol.flags &= !1;
            let (source, target) = match symbol.kind {
                0 => (&object.imports, &mut proxy.imports),
                2 => (&object.globals, &mut proxy.globals),
                4 => (&object.tag_imports, &mut proxy.tag_imports),
                5 => (&object.tables, &mut proxy.tables),
                _ => {
                    proxy.symbols.push(symbol);
                    continue;
                }
            };
            let import = source[symbol.index as usize].clone();
            symbol.index = target.len() as u32;
            target.push(import);
            proxy.symbols.push(symbol);
        }
        declarations.push(proxy);
    }
    declarations
}

/// COMDAT ownership is decided when a module joins, before following its refs.
pub fn comdat_order(lto: &bald_wasm_lto::lto::Lto<'_>, order: &[usize], first: &mut HashMap<String, Option<usize>>) {
    if first.is_empty() {
        return;
    }
    let inputs: Vec<_> = lto.input_symbols().collect();
    let mut seen = HashSet::new();
    for &input in order {
        for (name, flags) in inputs[input] {
            if !matches!(flags & 0x700, 0x400 | 0x500)
                && let Ok(name) = std::str::from_utf8(name)
                && first.get(name).is_some_and(Option::is_some)
                && seen.insert(name)
                && flags & bald_llvm_wasm_metadata::wasm_metadata::COMDAT != 0
            {
                first.insert(name.to_owned(), Some(input));
            }
        }
    }
}
