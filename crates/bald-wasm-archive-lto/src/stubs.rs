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
        for &id in needed
            .iter()
            .chain(weak.iter().filter(|&&id| !native.is_defined(id)))
        {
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
pub fn inherit(
    stubs: &mut HashMap<String, Vec<String>>,
    object: &bald_wasm_object::object::Object<'_>,
) {
    if stubs.is_empty() {
        return;
    }
    for symbol in object
        .symbols
        .iter()
        .filter(|s| s.kind == 0 && s.undefined())
    {
        if !stubs.contains_key(symbol.name)
            && let Some(dependencies) = stubs
                .get(object.imports[symbol.index as usize].name)
                .cloned()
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

/// COMDAT ownership is decided when a module joins, before following its refs.
pub fn comdat_order(
    lto: &bald_wasm_lto::lto::Lto<'_>,
    order: &[usize],
    first: &mut HashMap<String, Option<usize>>,
) {
    let inputs: Vec<_> = lto.input_symbols().collect();
    let mut seen = HashSet::new();
    for &input in order {
        for (name, flags) in inputs[input] {
            if flags & bald_llvm_wasm_metadata::wasm_metadata::COMDAT != 0
                && let Ok(name) = std::str::from_utf8(name)
                && seen.insert(name)
                && first.get(name).is_some_and(Option::is_some)
            {
                first.insert(name.to_owned(), Some(input));
            }
        }
    }
}
