//! Dependency definitions available to GNU's backward archive fallback.
#![forbid(clippy::pub_use)]
use bald_input_types::RawInput;
use bald_layout_dyn_common::needed::NeededLibraries;
use rustc_hash::FxHashMap;

pub fn annotate<'link>(raw: &mut [RawInput<'link>], needed: &NeededLibraries<'link>) {
    // Unconditional command-line definitions already participate in ordinary
    // selection. Only indirect or conditional providers need this extra lookup.
    if needed.libraries.is_empty()
        && raw.iter().all(|input| match input {
            RawInput::Dso(dso) => !dso.as_needed,
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) => true,
        })
    {
        return;
    }
    let libraries: Vec<_> = raw
        .iter()
        .filter_map(|input| match input {
            RawInput::Dso(dso) => Some(&**dso),
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) => None,
        })
        .chain(needed.libraries.iter())
        .collect();
    if !libraries.iter().any(|library| !library.needed.is_empty()) {
        return;
    }
    let mut by_name = FxHashMap::default();
    for (index, library) in libraries.iter().enumerate() {
        by_name.entry(library.soname.as_slice()).or_insert(index);
    }
    let dependencies: Vec<Vec<usize>> = libraries
        .iter()
        .map(|library| {
            library
                .needed
                .iter()
                .filter_map(|name| by_name.get(name).copied())
                .collect()
        })
        .collect();
    // Search only as far as a reference needs. Materializing every library's
    // complete closure makes a command line naming a dependency chain quadratic,
    // even when every reference binds directly to the next library.
    let mut visited = vec![0usize; libraries.len()];
    let mut generation = 0usize;
    let mut pending = Vec::new();
    let resolved: Vec<rustc_hash::FxHashSet<&'link [u8]>> = libraries
        .iter()
        .take(libraries.len() - needed.libraries.len())
        .enumerate()
        .map(|(index, library)| {
            if dependencies[index].is_empty() {
                return Default::default();
            }
            library
                .refs
                .iter()
                .filter(|reference| reference.kind == bald_dynamic::DsoRefKind::Strong)
                .filter_map(|reference| {
                    generation += 1;
                    pending.clear();
                    pending.extend_from_slice(&dependencies[index]);
                    while let Some(dependency) = pending.pop() {
                        if visited[dependency] == generation {
                            continue;
                        }
                        visited[dependency] = generation;
                        if libraries[dependency].definition(reference.name).is_some() {
                            return Some(reference.name);
                        }
                        pending.extend_from_slice(&dependencies[dependency]);
                    }
                    None
                })
                .collect()
        })
        .collect();
    drop(libraries);
    let mut resolved = resolved.into_iter();
    for input in raw {
        if let RawInput::Dso(dso) = input {
            dso.extraction_resolved = resolved.next().unwrap_or_default();
        }
    }
}
