//! Dependency definitions available to GNU's backward archive fallback.
#![forbid(clippy::pub_use)]
use bald_input_types::RawInput;
use bald_layout_dyn_common::needed::NeededLibraries;
use rustc_hash::{FxHashMap, FxHashSet};

pub fn annotate<'link>(raw: &mut [RawInput<'link>], needed: &NeededLibraries<'link>) {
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
    let resolved: Vec<_> = libraries
        .iter()
        .take(libraries.len() - needed.libraries.len())
        .map(|library| {
            if library.needed.is_empty() || library.refs.is_empty() {
                return FxHashSet::default();
            }
            let mut visited = FxHashSet::default();
            let mut pending = library.needed.clone();
            let mut dependencies = Vec::new();
            while let Some(name) = pending.pop() {
                let Some(&index) = by_name.get(name) else {
                    continue;
                };
                if !visited.insert(index) {
                    continue;
                }
                let dependency = libraries[index];
                dependencies.push(dependency);
                pending.extend_from_slice(&dependency.needed);
            }
            library
                .refs
                .iter()
                .filter_map(|reference| {
                    dependencies
                        .iter()
                        .any(|dependency| dependency.definition(reference.name).is_some())
                        .then_some(reference.name)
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
