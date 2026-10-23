//! Activate stub dependencies without making weak references extract providers.
use bald_archive_extract::IdState;
use bald_archive_providers::{IdMemberOrder, IdProviderQueue};
use bald_wasm_names::names::Names;
use hashbrown::{HashMap, HashSet};

#[allow(clippy::too_many_arguments)]
pub fn activate(
    stubs: &mut HashMap<String, Vec<String>>,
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
            if let Some(pending) = stubs.get_mut(names.get(id)) {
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
