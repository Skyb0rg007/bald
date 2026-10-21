//! Reuse exact resolved names after proving they exhaust every raw namespace.
use super::{Namespace, eligible};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_incr_names::Names;

pub fn scopes(objects: &[CoffObject<'_>], names: &Names<'_>) -> Option<Vec<Option<Namespace>>> {
    // Reject unsupported layouts before allocating per-name work. This is only
    // a faster producer of the existing proof; failure uses the full parser.
    for object in objects.iter().filter(|o| super::semantic(&o.name)) {
        eligible(object)?;
    }
    let mut counts = vec![0usize; objects.len()];
    for (owner, object) in objects.iter().enumerate() {
        if !super::semantic(&object.name) {
            continue;
        }
        for symbol in &object.symbols {
            if symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                return None;
            }
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                continue;
            }
            if symbol.section_number < 0 || symbol.common_size().is_some() {
                return None;
            }
            if symbol.section_number > 0 {
                let section = object.sections.get(symbol.section_number as usize - 1)?;
                if symbol.value >= section.size_of_raw_data.max(section.virtual_size) {
                    return None;
                }
                counts[owner] = counts[owner].checked_add(1)?;
            }
        }
    }
    let mut observed = vec![0usize; objects.len()];
    // Names are globally unique and sorted, and owner tags originate from
    // exact EXTERNAL definitions under the same spelling. Equality of counts
    // proves this selected subset is the complete raw namespace, including
    // absence of duplicate definitions, aliases and cross-owner collisions.
    for index in 0..names.len() {
        let Some(owner) = names.owner(index).map(|o| o as usize) else {
            continue;
        };
        let object = objects.get(owner)?;
        if super::semantic(&object.name) {
            observed[owner] = observed[owner].checked_add(1)?;
            if observed[owner] > counts[owner] {
                return None;
            }
        }
    }
    objects
        .iter()
        .zip(counts)
        .zip(observed)
        .map(|((object, count), actual)| {
            if !super::semantic(&object.name) {
                return Some(None);
            }
            if actual != count {
                return None;
            }
            let guard = if object.name == "<command line>" {
                super::parse(object)?.guard
            } else {
                count_guard(count)
            };
            Some(Some(Namespace {
                strong: Vec::new(),
                common: Vec::new(),
                guard,
            }))
        })
        .collect()
}

/// A complete exact owner subset is authenticated by its cardinality. Every
/// dirty key must still belong to that owner in the immutable cold Names.
fn count_guard(count: usize) -> [u8; 16] {
    let mut guard = [0u8; 16];
    guard[..8].copy_from_slice(&(count as u64).to_le_bytes());
    guard[8..].copy_from_slice(b"PECOUNT1");
    guard
}

pub fn guard(
    object: &CoffObject<'_>,
    scope: &Namespace,
    names: &Names<'_>,
    owner: u32,
) -> Option<[u8; 16]> {
    if object.name == "<command line>" {
        return Some(scope.guard);
    }
    scope
        .strong
        .iter()
        .all(|&key| names.owns_strong(key, owner))
        .then(|| count_guard(scope.strong.len()))
}
