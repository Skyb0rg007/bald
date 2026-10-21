//! Reuse exact resolved names after proving they exhaust every raw namespace.
use super::{Namespace, eligible, finish};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_incr_names::Names;

pub(crate) fn scopes(
    objects: &[CoffObject<'_>],
    names: &Names<'_>,
) -> Option<Vec<Option<Namespace>>> {
    // Reject unsupported layouts before allocating per-name work. This is only
    // a faster producer of the existing proof; failure uses the full parser.
    for object in objects.iter().filter(|o| super::super::semantic(&o.name)) {
        eligible(object)?;
    }
    let mut counts = vec![0usize; objects.len()];
    for (owner, object) in objects.iter().enumerate() {
        if !super::super::semantic(&object.name) {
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
    let mut strong = vec![Vec::new(); objects.len()];
    // Names are globally unique and sorted, and owner tags originate from
    // exact EXTERNAL definitions under the same spelling. Equality of counts
    // proves this selected subset is the complete raw namespace, including
    // absence of duplicate definitions, aliases and cross-owner collisions.
    for (index, (key, _)) in names.iter().enumerate() {
        let Some(owner) = names.owner(index).map(|o| o as usize) else {
            continue;
        };
        let object = objects.get(owner)?;
        if super::super::semantic(&object.name) {
            let keys = &mut strong[owner];
            keys.push(key);
            if keys.len() > counts[owner] {
                return None;
            }
        }
    }
    objects
        .iter()
        .zip(counts)
        .zip(strong)
        .map(|((object, count), keys)| {
            if !super::super::semantic(&object.name) {
                return Some(None);
            }
            if keys.len() != count {
                return None;
            }
            Some(Some(finish(object, keys, Vec::new())))
        })
        .collect()
}
