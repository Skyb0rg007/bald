//! Prove that an object edit preserves COMDAT selection.
use bald_coff::CoffObject;
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::SectionState;
use bald_pe_incr_state::state::{State, name_key};
use rustc_hash::FxHashMap;

fn skipped(object: &CoffObject<'_>, si: usize) -> bool {
    let name = object.section_name_at(si);
    object.is_droppable_section(si)
        || name.starts_with(b".debug$")
        || name == b".drectve"
        || name.starts_with(b".llvm")
        // Guard metadata becomes the image's guard tables.
        || [b".gfids$".as_slice(), b".giats$", b".gljmp$", b".gehcont$"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Whether the section at `si` goes in this link: `Some(true)` placed,
/// `Some(false)` a COMDAT another object provides, `None` not linked.
pub fn selection(
    object: &CoffObject<'_>,
    roles: &[Option<Comdat<'_>>],
    keys: &[Vec<u8>],
    old: &FxHashMap<&[u8], &SectionState>,
    own: &rustc_hash::FxHashSet<u128>,
    state: &State,
) -> Result<Vec<Option<bool>>, bald_relink_reason::Decline> {
    let n = object.sections.len();
    let mut keep = vec![None; n];
    for si in 0..n {
        if skipped(object, si) {
            continue;
        }
        // Becoming a unique COMDAT changes duplicate policy. Revalidate even
        // if the definition's canonical entry is now a thunk to a moved body.
        if let Some(Comdat::Leader { key, selection }) = roles[si]
            && selection == bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES
            && !old.contains_key(keys[si].as_slice())
            && own.contains(&name_key(key))
        {
            return Err(format!("{} changes a shared COMDAT's selection policy", object.name).into());
        }
        keep[si] = match roles[si] {
            Some(Comdat::Discarded) => None,
            Some(Comdat::Associative { .. } | Comdat::LocalOnlyAssociative { .. }) => continue,
            // A COMDAT stays its object's if it was before, under its own
            // name or as a plain definition rustc has since made one.
            Some(Comdat::Leader { key, .. }) => Some(
                old.contains_key(keys[si].as_slice())
                    || state.resolve(key).is_none()
                    || own.contains(&bald_pe_incr_state::state::name_key(key)),
            ),
            _ => Some(true),
        };
    }
    for _ in 0..n {
        let mut progress = false;
        for si in 0..n {
            if let Some(Comdat::Associative { parent } | Comdat::LocalOnlyAssociative { parent }) = roles[si]
                && keep[si].is_none()
                && !skipped(object, si)
                && let Some(parent) = keep[parent.index()]
            {
                keep[si] = Some(parent);
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }
    Ok(keep)
}
