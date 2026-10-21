//! Replace only changed source scopes; stable body edits preserve the ledger.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_STATIC;
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_state::state::{State, name_key};
use bald_relink_reason::Decline;
use std::collections::{BTreeMap, BTreeSet};

/// Record the normal dependency edges and compare auto-import scopes in the
/// same symbol pass. No untouched source is opened to prove an affected name.
#[inline(always)]
pub fn refer(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
) -> Result<Vec<u128>, Decline> {
    if state.pseudo.is_some() {
        return refer_present(state, objects);
    }
    state.in_patch = objects.iter().map(|(index, _)| *index).collect();
    let mut refs = Vec::new();
    for (owner, object) in objects {
        let owner = u32::try_from(*owner).map_err(|_| "pseudo owner exceeds u32")?;
        for symbol in &object.symbols {
            if (symbol.section_number == 0 && symbol.storage_class != IMAGE_SYM_CLASS_STATIC)
                || bald_pe_incr_refs::policy::refers(object, symbol)
            {
                refs.push((name_key(object.symbol_name(symbol)), owner));
            }
        }
    }
    state.refer(refs);
    Ok(Vec::new())
}

#[inline(never)]
fn refer_present(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
) -> Result<Vec<u128>, Decline> {
    state.in_patch = objects.iter().map(|(index, _)| *index).collect();
    let view = state
        .pseudo
        .as_deref()
        .map(|bytes| View::parse(bytes).ok_or("unreadable runtime pseudo-relocation ledger"))
        .transpose()?;
    let scopes = view
        .map(|v| v.scopes().ok_or("missing exact auto-import source scopes"))
        .transpose()?;
    let mut refs = Vec::new();
    let mut updates = BTreeMap::new();
    let mut changed = BTreeSet::new();
    for (owner, object) in objects {
        let owner = u32::try_from(*owner).map_err(|_| "pseudo owner exceeds u32")?;
        let mut names = Vec::new();
        for symbol in &object.symbols {
            let refers = (symbol.section_number == 0
                && symbol.storage_class != IMAGE_SYM_CLASS_STATIC)
                || bald_pe_incr_refs::policy::refers(object, symbol);
            // Definitions also belong to the scope: removing a real provider
            // can restore an auto-import even when this owner has no sites.
            if !refers && (view.is_none() || symbol.storage_class == IMAGE_SYM_CLASS_STATIC) {
                continue;
            }
            let key = name_key(object.symbol_name(symbol));
            if refers {
                refs.push((key, owner));
            }
            if let Some(v) = view
                && (v.aliases().get(key).is_some() || v.provider_name(key).is_some())
            {
                names.push(key);
            }
        }
        if let Some(scopes) = scopes {
            names.sort_unstable();
            names.dedup();
            let old = if owner < scopes.count() {
                scopes
                    .owner(owner)
                    .ok_or("unreadable old auto-import source scope")?
            } else {
                // Appended owners already carry an empty placement detail.
                // A placed owner must still have its authenticated old scope.
                if state.objects.get(owner as usize).is_none_or(|o| {
                    !o.ranges.is_empty()
                        || o.detail.as_ref().is_some_and(|d| {
                            !d.sections.is_empty()
                                || !d.pinned.is_empty()
                                || !d.pdb_state.is_empty()
                        })
                }) {
                    return Err("a retained owner is missing its auto-import source scope".into());
                }
                Vec::new()
            };
            if names != old {
                let old = old.into_iter().collect::<BTreeSet<_>>();
                let new = names.iter().copied().collect::<BTreeSet<_>>();
                changed.extend(old.symmetric_difference(&new).copied());
                updates.insert(owner, names);
            }
        }
    }
    let next = if let (Some(view), Some(scopes)) = (view, scopes)
        && (!updates.is_empty() || scopes.count() as usize != state.objects.len())
    {
        let count =
            u32::try_from(state.objects.len()).map_err(|_| "pseudo owner count exceeds u32")?;
        let scopes = scopes
            .replace(count, &updates)
            .ok_or("cannot replace auto-import source scopes")?;
        Some(
            view.rebind_scopes(&scopes)
                .ok_or("cannot publish auto-import source scopes")?,
        )
    } else {
        None
    };
    state.refer(refs);
    if let Some(next) = next {
        state.pseudo = Some(next);
    }
    Ok(changed.into_iter().collect())
}
