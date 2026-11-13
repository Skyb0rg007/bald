//! GNU archive selection can retain an IAT before a later ABS definition.
use crate::facts::key;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRead;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_provider_facts::codec;
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_source_state::Pending;
use bald_pe_incr_state::state::State;
use bald_relink_reason::Decline;
use bald_relink_reuse::Session;
use std::collections::BTreeSet;

pub fn record(
    session: &Session,
    generation: [u8; 16],
    objects: &[CoffObject<'_>],
    imports: &[(u128, u128, Vec<u8>, u32)],
    gnu: bool,
) {
    if imports.is_empty() {
        return;
    }
    let mut ranks = vec![u8::from(gnu)];
    if gnu {
        ranks.extend(objects.iter().flat_map(|object| object.origin.rank().to_le_bytes()));
        for &(_, import, _, rank) in imports {
            session.record(key(generation, b"import-rank", import), &rank.to_le_bytes());
        }
    }
    session.record_owned(key(generation, b"import-order", 0), ranks);
}

/// This runs only after an exact generated-source scope changes. A body edit
/// neither opens the derived store nor walks another source owner's symbols.
pub fn required(
    state: &State<'_>,
    bases: &BTreeSet<u128>,
    cache: CacheRead<'_>,
    pending: &mut Option<Pending>,
) -> Result<BTreeSet<u128>, Decline> {
    let mut needed = BTreeSet::new();
    let view = state.pseudo.as_deref().and_then(View::parse).ok_or("unreadable import-order aliases")?;
    let aliases = view.aliases();
    // Only late ABS overrides need this order proof. COMMON and section
    // providers retain the existing lifecycle until their cold import policy
    // follows GNU chronology too.
    if !bases.iter().any(|&base| {
        aliases.get(base).is_some_and(|a| !a.owned) && matches!(state.resolve_key(base), Some(Resolved::Absolute(_)))
    }) {
        return Ok(needed);
    }
    Pending::ensure(cache, pending).ok_or("import-order facts have no derived store")?;
    let pending = pending.as_ref().unwrap();
    let ranks = pending.retained(key(state.generation, b"import-order", 0)).ok_or("missing import-order facts")?;
    if ranks.as_ref() == [0] {
        return Ok(needed);
    }
    if ranks.first() != Some(&1) || !(ranks.len() - 1).is_multiple_of(4) {
        return Err("unreadable import-order facts".into());
    }
    let rank = |owner: u32| -> Result<u32, Decline> {
        let at = 1 + owner as usize * 4;
        let bytes = ranks.get(at..at + 4).ok_or("new source has no original GNU scan position")?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    };
    let scopes = view.scopes().ok_or("missing exact import-order source scopes")?;
    for &base in bases {
        let alias = aliases.get(base).ok_or("missing canonical import-order alias")?;
        if alias.owned || !matches!(state.resolve_key(base), Some(Resolved::Absolute(_))) {
            continue;
        }
        let frontier = pending
            .retained(key(state.generation, b"import-rank", alias.import))
            .ok_or("missing GNU import archive position")?;
        let frontier = u32::from_le_bytes(frontier.as_ref().try_into().map_err(|_| "invalid import archive position")?);
        if frontier == u32::MAX {
            return Err("GNU import archive position was not recorded".into());
        }
        let selection = pending
            .retained(key(state.generation, b"definers", base))
            .and_then(|bytes| codec::decode_selection(&bytes))
            .ok_or("missing exact import-order provider facts")?;
        let mut provided = false;
        for row in &selection.rows {
            provided |= rank(row.owner)? <= frontier;
        }
        if provided {
            continue;
        }
        // A fallback declaration is activated after ordinary extraction. Only
        // a direct bare-name reference (or explicit root) can pull this member
        // before the late real provider arrives.
        let mut used = alias.pinned;
        for owner in scopes.users(base).ok_or("unreadable import-order source users")? {
            if !selection.rows.iter().any(|row| row.owner == owner) && rank(owner)? <= frontier {
                used = true;
            }
        }
        if used {
            needed.insert(alias.import);
        }
    }
    Ok(needed)
}
