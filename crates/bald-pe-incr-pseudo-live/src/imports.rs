//! Activate only bare data names whose archive-order provider is recorded.
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_state::state::State;
use bald_relink_reason::Decline;
use std::collections::BTreeMap;

#[inline(always)]
pub fn activate(state: &mut State<'_>, requests: &[u128]) -> Result<Vec<u128>, Decline> {
    if requests.is_empty() || state.pseudo.is_none() {
        return Ok(Vec::new());
    }
    activate_present(state, requests)
}
#[inline(never)]
fn activate_present(state: &mut State<'_>, requests: &[u128]) -> Result<Vec<u128>, Decline> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let Some(bytes) = &state.pseudo else {
        return Ok(Vec::new());
    };
    let view = View::parse(bytes).ok_or("unreadable runtime pseudo-relocation ledger")?;
    let mut activated = BTreeMap::new();
    for &key in requests {
        if state.resolve_key(key).is_some() {
            continue;
        }
        let alias = view
            .aliases()
            .get(key)
            .ok_or("a requested auto-import has no archive-order proof")?;
        let value = state
            .resolve_key(alias.import)
            .ok_or("a new auto-import has no selected IAT provider")?;
        activated.insert(key, value);
        if state.resolve_key(alias.base).is_none() {
            activated.insert(alias.base, value);
        }
    }
    if activated.is_empty() {
        return Ok(Vec::new());
    }
    let aliases = view
        .aliases()
        .rows()
        .map(|mut alias| {
            if activated.contains_key(&alias.source) {
                alias.owned = true;
            }
            alias
        })
        .collect::<Vec<_>>();
    let next = view
        .rebind(&aliases)
        .ok_or("cannot activate auto-import ownership")?;
    let keys = activated.keys().copied().collect();
    for (key, value) in activated {
        state.add(key, value);
    }
    state.pseudo = Some(next);
    Ok(keys)
}
