//! Replay only the aliases indexed by a changed terminal provider.
use bald_pe_incr_state::state::State;
use std::collections::{BTreeSet, VecDeque};

#[inline(always)]
pub fn update(state: &mut State, changed: impl Iterator<Item = u128>) -> Result<Vec<u128>, String> {
    if state
        .roots
        .as_ref()
        .is_none_or(|roots| !roots.has_aliases())
    {
        return Ok(Vec::new());
    }
    update_present(state, changed)
}
#[inline(never)]
fn update_present(
    state: &mut State,
    changed: impl Iterator<Item = u128>,
) -> Result<Vec<u128>, String> {
    let roots = state.roots.as_ref().unwrap();
    let mut pending: VecDeque<_> = changed
        .filter(|&key| roots.aliases_for(key).next().is_some())
        .collect();
    let mut visited = BTreeSet::new();
    let mut moved = Vec::new();
    while let Some(target) = pending.pop_front() {
        if !visited.insert(target) {
            continue;
        }
        let aliases: Vec<_> = state
            .roots
            .as_ref()
            .unwrap()
            .aliases_for(target)
            .map(|root| root.key)
            .collect();
        if aliases.is_empty() {
            continue;
        }
        let value = state
            .resolve_key(target)
            .ok_or("an alias lost its terminal provider")?;
        for alias in aliases {
            // Its committed election forest owns this edge now. The exact
            // active public fallback frontier updates it after placement.
            if state.weak_binding(alias) {
                continue;
            }
            let offset = state
                .roots
                .as_ref()
                .and_then(|r| r.boundary(alias))
                .map_or(0, |(_, offset)| u64::from(offset));
            if state.roots.as_ref().is_some_and(|r| {
                r.private_size(target).is_some_and(|size| {
                    if r.owned_boundary(alias) {
                        offset > u64::from(size)
                    } else {
                        offset >= u64::from(size)
                    }
                })
            }) {
                return Err("private boundary has no backing at its offset".into());
            }
            let value = match value {
                bald_pe_incr_model::Resolved::Defined { rva, out } => {
                    bald_pe_incr_model::Resolved::Defined {
                        rva: rva
                            .checked_add(offset)
                            .ok_or("boundary coordinate overflows")?,
                        out,
                    }
                }
                bald_pe_incr_model::Resolved::Address(rva) => {
                    bald_pe_incr_model::Resolved::Address(
                        rva.checked_add(offset)
                            .ok_or("boundary coordinate overflows")?,
                    )
                }
                bald_pe_incr_model::Resolved::Absolute(value) => {
                    bald_pe_incr_model::Resolved::Absolute(
                        value
                            .checked_add(offset)
                            .ok_or("boundary coordinate overflows")?,
                    )
                }
                bald_pe_incr_model::Resolved::Gone => {
                    return Err("an alias lost its terminal provider".into());
                }
            };
            if state.resolve_key(alias) == Some(value) {
                continue;
            }
            if visited.contains(&alias) {
                return Err("cyclic current alias dependency".into());
            }
            state.add(alias, value);
            moved.push(alias);
            pending.push_back(alias);
        }
    }
    Ok(moved)
}
