//! Retire exact contributor edges, retaining targets justified elsewhere.
use crate::metadata;
use bald_coff::CoffObject;
use bald_pe_guard_proof::Rows;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;
use bald_pe_incr_synthetic::Guard;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Delta {
    pub added: BTreeSet<u32>,
    pub removed: BTreeSet<u32>,
}

fn difference(old: &[u32], new: &[u32], changes: &mut BTreeMap<u32, i64>) {
    let (mut a, mut b) = (0, 0);
    while a < old.len() || b < new.len() {
        match (old.get(a), new.get(b)) {
            (Some(&x), Some(&y)) if x == y => {
                a += 1;
                b += 1;
            }
            (Some(&x), Some(&y)) if x < y => {
                *changes.entry(x).or_default() -= 1;
                a += 1;
            }
            (Some(&x), None) => {
                *changes.entry(x).or_default() -= 1;
                a += 1;
            }
            (_, Some(&y)) => {
                *changes.entry(y).or_default() += 1;
                b += 1;
            }
            (None, None) => break,
        }
    }
}

pub fn update_kind(
    guard: &mut Guard<'_>,
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    metadata: &[[Vec<usize>; 5]],
    kind: usize,
) -> Result<Delta, String> {
    let mut delta = Delta::default();
    let initial = guard
        .proof
        .table(kind)
        .ok_or("guard contributor directory is malformed")?;
    let mut changes = BTreeMap::new();
    for (((oi, object), layout), rows) in objects.iter().zip(layouts).zip(metadata) {
        let mut values = if guard.active & (1 << kind) != 0 {
            metadata::values(state, object, layout, &rows[kind], kind, guard)?
        } else {
            Vec::new()
        };
        if kind == 0 && guard.active & 1 != 0 {
            for iat in metadata::values(state, object, layout, &rows[1], 1, guard)? {
                if let Ok(at) = guard.delay.binary_search_by_key(&iat, |row| row.0) {
                    values.push(guard.delay[at].1);
                }
            }
        }
        values.sort_unstable();
        let new = Rows::sorted(&values);
        let original = initial
            .owner(*oi as u32)
            .ok_or("guard contributor extent is malformed")?;
        let old = guard.owners[kind].get(&(*oi as u32)).unwrap_or(&original);
        if old.same(&new) {
            continue;
        }
        let old = old
            .values()
            .ok_or("guard contributor rows failed their committed identity")?;
        difference(&old, &values, &mut changes);
        if new.same(&original) {
            guard.owners[kind].remove(&(*oi as u32));
        } else {
            guard.owners[kind].insert(*oi as u32, new);
        }
    }
    if kind == 0
        && guard.active & 1 != 0
        && let Some(roots) = &state.roots
    {
        let mut values = Vec::new();
        for root in roots.all() {
            if !matches!(
                root.action,
                bald_pe_incr_roots::Action::Entry | bald_pe_incr_roots::Action::Export(_)
            ) {
                continue;
            }
            let executable = |out: &bald_pe_incr_model::OutputState| {
                out.chars & bald_coff_types::IMAGE_SCN_MEM_EXECUTE != 0
            };
            let rva = match state.resolve_key(root.key) {
                Some(bald_pe_incr_model::Resolved::Defined { rva, out })
                    if state.outputs.get(out as usize).is_some_and(executable) =>
                {
                    Some(rva)
                }
                Some(bald_pe_incr_model::Resolved::Address(rva))
                    if state.outputs.iter().any(|out| {
                        executable(out) && rva >= out.rva && rva < out.rva.saturating_add(out.size)
                    }) =>
                {
                    Some(rva)
                }
                _ => None,
            };
            if let Some(rva) = rva {
                values.push(u32::try_from(rva).map_err(|_| "guard root RVA exceeds PE limits")?);
            }
        }
        values.sort_unstable();
        let new = Rows::sorted(&values);
        let original = initial
            .owner(u32::MAX)
            .ok_or("guard root extent is malformed")?;
        let old = guard.owners[kind].get(&u32::MAX).unwrap_or(&original);
        if !old.same(&new) {
            let old = old.values().ok_or("guard root identity failed")?;
            difference(&old, &values, &mut changes);
            if new.same(&original) {
                guard.owners[kind].remove(&u32::MAX);
            } else {
                guard.owners[kind].insert(u32::MAX, new);
            }
        }
    }
    changes.retain(|_, count| *count != 0);
    let keys: Vec<u32> = changes.keys().copied().collect();
    let counts = initial
        .counts(&keys)
        .ok_or("guard target-count index is malformed")?;
    for ((rva, change), initial) in changes.into_iter().zip(counts) {
        let old = guard.counts[kind].get(&rva).copied().unwrap_or(initial);
        let new = u32::try_from(i64::from(old) + change)
            .map_err(|_| "guard contributor count is inconsistent")?;
        if new == initial {
            guard.counts[kind].remove(&rva);
        } else {
            guard.counts[kind].insert(rva, new);
        }
        if old == 0 && new != 0 {
            delta.added.insert(rva);
        }
        if old != 0 && new == 0 {
            delta.removed.insert(rva);
        }
    }
    Ok(delta)
}
