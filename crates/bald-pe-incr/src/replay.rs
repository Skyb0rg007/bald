//! Retry a placement request with only its proved unchanged callers added.
use crate::{Miss, Patched};
use bald_pe_incr_live_users::source::{Input, Sources};
use bald_pe_incr_pdb::PdbInput;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(crate) struct Output<'a> {
    pub bytes: &'a [u8],
    pub chunks: std::cell::OnceCell<Vec<u128>>,
}

pub fn request(state: &bald_pe_incr_state::state::State, binding: u128) -> Option<Vec<Input>> {
    let users = bald_pe_incr_live_users::users(state, binding)?;
    if users.rooted {
        return None;
    }
    let inputs = users
        .objects
        .into_iter()
        .filter(|oi| !state.in_patch.contains(&(*oi as usize)))
        .map(|oi| Input::recorded(state, oi))
        .collect::<Option<Vec<_>>>()?;
    (!inputs.is_empty()).then_some(inputs)
}

/// All changed synthetic bindings must either have their exact users in this
/// transaction or request them before any patch is published.
pub fn bindings(state: &bald_pe_incr_state::state::State, keys: &[u128]) -> Result<(), Miss> {
    let mut inputs = BTreeMap::new();
    for &key in keys {
        if let Some(users) = state.guard.as_ref().and_then(|g| g.pending.get(&key)) {
            for &oi in users
                .iter()
                .filter(|&&oi| !state.in_patch.contains(&(oi as usize)))
            {
                let input = Input::recorded(state, oi)
                    .ok_or("unresolved metadata user has no recorded owner")?;
                inputs.insert(input.name.clone(), input);
            }
        }
        if state.movable(key) {
            continue;
        }
        let Some(users) = request(state, key) else {
            return Err(Miss::from(bald_relink_reason::Decline::new(
                bald_relink_reason::Kind::Capability,
                "a changed generated binding has an external or unproved root",
            )));
        };
        for input in users {
            inputs.insert(input.name.clone(), input);
        }
    }
    if inputs.is_empty() {
        return Ok(());
    }
    let mut miss = Miss::from("generated bindings need their recorded consumers");
    miss.replay = Some(inputs.into_values().collect());
    Err(miss)
}

pub fn patch<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    removed: &[String],
    output: &[u8],
    pdb: Option<PdbInput<'_>>,
    resolve: &dyn Fn(&str) -> String,
    phase: &mut dyn FnMut(&str),
) -> Result<Patched, Miss> {
    let source = Output {
        bytes: output,
        chunks: std::cell::OnceCell::new(),
    };
    let mut forced = std::collections::BTreeSet::new();
    let mut miss = match crate::once(encoded, changed, &forced, removed, &source, pdb, phase) {
        Ok(patch) => return Ok(patch),
        Err(miss) => miss,
    };
    if miss.replay.is_none() {
        return Err(miss);
    }
    let mut expanded: BTreeMap<String, Cow<'_, [u8]>> = changed
        .iter()
        .map(|(name, data)| (name.clone(), Cow::Borrowed(data.as_ref())))
        .collect();
    let mut sources = Sources::default();
    loop {
        let Some(inputs) = miss.replay.take() else {
            return Err(miss);
        };
        let mut added = false;
        for input in inputs {
            if !forced.insert(input.name.clone()) {
                continue;
            }
            let bytes = sources.load(&input, changed, resolve).map_err(Miss::from)?;
            expanded.insert(input.name, Cow::Owned(bytes));
            added = true;
        }
        // Each retry adds a new recorded owner; a repeated request cannot
        // spin or silently ignore an unproved root.
        if !added {
            return Err(miss);
        }
        phase("pe-replay-users");
        match crate::once(encoded, &expanded, &forced, removed, &source, pdb, phase) {
            Ok(patch) => return Ok(patch),
            Err(next) => miss = next,
        }
    }
}
