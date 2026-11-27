use crate::{Miss, Patched};
use bald_pe_incr_live_users::source::{Input, Sources};
use bald_pe_incr_pdb::PdbInput;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub struct Output<'a, 'c> {
    /// GNU patches may append DLL descriptors; LLD requires discovery proof.
    pub append_import_dlls: bool,
    /// Strict LLD duplicate-weak diagnostics must retain private target identity.
    pub weak_duplicate_diagnostics: bool,
    /// Caller-proved loose CGU additions; thin dependencies cannot create them.
    pub added_units: Option<Vec<String>>,
    pub removed_paths: Vec<String>,
    pub selected: Option<bald_pe_incr_selection::Selected<'a>>,
    pub(crate) bytes: &'a [u8],
    pub(crate) chunks: std::cell::OnceCell<Vec<u128>>,
    pub(crate) cache: bald_input_cache_state::CacheRead<'c>,
}

impl<'a, 'c> Output<'a, 'c> {
    pub fn new(bytes: &'a [u8], cache: bald_input_cache_state::CacheRead<'c>) -> Self {
        Self {
            append_import_dlls: false,
            weak_duplicate_diagnostics: false,
            bytes,
            added_units: None,
            removed_paths: Vec::new(),
            selected: None,
            cache,
            chunks: std::cell::OnceCell::new(),
        }
    }
}
/// All changed synthetic bindings must either have their exact users in this
/// transaction or request them before any patch is published.
pub(crate) fn bindings(state: &bald_pe_incr_state::state::State, keys: &[u128]) -> Result<(), Miss> {
    let mut inputs = BTreeMap::new();
    for &key in keys {
        if let Some(users) = state.guard.as_ref().and_then(|g| g.pending.get(&key)) {
            for &oi in users.iter().filter(|&&oi| {
                !state.in_patch.contains(&(oi as usize))
                    && !(state.pseudo.is_some()
                        && bald_coff_types::SyntheticObject::AutoImport.is(&state.objects[oi as usize].name))
            }) {
                let input = Input::recorded(state, oi).ok_or("unresolved metadata user has no recorded owner")?;
                inputs.insert(input.name.clone(), input);
            }
        }
        if let Some(roots) = &state.roots
            && !roots.suppressed(key)
        {
            for root in roots.for_key(key) {
                if let bald_pe_incr_roots::Action::BoundarySource { owner, .. }
                | bald_pe_incr_roots::Action::SectionBoundary { owner, .. } = root.action
                    && !state.in_patch.contains(&(owner as usize))
                    && !(state.pseudo.is_some()
                        && bald_coff_types::SyntheticObject::AutoImport.is(&state.objects[owner as usize].name))
                {
                    let input = Input::recorded(state, owner).ok_or("private boundary has no recorded source")?;
                    inputs.insert(input.name.clone(), input);
                }
            }
        }
        if state.movable(key) {
            continue;
        }
        let Some(users) = bald_pe_incr_live_users::source::request(state, key) else {
            return Err(Miss::from(bald_relink_reason::Decline::new(
                bald_relink_reason::Kind::Capability,
                format!(
                    "a changed generated binding {key:032x} has an external or unproved root: {:?}",
                    state.roots.as_ref().map(|roots| roots.for_key(key).map(|r| r.action).collect::<Vec<_>>())
                ),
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
    source: Output<'_, '_>,
    pdb: Option<PdbInput<'_>>,
    resolve: &dyn Fn(&str) -> String,
    phase: &mut dyn FnMut(&str),
) -> Result<Patched, Miss> {
    let mut forced = std::collections::BTreeSet::new();
    let mut miss = match crate::once(encoded, changed, &forced, removed, &source, pdb, phase) {
        Ok(patch) => return Ok(patch),
        Err(miss) => miss,
    };
    if miss.replay.is_none() {
        return Err(miss);
    }
    let mut expanded: BTreeMap<String, Cow<'_, [u8]>> =
        changed.iter().map(|(name, data)| (name.clone(), Cow::Borrowed(data.as_ref()))).collect();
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
