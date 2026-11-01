//! Retire generated auto-import ownership before a real definition is placed.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_incr_model::Resolved;
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_state::state::{State, name_key};
use bald_relink_reason::Decline;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Definitions {
    // Current generated dependents and the actual input definition they follow.
    targets: BTreeMap<u128, u128>,
}
impl Definitions {
    #[inline(always)]
    pub fn keys(&self) -> Vec<u128> {
        if self.targets.is_empty() {
            return Vec::new();
        }
        self.keys_present()
    }
    #[inline(never)]
    fn keys_present(&self) -> Vec<u128> {
        self.targets.keys().copied().collect()
    }
    #[inline(always)]
    pub fn apply(&self, state: &mut State<'_>, required: bool) -> Result<Vec<u128>, Decline> {
        if self.targets.is_empty() {
            return Ok(Vec::new());
        }
        self.apply_present(state, required)
    }
    #[inline(never)]
    fn apply_present(&self, state: &mut State<'_>, required: bool) -> Result<Vec<u128>, Decline> {
        let mut changed = Vec::with_capacity(self.targets.len());
        for (&source, &target) in &self.targets {
            let Some(value) = state.resolve_key(target) else {
                if !required {
                    continue;
                }
                return Err("an auto-import replacement has no selected provider".into());
            };
            state.add(source, value);
            changed.push(source);
        }
        Ok(changed)
    }
}

/// The caller proves exact consumers before placing any contribution. A retry
/// starts from the original state, so neither suppressed roots nor provenance
/// updates can escape an unsuccessful transaction.
// Keep absent-feature checks in the caller: entering the full repair routine
// needlessly faults in its code and stack on ordinary warm links.
#[inline(always)]
pub fn prepare(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    prior_absolute: &[(usize, u128)],
    absolute_values: &[(u128, Resolved)],
) -> Result<Definitions, Decline> {
    if state.pseudo.is_none() {
        return Ok(Definitions::default());
    }
    prepare_present(state, objects, prior_absolute, absolute_values)
}

#[inline(never)]
fn prepare_present(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    prior_absolute: &[(usize, u128)],
    absolute_values: &[(u128, Resolved)],
) -> Result<Definitions, Decline> {
    let Some(bytes) = &state.pseudo else {
        return Ok(Definitions::default());
    };
    let view = View::parse(bytes).ok_or("unreadable runtime pseudo-relocation ledger")?;
    let aliases = view.aliases();
    if aliases.rows().len() == 0 {
        return Ok(Definitions::default());
    }
    let mut definitions = BTreeMap::new();
    let mut provided: BTreeSet<_> =
        absolute_values.iter().filter_map(|&(key, value)| (value != Resolved::Gone).then_some(key)).collect();
    for (_, object) in objects {
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                || !(symbol.section_number > 0 || symbol.section_number == IMAGE_SYM_ABSOLUTE || symbol.value != 0)
            {
                continue;
            }
            let key = name_key(object.symbol_name(symbol));
            if let Some(alias) = aliases.get(key) {
                provided.insert(key);
                if alias.owned {
                    definitions.insert(key, key);
                }
            }
        }
    }
    let mut restored = BTreeMap::new();
    for (owner, _) in objects {
        let Some(detail) = state.objects.get(*owner).and_then(|object| object.detail.as_ref()) else {
            continue;
        };
        for key in detail
            .pinned
            .iter()
            .map(|pin| pin.key)
            .chain(prior_absolute.iter().filter_map(|&(prior, key)| (prior == *owner).then_some(key)))
        {
            let Some(alias) = aliases.get(key) else {
                continue;
            };
            if alias.owned || provided.contains(&alias.source) {
                continue;
            }
            // This owner actually supplied the prior real definition. Merely
            // omitting an undefined mention cannot resurrect a generated alias.
            restored.insert(alias.source, if alias.source == alias.base { alias.import } else { alias.base });
        }
    }
    if definitions.is_empty() && restored.is_empty() {
        return Ok(Definitions::default());
    }
    let mut targets = BTreeMap::new();
    for (&source, &target) in &restored {
        if aliases.get(source).is_some_and(|alias| alias.source == alias.base) {
            for dependent in aliases.for_base(source).filter(|alias| alias.owned) {
                targets.insert(dependent.source, target);
            }
        }
        targets.insert(source, target);
    }
    for &key in definitions.keys() {
        if aliases.get(key).is_some_and(|alias| alias.source == alias.base) {
            for dependent in aliases.for_base(key).filter(|alias| alias.owned) {
                targets.insert(dependent.source, key);
            }
        }
    }
    // A real definition of a derived source overrides propagation from its base.
    targets.extend(definitions.iter().map(|(&source, &target)| (source, target)));
    let rows = aliases
        .rows()
        .map(|mut alias| {
            if restored.contains_key(&alias.source) {
                alias.owned = true;
            }
            if definitions.contains_key(&alias.source) {
                alias.owned = false;
            }
            alias
        })
        .collect::<Vec<_>>();
    let scopes = view.scopes().ok_or("generated bindings lack exact source scopes")?;
    let mut numeric = BTreeMap::new();
    for &key in targets.keys() {
        let alias = aliases.get(key).ok_or("generated binding lacks an alias proof")?;
        let sources: Vec<_> = if alias.source == alias.base {
            aliases.for_base(alias.base).map(|a| a.source).collect()
        } else {
            vec![key]
        };
        let mut users = BTreeSet::new();
        for source in sources {
            users.extend(scopes.users(source).ok_or("unreadable generated binding source scope")?);
        }
        numeric.insert(key, users.into_iter().collect::<Vec<_>>());
    }
    let next = view.rebind(&rows).ok_or("cannot retire generated auto-import ownership")?;
    if let Some(roots) = &mut state.roots {
        roots.numeric_users.get_or_insert_with(Default::default).extend(numeric);
    }
    for &key in targets.keys() {
        if let Some(roots) = &mut state.roots
            && roots.for_key(key).any(|root| matches!(root.action, bald_pe_incr_roots::Action::Alias(_)))
        {
            roots.suppress(key, true);
        }
    }
    // The normal placer must see an unbound new definition, rather than the
    // old generated IAT alias being mistaken for another input's definition.
    for &key in definitions.keys() {
        state.add(key, Resolved::Gone);
    }
    state.pseudo = Some(next);
    Ok(Definitions { targets })
}

/// Generated source aliases still follow a base after a real definition wins.
/// The reverse base index limits work to definitions this transaction placed.
// Keep absent-feature checks in the caller: entering the full repair routine
// needlessly faults in its code and stack on ordinary warm links.
#[inline(always)]
pub fn propagate(state: &mut State<'_>, bases: impl Iterator<Item = u128>) -> Result<Vec<u128>, Decline> {
    if state.pseudo.is_none() {
        return Ok(Vec::new());
    }
    propagate_present(state, bases)
}

#[inline(never)]
fn propagate_present(state: &mut State<'_>, bases: impl Iterator<Item = u128>) -> Result<Vec<u128>, Decline> {
    let Some(bytes) = &state.pseudo else {
        return Ok(Vec::new());
    };
    let view = View::parse(bytes).ok_or("unreadable runtime pseudo-relocation ledger")?;
    let aliases = view.aliases();
    let mut changes = BTreeMap::new();
    for base in bases {
        if !aliases.get(base).is_some_and(|alias| alias.base == base && !alias.owned) {
            continue;
        }
        let value = state.resolve_key(base).ok_or("real auto-import base lost its definition")?;
        for alias in aliases.for_base(base).filter(|alias| alias.owned) {
            if state.resolve_key(alias.source) != Some(value) {
                changes.insert(alias.source, value);
            }
        }
    }
    let keys = changes.keys().copied().collect();
    for (key, value) in changes {
        state.add(key, value);
    }
    Ok(keys)
}

/// Real providers of managed aliases own storage independently of sections.
pub fn live_outputs(state: &State<'_>) -> Vec<u32> {
    let Some(view) = state.pseudo.as_deref().and_then(View::parse) else {
        return Vec::new();
    };
    view.aliases()
        .rows()
        .filter(|a| a.source == a.base && !a.owned)
        .filter_map(|a| match state.resolve_key(a.source) {
            Some(Resolved::Defined { out, .. }) => Some(out),
            _ => None,
        })
        .collect()
}

#[derive(Default)]
pub struct Publics {
    pub values: Vec<(Vec<u8>, u64, u32)>,
    pub retired: Vec<u128>,
}
/// Public aliases in replayed inputs follow their current selected provider.
pub fn publics(state: &State<'_>, objects: &[(usize, CoffObject<'_>)]) -> Publics {
    let Some(view) = state.pseudo.as_deref().and_then(View::parse) else {
        return Publics::default();
    };
    let mut names = BTreeSet::new();
    let mut retired = BTreeSet::new();
    for (_, object) in objects {
        for symbol in &object.symbols {
            if !matches!(
                symbol.storage_class,
                IMAGE_SYM_CLASS_EXTERNAL | bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
            ) {
                continue;
            }
            let name = object.symbol_name(symbol);
            if view.aliases().get(name_key(name)).is_some() {
                retired.insert(name_key(name));
            }
            if view.aliases().get(name_key(name)).is_some_and(|alias| {
                alias.source == alias.base && alias.owned
                    || alias.source != alias.base
                        && matches!(state.resolve_key(alias.base), Some(Resolved::Defined { .. }))
            }) {
                names.insert(name.to_vec());
            }
        }
    }
    for alias in view.aliases().rows().filter(|alias| alias.source == alias.base && alias.owned) {
        if let Some(name) = view.provider_name(alias.import).and_then(|name| name.strip_prefix(b"__imp_")) {
            names.insert(name.to_vec());
            retired.insert(alias.source);
        }
    }
    let publics = names
        .into_iter()
        .filter_map(|name| {
            let (rva, out) = match state.resolve(&name)? {
                Resolved::Defined { rva, out } => (rva, out),
                Resolved::Address(rva) => {
                    let out = state.outputs.iter().position(|o| o.rva <= rva && rva < o.rva + o.size)?;
                    (rva, out as u32)
                }
                Resolved::Absolute(_) | Resolved::Gone => return None,
            };
            Some((name, rva, out))
        })
        .collect();
    Publics { values: publics, retired: retired.into_iter().collect() }
}
