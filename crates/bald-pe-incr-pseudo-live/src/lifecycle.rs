//! Exact scope changes activate or retire generated bindings and their IAT cells.
use bald_pe_incr_model::Resolved;
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_roots::Action;
use bald_pe_incr_state::state::State;
use bald_relink_reason::Decline;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Plan {
    pub retired_slots: Vec<(u128, u64)>,
    /// Sources whose canonical IAT must be selected, even without a relocation.
    pub requests: Vec<u128>,
    pub changed: Vec<u128>,
}
/// Scope comparisons trigger this work; ordinary body edits do not enumerate
/// generated aliases or loader descriptors.
// Keep absent-feature checks in the caller: entering the full repair routine
// needlessly faults in its code and stack on ordinary warm links.
#[inline(always)]
pub fn prepare(
    state: &mut State<'_>,
    affected: impl Iterator<Item = u128>,
    cache: bald_input_cache_state::CacheRead<'_>,
    pending: &mut Option<bald_pe_incr_source_state::Pending>,
) -> Result<Plan, Decline> {
    if state.pseudo.is_none() {
        return Ok(Plan::default());
    }
    prepare_present(state, affected, cache, pending)
}

#[inline(never)]
fn prepare_present(
    state: &mut State<'_>,
    affected: impl Iterator<Item = u128>,
    cache: bald_input_cache_state::CacheRead<'_>,
    pending: &mut Option<bald_pe_incr_source_state::Pending>,
) -> Result<Plan, Decline> {
    let affected: BTreeSet<_> = affected.collect();
    if affected.is_empty() || state.pseudo.is_none() {
        return Ok(Plan::default());
    }
    let view = View::parse(state.pseudo.as_deref().unwrap()).ok_or("unreadable auto-import provenance")?;
    let scopes = view.scopes().ok_or("missing exact auto-import source scopes")?;
    let aliases = view.aliases();
    let mut bases = BTreeSet::new();
    let mut imports = BTreeSet::new();
    for &key in &affected {
        if let Some(alias) = aliases.get(key) {
            bases.insert(alias.base);
            imports.insert(alias.import);
        }
        if view.provider_name(key).is_some() {
            imports.insert(key);
            bases.extend(aliases.rows().filter(|a| a.import == key).map(|a| a.base));
        }
    }
    let ordered_imports = bald_pe_incr_absolute::import_order::required(state, &bases, cache, pending)?;
    let used =
        |key| scopes.users(key).ok_or("unreadable auto-import reverse source scope").map(|users| !users.is_empty());
    let mut owned = BTreeMap::new();
    let mut needed_imports = ordered_imports;
    let mut plan = Plan::default();
    let mut values = BTreeMap::new();
    for base in bases {
        let alias = aliases.get(base).ok_or("an auto-import group has no canonical base proof")?;
        let real = !alias.owned && state.resolve_key(base).is_some();
        if real && needed_imports.contains(&alias.import) && state.resolve_key(alias.import).is_none() {
            plan.requests.push(base);
        }
        let need = if real {
            false
        } else {
            let mut need = false;
            for source in
                aliases.for_base(base).filter(|a| a.owned || state.resolve_key(a.source).is_none() || a.source == base)
            {
                let active = source.pinned || used(source.source)?;
                need |= active;
                if active && state.resolve_key(source.source).is_none() {
                    plan.requests.push(source.source);
                }
            }
            need
        };
        if need {
            needed_imports.insert(alias.import);
        }
        if !real && alias.owned != need {
            owned.insert(base, need);
        }
        if !real && !need {
            // Every generated spelling shares this allocation. Retiring only
            // the base leaves derived names pointing at the old IAT cell when
            // the loader later places the reactivated import elsewhere.
            for source in aliases.for_base(base).filter(|a| a.owned || a.source == base) {
                if state.resolve_key(source.source).is_some() {
                    values.insert(source.source, Resolved::Gone);
                    plan.changed.push(source.source);
                }
            }
        }
        if need && state.resolve_key(alias.import).is_none() {
            plan.requests.push(base);
        }
    }
    let generated = |import| -> Result<bool, Decline> {
        for source in aliases.rows().filter(|a| a.import == import) {
            let base = aliases.get(source.base).ok_or("an auto-import source has no base proof")?;
            let base_owned = owned.get(&base.source).copied().unwrap_or(base.owned);
            if base_owned && (source.source == source.base || source.owned) && (source.pinned || used(source.source)?) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    for import in imports {
        let rooted = state.roots.as_ref().is_some_and(|roots| {
            roots.for_key(import).any(|r| !matches!(r.action, Action::Selection | Action::Conditional))
                || roots.aliases_for(import).any(|r| aliases.get(r.key).is_none())
        });
        if needed_imports.contains(&import) || generated(import)? || used(import)? || rooted {
            continue;
        }
        if let Some(value) = state.resolve_key(import) {
            let Resolved::Address(rva) = value else {
                return Err("an auto-import IAT changed to a non-loader binding".into());
            };
            plan.retired_slots.push((import, rva));
            values.insert(import, Resolved::Gone);
        }
    }
    if !owned.is_empty() {
        let rows = aliases
            .rows()
            .map(|mut a| {
                if let Some(&value) = owned.get(&a.source) {
                    a.owned = value;
                }
                a
            })
            .collect::<Vec<_>>();
        state.pseudo = Some(view.rebind(&rows).ok_or("cannot update generated auto-import ownership")?);
    }
    for (key, value) in values {
        if let Some(roots) = &mut state.roots
            && roots.for_key(key).any(|root| matches!(root.action, bald_pe_incr_roots::Action::Alias(_)))
        {
            roots.suppress(key, true);
        }
        state.add(key, value);
    }
    Ok(plan)
}

/// The early generic archive guard can defer these loader names to the exact
/// transaction. Real archive definitions still retain their side-effect guard.
pub fn managed(state: &State<'_>, key: u128) -> bool {
    state.pseudo.as_deref().and_then(View::parse).is_some_and(|view| {
        view.scopes().is_some() && (view.aliases().get(key).is_some() || view.provider_name(key).is_some())
    })
}
