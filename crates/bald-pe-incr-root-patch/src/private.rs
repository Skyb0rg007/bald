//! Keep empty boundary definitions and their backing private sections connected.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_incr_model::{Resolved, keys};
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_roots::Action;
use bald_pe_incr_state::state::{State, name_key};
use std::collections::BTreeMap;

fn symbols(object: &CoffObject<'_>, rules: &[bald_pe_incr_roots::Root]) -> Vec<Option<usize>> {
    let mut index = None;
    rules
        .iter()
        .map(|rule| {
            let (Action::BoundarySource { symbol, .. } | Action::SectionBoundary { symbol, .. }) =
                rule.action
            else {
                unreachable!()
            };
            let matches = |i: usize| {
                object.symbols.get(i).is_some_and(|s| {
                    s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && s.section_number > 0
                        && name_key(object.symbol_name(s)) == rule.key
                })
            };
            if let Some(i) = symbol.map(|i| i as usize).filter(|&i| matches(i)) {
                return Some(i);
            }
            let names = index.get_or_insert_with(|| {
                object
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0
                    })
                    .map(|(i, s)| (name_key(object.symbol_name(s)), i))
                    .collect::<BTreeMap<_, _>>()
            });
            names.get(&rule.key).copied()
        })
        .collect()
}
pub(super) fn section_hash(
    object: &CoffObject<'_>,
    roles: &[Option<bald_pe_comdat::Comdat<'_>>],
    si: usize,
) -> u128 {
    let ordinal = if keys::numbered(roles[si]) {
        (0..si)
            .filter(|&before| {
                object.section_name_at(before) == object.section_name_at(si)
                    && keys::numbered(roles[before])
            })
            .count()
    } else {
        0
    };
    name_key(&keys::section_key(object, roles, si, ordinal))
}

#[inline(always)]
pub fn prepare(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
) -> Result<Vec<u128>, String> {
    if state
        .roots
        .as_ref()
        .is_none_or(|r| !r.has_boundary_sources())
    {
        return Ok(Vec::new());
    }
    prepare_present(state, objects)
}

#[inline(never)]
fn prepare_present(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
) -> Result<Vec<u128>, String> {
    let mut changed = Vec::new();
    for (oi, object) in objects {
        let roots = state.roots.as_ref().unwrap();
        let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
        let lookup =
            |name: &[u8]| bald_pe_incr_model::output_named(&state.outputs, &state.merges, name);
        let mut checked = std::collections::BTreeSet::new();
        for rule in roots.sources_for_owner(*oi as u32) {
            if let Action::Topology {
                output,
                alignment,
                shape,
                ..
            } = rule.action
            {
                let output = u32::from(output);
                if bald_pe_incr_boundary_proof::shape(object, &roles, output, alignment, lookup)
                    != shape
                {
                    return Err("private boundary ordering or alignment residues changed".into());
                }
                checked.insert(output);
            }
        }
        // Newly appended owners have no immutable topology row. Check only the
        // namespaces they actually mention, through a direct root-key lookup.
        for si in 0..object.sections.len() {
            let Some(output) = lookup(object.section_name_at(si)) else {
                continue;
            };
            if roots
                .for_key(bald_pe_incr_boundary_proof::output_key(output))
                .any(|r| r.action == Action::Unknown)
            {
                return Err(
                    "a private boundary needs its current padding or adjacency proof".into(),
                );
            }
            if !checked.insert(output) {
                continue;
            }
            if roots
                .for_key(bald_pe_incr_boundary_proof::output_key(output))
                .any(|r| matches!(r.action, Action::TopologyOutput { .. }))
            {
                return Err("a new owner changes a private boundary's namespace".into());
            }
        }
        let rules: Vec<_> = roots
            .sources_for_owner(*oi as u32)
            .filter(|r| {
                matches!(
                    r.action,
                    Action::BoundarySource { .. } | Action::SectionBoundary { .. }
                )
            })
            .collect();
        if rules.is_empty() {
            continue;
        }
        let found = symbols(object, &rules);
        let mut hashes = BTreeMap::new();
        let mut updates = Vec::new();
        for (rule, symbol) in rules.iter().zip(found) {
            let (Action::BoundarySource { section, .. } | Action::SectionBoundary { section, .. }) =
                rule.action
            else {
                unreachable!()
            };
            let Some(symbol) = symbol else {
                updates.push((rule.key, true, None));
                continue;
            };
            let symbol = &object.symbols[symbol];
            let si = symbol.section_number as usize - 1;
            let header = &object.sections[si];
            if !matches!(rule.action, Action::SectionBoundary { .. })
                && (header.size_of_raw_data != 0 || header.virtual_size != 0)
            {
                updates.push((rule.key, true, None));
                continue;
            }
            let hash = *hashes
                .entry(si)
                .or_insert_with(|| section_hash(object, &roles, si));
            if hash != section {
                return Err("a private boundary changed its section identity".into());
            }
            let (old_value, offset) = roots
                .boundary(rule.key)
                .ok_or("private boundary lacks its source value")?;
            let offset = i64::from(offset) + i64::from(symbol.value) - i64::from(old_value);
            let offset = u32::try_from(offset)
                .map_err(|_| "private boundary offset left its backing contribution")?;
            updates.push((rule.key, false, Some((symbol.value, offset))));
            changed.extend(roots.for_key(rule.key).filter_map(|r| {
                if let Action::Alias(target) = r.action {
                    Some(target)
                } else {
                    None
                }
            }));
        }
        let roots = state.roots.as_mut().unwrap();
        for (key, suppressed, value) in updates {
            roots.suppress(key, suppressed);
            if let Some((symbol, offset)) = value {
                roots.set_boundary(key, symbol, offset);
            }
        }
    }
    Ok(changed)
}

#[inline(always)]
pub fn bindings(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
) -> Result<Vec<u128>, String> {
    if state
        .roots
        .as_ref()
        .is_none_or(|r| !r.has_private_sections())
    {
        return Ok(Vec::new());
    }
    bindings_present(state, objects, layouts)
}

#[inline(never)]
fn bindings_present(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
) -> Result<Vec<u128>, String> {
    let mut changed = Vec::new();
    for ((oi, _), layout) in objects.iter().zip(layouts) {
        let roots = state.roots.as_ref().unwrap();
        let mut rules: BTreeMap<_, _> = roots
            .private_for_owner(*oi as u32)
            .map(|r| {
                let Action::PrivateSection { section, .. } = r.action else {
                    unreachable!()
                };
                (section, r.key)
            })
            .collect();
        if rules.is_empty() {
            continue;
        }
        let mut updates = Vec::new();
        for slot in &layout.detail.sections {
            let Some(key) = rules.remove(&name_key(&slot.key)) else {
                continue;
            };
            for alias in roots.aliases_for(key) {
                let offset = roots
                    .boundary(alias.key)
                    .map_or(0, |(_, offset)| u64::from(offset));
                if if roots.owned_boundary(alias.key) {
                    offset > slot.len
                } else {
                    offset >= slot.len
                } {
                    return Err("a private boundary outgrew its backing contribution".into());
                }
            }
            updates.push((
                key,
                Resolved::Defined {
                    rva: state.outputs[slot.out as usize].rva + slot.off,
                    out: slot.out,
                },
                u32::try_from(slot.len).map_err(|_| "private contribution exceeds PE limits")?,
            ));
        }
        updates.extend(rules.into_values().map(|key| (key, Resolved::Gone, 0)));
        for (key, value, size) in updates {
            state.roots.as_mut().unwrap().set_private_size(key, size);
            if state.resolve_key(key) != Some(value) {
                state.add(key, value);
                changed.push(key);
            }
        }
    }
    Ok(changed)
}

#[inline(always)]
pub fn sync(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &mut [Layout],
) -> Result<(), String> {
    if state
        .roots
        .as_ref()
        .is_none_or(|r| !r.has_boundary_sources())
    {
        return Ok(());
    }
    sync_present(state, objects, layouts)
}

#[inline(never)]
fn sync_present(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &mut [Layout],
) -> Result<(), String> {
    for ((oi, object), layout) in objects.iter().zip(layouts) {
        let roots = state.roots.as_ref().unwrap();
        let rules: Vec<_> = roots
            .sources_for_owner(*oi as u32)
            .filter(|r| {
                !roots.suppressed(r.key) && matches!(r.action, Action::BoundarySource { .. })
            })
            .collect();
        if rules.is_empty() {
            continue;
        }
        let found = symbols(object, &rules);
        let mut bases = BTreeMap::new();
        for (rule, symbol) in rules.iter().zip(found) {
            let symbol = symbol.ok_or("active private boundary has no definition")?;
            let input = &object.symbols[symbol];
            let si = input.section_number as usize - 1;
            let Some(Resolved::Defined { rva, out }) = state.resolve_key(rule.key) else {
                return Err("private boundary has no section coordinate".into());
            };
            let off = rva
                .checked_sub(u64::from(input.value))
                .and_then(|r| r.checked_sub(state.outputs[out as usize].rva))
                .ok_or("private boundary left its output")?;
            let placed = layout
                .placed
                .iter_mut()
                .find(|p| p.section == si)
                .ok_or("private boundary was not placed")?;
            if placed.out != out {
                return Err("private boundary changed output namespaces".into());
            }
            if bases
                .insert(si, (out, off))
                .is_some_and(|old| old != (out, off))
            {
                return Err("private boundaries disagree about their shared section base".into());
            }
            placed.off = off;
            placed.capacity = 0;
            let (Action::BoundarySource { section, .. } | Action::SectionBoundary { section, .. }) =
                rule.action
            else {
                unreachable!()
            };
            for slot in &mut layout.detail.sections {
                if name_key(&slot.key) == section {
                    slot.off = off;
                    slot.out = out;
                    slot.capacity = 0;
                }
            }
            for (i, s) in object
                .symbols
                .iter()
                .enumerate()
                .filter(|(_, s)| s.section_number == input.section_number)
            {
                layout.actual[i] = state.outputs[out as usize].rva + off + u64::from(s.value);
            }
            for pin in &mut layout.detail.pinned {
                if pin.key == rule.key {
                    pin.rva = rva;
                }
            }
            let name = object.symbol_name(input);
            if let Some((_, value, output, _)) =
                layout.new_names.iter_mut().find(|(n, _, _, _)| n == name)
            {
                *value = rva;
                *output = out;
            } else {
                layout
                    .new_names
                    .push((name.to_vec(), rva, out, input.sym_type & 0x30 == 0x20));
            }
        }
        state.note_placed(*oi, &layout.detail);
    }
    Ok(())
}
