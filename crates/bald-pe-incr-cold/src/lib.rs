//! A detail for an object the full link recorded only by where its
//! contributions lie: its first edit. The image's name table says where
//! each of its external definitions is, so a section with one keeps its
//! old place as a slot reaching to the next definition; the rest of its
//! ranges are freed. Every name the full link placed in its ranges must
//! still be defined, at the address the name table has.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::{FIXED_RUN, ObjectDetail, Pinned, Resolved, SectionState};
use bald_pe_incr_refs::policy::fixed_position;
use bald_pe_incr_state::state::State;
use rustc_hash::{FxHashMap, FxHashSet};

pub fn detail(state: &State, oi: usize, object: &CoffObject<'_>) -> Result<Cold, String> {
    let ordered: Vec<_> = state
        .ordered
        .as_ref()
        .into_iter()
        .flat_map(|g| &g.previous)
        .filter(|r| r.owner as usize == oi)
        .collect();
    let ordered_key = |key: &[u8]| ordered.iter().any(|r| r.key == key);
    let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
    let keys = bald_pe_incr_model::keys::section_keys(object, &roles);
    let private_starts: FxHashMap<_, _> = state
        .roots
        .as_ref()
        .into_iter()
        .flat_map(|roots| roots.private_for_owner(oi as u32))
        .filter_map(|root| {
            let bald_pe_incr_roots::Action::PrivateSection { section, .. } = root.action else {
                return None;
            };
            let Resolved::Defined { rva, out } = state.resolve_key(root.key)? else {
                return None;
            };
            Some((section, (rva, out)))
        })
        .collect();
    // Runs as (output, start RVA, end RVA), sorted, and which of them hold
    // only sections that may never move.
    let mut runs: Vec<(u32, u64, u64)> = Vec::new();
    let mut fixed_runs: Vec<(u32, u64, u64)> = Vec::new();
    for &(out, off, len) in &state.objects[oi].ranges {
        let index = out & !FIXED_RUN;
        let rva = state.outputs[index as usize].rva + off;
        runs.push((index, rva, rva + len));
        if out & FIXED_RUN != 0 {
            fixed_runs.push((index, rva, rva + len));
        }
    }
    runs.sort_unstable_by_key(|run| run.1);
    fixed_runs.sort_unstable_by_key(|run| run.1);
    let run_of = |rva: u64| {
        let at = runs.partition_point(|run| run.1 <= rva);
        at.checked_sub(1).filter(|&at| rva < runs[at].2)
    };
    // The object's external definitions the image has in its runs: each
    // section's old start, and its pinned definitions.
    let mut starts: FxHashMap<usize, Option<u64>> = FxHashMap::default();
    let mut pinned: Vec<(usize, u64, &[u8])> = Vec::new();
    let mut claimed = FxHashSet::default();
    let mut ordered_claimed = FxHashSet::default();
    let mut exact_claimed = FxHashSet::default();
    let mut boundaries = FxHashMap::default();
    let boundary_keys: FxHashSet<_> = state
        .roots
        .as_ref()
        .into_iter()
        .flat_map(|roots| {
            roots.sources_for_owner(oi as u32).filter(move |root| {
                !roots.suppressed(root.key)
                    && matches!(root.action,
                        bald_pe_incr_roots::Action::BoundarySource { owner, .. }
                        | bald_pe_incr_roots::Action::SectionBoundary { owner, .. }
                        if owner as usize == oi)
            })
        })
        .map(|root| root.key)
        .collect();
    let exact_owner = |key, known_index: Option<usize>| {
        if boundary_keys.contains(&key) {
            return Some(oi);
        }
        if state
            .added
            .binary_search_by_key(&key, |row| row.key)
            .is_ok()
        {
            return None;
        }
        known_index
            .or_else(|| state.names.search(key).ok())
            .and_then(|at| state.names.owner(at))
            .map(|o| o as usize)
    };
    for (si, key) in keys.iter().enumerate() {
        if let Some(&(base, out)) = private_starts.get(&bald_pe_incr_state::state::name_key(key))
            && run_of(base).is_some()
            && bald_pe_incr_model::output_for(
                &state.outputs,
                &state.merges,
                object.section_name_at(si),
                object.sections[si].characteristics,
            )
            .is_none_or(|current| current == out)
        {
            starts.insert(si, Some(base));
        }
    }
    for symbol in &object.symbols {
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
            continue;
        }
        let name = object.symbol_name(symbol);
        let Some(Resolved::Defined { rva, out }) = state.resolve(name) else {
            continue;
        };
        let si = symbol.section_number as usize - 1;
        let name_key = bald_pe_incr_state::state::name_key(name);
        let owner = exact_owner(name_key, None);
        if owner.is_some_and(|owner| owner != oi) {
            continue;
        }
        if let Some(row) = ordered.iter().find(|r| r.key == keys[si]) {
            if row
                .definitions
                .binary_search_by_key(&name_key, |d| d.0)
                .is_ok()
            {
                ordered_claimed.insert(name_key);
                pinned.push((si, rva, name));
            }
            continue;
        }
        if let Some(&(base, output)) =
            private_starts.get(&bald_pe_incr_state::state::name_key(&keys[si]))
            && output == out
            && run_of(base).is_some()
        {
            let entry = starts.entry(si).or_insert(Some(base));
            if *entry != Some(base) {
                *entry = None;
            }
            claimed.insert(rva);
            exact_claimed.insert(name_key);
            pinned.push((si, rva, name));
            continue;
        }
        if run_of(rva).is_none() {
            let header = &object.sections[si];
            if owner == Some(oi)
                && header.size_of_raw_data == 0
                && header.virtual_size == 0
                && let Some(output) = state.outputs.get(out as usize)
                && let Some(off) = rva
                    .checked_sub(u64::from(symbol.value))
                    .and_then(|r| r.checked_sub(output.rva))
                && off <= output.size
                && bald_pe_incr_model::output_for(
                    &state.outputs,
                    &state.merges,
                    object.section_name_at(si),
                    object.sections[si].characteristics,
                ) == Some(out)
            {
                let slot = (out, off);
                if boundaries.insert(si, slot).is_some_and(|old| old != slot) {
                    return Err("private boundary has inconsistent section coordinates".into());
                }
                exact_claimed.insert(name_key);
                pinned.push((si, rva, name));
            }
            continue;
        }
        exact_claimed.insert(name_key);
        let start = rva.checked_sub(u64::from(symbol.value));
        let entry = starts.entry(si).or_insert(start);
        if *entry != start {
            *entry = None;
        }
        claimed.insert(rva);
        pinned.push((si, rva, name));
    }
    let mut ordered_owners = FxHashMap::default();
    if let Some(groups) = &state.ordered {
        for row in &groups.previous {
            for &(key, _) in &row.definitions {
                if ordered_owners
                    .insert(key, row.owner as usize)
                    .is_some_and(|old| old != row.owner as usize)
                {
                    return Err("ordered definition has ambiguous ownership".into());
                }
            }
        }
    }
    let mut gone = Vec::new();
    for (index, (key, resolved)) in state.names.iter().enumerate() {
        let Resolved::Defined { rva, .. } = resolved else {
            continue;
        };
        // Boundary and added-name overrides precede this foreign-owner test.
        let owner = exact_owner(key, Some(index));
        if owner.is_some_and(|owner| owner != oi) {
            continue;
        }
        if state.weak_binding(key) {
            continue;
        }
        if state.roots.as_ref().is_some_and(|roots| {
            roots.has_aliases()
                && !roots.suppressed(key)
                && roots
                    .for_key(key)
                    .any(|r| matches!(r.action, bald_pe_incr_roots::Action::Alias(_)))
                && !roots.for_key(key).any(|r| {
                    matches!(
                        r.action,
                        bald_pe_incr_roots::Action::BoundarySource { .. }
                            | bald_pe_incr_roots::Action::SectionBoundary { .. }
                    )
                })
        }) {
            continue;
        }
        let named_owner = ordered_owners.get(&key).copied();
        if (named_owner == Some(oi)
            || named_owner.is_none() && (owner == Some(oi) || run_of(rva).is_some()))
            && if named_owner == Some(oi) {
                !ordered_claimed.contains(&key)
            } else if owner == Some(oi) {
                !exact_claimed.contains(&key)
            } else {
                !claimed.contains(&rva)
            }
            && state.resolve_key(key).is_some()
        {
            gone.push((key, rva));
        }
    }
    // Names it gave up that something else uses: another object must
    // define them now (a patch may pull one in), and their old addresses
    // become jumps there, so no slot may cover them.
    type Named = Vec<(u128, u64)>;
    let (given_up, gone): (Named, Named) =
        gone.into_iter().partition(|&(key, _)| !state.movable(key));
    // A COMDAT this object provided must keep its place to stay its own.
    for (si, role) in roles.iter().enumerate() {
        if let Some(Comdat::Leader { key, .. }) = role
            && let Some(Resolved::Defined { rva, .. }) = state.resolve(key)
            && run_of(rva).is_some()
            && starts.get(&si).copied().flatten().is_none()
        {
            return Err(format!(
                "{}: the COMDAT `{}` has no consistent old place",
                object.name,
                String::from_utf8_lossy(key)
            ));
        }
    }
    // Slots reach to the next section start or pinned definition of
    // another section, or the end of the run.
    let anchored: Vec<(usize, u64)> = starts
        .iter()
        .filter_map(|(&si, &start)| Some((si, start?)))
        .filter(|&(si, start)| {
            let name = object.section_name_at(si);
            // A definition that changed sections (zero-filled data turned
            // read-only) keeps no slot in an output its section avoids.
            run_of(start).is_some_and(|run| {
                bald_pe_incr_model::output_for(
                    &state.outputs,
                    &state.merges,
                    name,
                    object.sections[si].characteristics,
                )
                .is_none_or(|out| out == runs[run].0)
            }) && !fixed_position(name)
                && !ordered_key(&keys[si])
        })
        .collect();
    let mut bounds: Vec<(u64, usize)> = anchored.iter().map(|&(si, start)| (start, si)).collect();
    bounds.extend(pinned.iter().map(|&(si, rva, _)| (rva, si)));
    bounds.extend(given_up.iter().map(|&(_, rva)| (rva, usize::MAX)));
    bounds.sort_unstable();
    let next_bound = |after: u64, own: usize, run_end: u64| {
        let at = bounds.partition_point(|b| b.0 <= after);
        bounds[at..]
            .iter()
            .find(|b| b.1 != own)
            .map_or(run_end, |b| b.0.min(run_end))
    };
    let mut sections: Vec<_> = boundaries
        .into_iter()
        .map(|(si, (out, off))| SectionState {
            key: keys[si].clone(),
            out,
            off,
            len: 0,
            capacity: 0,
        })
        .collect();
    let mut covered: Vec<(u64, u64)> = Vec::new();
    for row in &ordered {
        let base = state.outputs[row.output as usize].rva + row.offset;
        sections.push(SectionState {
            key: row.key.clone(),
            out: row.output,
            off: row.offset,
            len: row.len,
            capacity: row.len,
        });
        covered.push((base, base + row.len));
    }
    for &(si, start) in &anchored {
        let run = runs[run_of(start).unwrap()];
        let end = next_bound(start, si, run.2);
        let o = &state.outputs[run.0 as usize];
        sections.push(SectionState {
            key: keys[si].clone(),
            out: run.0,
            off: start - o.rva,
            len: end - start,
            capacity: end - start,
        });
        covered.push((start, end));
    }
    // Sections that may never move (initializer tables) are laid out again
    // in the runs the full link gave them alone, in the order it placed
    // them: by name, then input order. They must fill those runs exactly.
    let mut fixed: Vec<(&[u8], usize)> = (0..object.sections.len())
        .filter(|&si| {
            fixed_position(object.section_name_at(si))
                && roles[si].is_none()
                && !state.ordered.as_ref().is_some_and(|g| {
                    g.active
                        & (1 << bald_pe_incr_ordered_state::group(object.section_name_at(si))
                            .unwrap_or(7))
                        != 0
                })
        })
        .map(|si| (object.section_name_at(si), si))
        .collect();
    fixed.sort();
    let mut available = Vec::new();
    for &(out, start, end) in &fixed_runs {
        let mut at = start;
        let mut occupied: Vec<_> = ordered
            .iter()
            .filter(|r| r.output == out && r.len != 0)
            .map(|r| {
                let base = state.outputs[out as usize].rva + r.offset;
                (base, base + r.len)
            })
            .collect();
        occupied.sort_unstable();
        for (begin, stop) in occupied {
            if begin >= end || stop <= at {
                continue;
            }
            if begin > at {
                available.push((out, at, begin.min(end)));
            }
            at = at.max(stop);
        }
        if at < end {
            available.push((out, at, end));
        }
    }
    let mut next = fixed.iter().peekable();
    for &(out, start, end) in &available {
        let o = &state.outputs[out as usize];
        let mut at = start;
        while let Some(&&(_, si)) = next.peek() {
            if bald_pe_incr_model::output_for(
                &state.outputs,
                &state.merges,
                object.section_name_at(si),
                object.sections[si].characteristics,
            )
            .is_some_and(|named| named != out)
            {
                break;
            }
            let header = &object.sections[si];
            let align = bald_coff_types::align_of_characteristics(header.characteristics);
            let begin = at.next_multiple_of(align.max(1));
            let stop = begin + u64::from(header.size_of_raw_data);
            if stop > end {
                break;
            }
            sections.push(SectionState {
                key: keys[si].clone(),
                out,
                off: begin - o.rva,
                len: stop - begin,
                capacity: stop - begin,
            });
            covered.push((begin, stop));
            at = stop;
            next.next();
        }
    }
    covered.sort_unstable();
    // What no slot covers is freed: give it keys no section matches.
    for &(out, start, end) in &runs {
        let mut at = start;
        let o = &state.outputs[out as usize];
        let gap = |from: u64, to: u64, sections: &mut Vec<SectionState>| {
            if from < to {
                sections.push(SectionState {
                    key: format!("\0cold\0{from:x}").into_bytes(),
                    out,
                    off: from - o.rva,
                    len: to - from,
                    capacity: to - from,
                });
            }
        };
        for &(s, e) in covered.iter().filter(|c| c.0 >= start && c.0 < end) {
            gap(at, s, &mut sections);
            at = at.max(e);
        }
        gap(at, end, &mut sections);
    }
    let pinned = pinned
        .iter()
        .map(|&(si, rva, name)| {
            let code = object.sections[si].characteristics & IMAGE_SCN_CNT_CODE != 0
                && run_of(rva).is_some()
                && !state
                    .roots
                    .as_ref()
                    .filter(|r| r.has_boundary_sources())
                    .is_some_and(|r| r.owned_boundary(bald_pe_incr_state::state::name_key(name)));
            Pinned {
                key: bald_pe_incr_state::state::name_key(name),
                rva,
                thunk_room: if code {
                    next_bound(rva, usize::MAX, runs[run_of(rva).unwrap()].2) - rva
                } else {
                    0
                },
            }
        })
        .collect();
    let given_up = given_up
        .iter()
        .map(|&(key, rva)| {
            let run = run_of(rva).map(|at| runs[at]);
            let code =
                run.is_some_and(|r| state.outputs[r.0 as usize].chars & IMAGE_SCN_CNT_CODE != 0);
            Pinned {
                key,
                rva,
                thunk_room: if code {
                    next_bound(rva, usize::MAX, run.unwrap().2) - rva
                } else {
                    0
                },
            }
        })
        .collect();
    Ok(Cold {
        detail: ObjectDetail {
            sections,
            pinned,
            pdb_state: Vec::new(),
        },
        gone: gone.into_iter().map(|(key, _)| key).collect(),
        given_up,
    })
}

/// A cold object's rebuilt detail, the names it no longer defines that
/// nothing else used (they stop resolving), and those it gave up that
/// something else uses.
pub struct Cold {
    pub detail: ObjectDetail,
    pub gone: Vec<u128>,
    pub given_up: Vec<Pinned>,
}
