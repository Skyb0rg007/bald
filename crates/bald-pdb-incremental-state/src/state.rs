//! A module's recorded PDB type state: its type records (or their
//! digest), names, type-index map and ownership proof, as incremental PDB
//! patches read and write it.
use anyhow::{Result, ensure};
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
use bald_codeview_types::{self as types, FIRST, Index, Map, Space};
use bald_pdb_model::Module;
use rustc_hash::FxHashSet;

/// `index`'s (space, ordinal) slot in the per-space record tables.
pub fn position(index: &Index) -> (usize, usize) {
    (
        usize::from(index.space == Space::Id),
        (index.value - FIRST) as usize,
    )
}

pub fn names(module: &Module<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    put(&mut out, module.sources.len());
    for name in module
        .sources
        .iter()
        .chain(module.symbol_names.iter().map(|(_, _, n)| n))
    {
        blob(&mut out, name.as_bytes());
    }
    out
}
pub fn record(
    modules: &[Module<'_>],
    merged: &types::Merged,
    inputs: &FxHashSet<String>,
) -> Vec<Vec<u8>> {
    // PCH maps include imported prefixes and an unmapped LF_ENDPRECOMP slot.
    // The incremental allocation proof currently requires independent streams.
    if merged
        .maps
        .iter()
        .any(|m| m.records.iter().any(|i| i.value == u32::MAX))
    {
        return vec![Vec::new(); modules.len()];
    }
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    if !modules.iter().any(|module| inputs.contains(&module.name)) {
        return vec![Vec::new(); modules.len()];
    }
    // A record's owner is the one module that maps to it; SHARED marks
    // records several modules map to. Debug links map hundreds of millions
    // of records, so modules are scanned in parallel.
    const SHARED: usize = usize::MAX - 1;
    let owners: [Vec<AtomicUsize>; 2] = [merged.types.len(), merged.ids.len()]
        .map(|len| (0..len).map(|_| AtomicUsize::new(usize::MAX)).collect());
    let ends: Vec<[usize; 2]> = merged
        .maps
        .par_iter()
        .enumerate()
        .map(|(mi, map)| {
            let mut end = [0usize; 2];
            for index in map.records.iter() {
                let (space, i) = position(index);
                end[space] = end[space].max(i + 1);
                let slot = &owners[space][i];
                let mut seen = slot.load(Relaxed);
                while seen != mi && seen != SHARED {
                    let next = if seen == usize::MAX { mi } else { SHARED };
                    match slot.compare_exchange_weak(seen, next, Relaxed, Relaxed) {
                        Ok(_) => break,
                        Err(actual) => seen = actual,
                    }
                }
            }
            end
        })
        .collect();
    let owners = owners.map(|slots| {
        slots
            .into_iter()
            .map(AtomicUsize::into_inner)
            .collect::<Vec<_>>()
    });
    let mut ranges = Vec::with_capacity(modules.len());
    let mut last = [0usize; 2];
    for end in ends {
        let before = last;
        last = [last[0].max(end[0]), last[1].max(end[1])];
        ranges.push((before, last));
    }
    modules
        .iter()
        .enumerate()
        .map(|(mi, module)| {
            let map = &merged.maps[mi];
            if !inputs.contains(&module.name) || map.id_start.is_some() {
                return Vec::new();
            }
            let mut out = Vec::new();
            blob(&mut out, module.types);
            blob(&mut out, &names(module));
            for n in ranges[mi].0.into_iter().chain(ranges[mi].1).chain(last) {
                put(&mut out, n);
            }
            put(&mut out, map.records.len());
            for index in map.records.iter() {
                let (space, i) = position(index);
                put(&mut out, space);
                put(&mut out, index.value as usize);
                put(&mut out, usize::from(owners[space][i] == mi));
            }
            put(&mut out, 1);
            blob(&mut out, &[]);
            out
        })
        .collect()
}
pub fn advance_state(state: &[u8], types: &[u8]) -> Option<Vec<u8>> {
    let mut cur = Cursor::new(state);
    cur.blob()?;
    let mut out = Vec::new();
    blob(&mut out, types);
    out.extend_from_slice(cur.remaining());
    Some(out)
}
pub struct History {
    pub base: Vec<u8>,
    pub mapping: [Vec<u32>; 2],
}
pub struct State<'a> {
    pub types: &'a [u8],
    pub names: std::borrow::Cow<'a, [u8]>,
    /// A module without a recorded state (a re-placed object's first edit).
    pub fresh: bool,
    pub map: Map,
    pub owned: Vec<bool>,
    pub before: [usize; 2],
    pub after: [usize; 2],
    pub total: [usize; 2],
    pub can_change_types: bool,
    pub history: Option<History>,
}
pub fn state(bytes: &[u8]) -> Option<State<'_>> {
    let mut c = Cursor::new(bytes);
    let types = c.blob()?;
    let names = std::borrow::Cow::Borrowed(c.blob()?);
    let before = [c.num()?, c.num()?];
    let after = [c.num()?, c.num()?];
    let total = [c.num()?, c.num()?];
    if (0..2).any(|i| before[i] > after[i] || after[i] > total[i]) {
        return None;
    }
    let n = c.count(24)?;
    let mut indices = Vec::with_capacity(n);
    let mut owned = Vec::with_capacity(n);
    for _ in 0..n {
        let space = if c.flag()? { Space::Id } else { Space::Type };
        let value = u32::try_from(c.num()?).ok()?;
        if value < FIRST {
            return None;
        }
        indices.push(Index { space, value });
        owned.push(c.flag()?);
    }
    let can_change_types = c.flag()?;
    let history = c.blob()?;
    let history = if history.is_empty() {
        None
    } else {
        let mut h = Cursor::new(history);
        let base = h.blob()?.to_vec();
        let mut mapping = [Vec::new(), Vec::new()];
        for values in &mut mapping {
            let n = h.count(4)?;
            for _ in 0..n {
                values.push(u32::from_le_bytes(h.array()?));
            }
        }
        if !h.is_done() {
            return None;
        }
        Some(History { base, mapping })
    };
    if !c.is_done() {
        return None;
    }
    Some(State {
        types,
        names,
        fresh: false,
        map: Map::embedded(indices),
        owned,
        before,
        after,
        total,
        can_change_types,
        history,
    })
}
pub fn serialize_state(raw: &[u8], s: &State<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    blob(&mut out, raw);
    blob(&mut out, &s.names);
    for n in s.before.into_iter().chain(s.after).chain(s.total) {
        put(&mut out, n);
    }
    put(&mut out, s.map.records.len());
    for (index, owned) in s.map.records.iter().zip(&s.owned) {
        put(&mut out, usize::from(index.space == Space::Id));
        put(&mut out, index.value as usize);
        put(&mut out, usize::from(*owned));
    }
    put(&mut out, usize::from(s.can_change_types));
    let mut history = Vec::new();
    if let Some(h) = &s.history {
        // Keep the established allocation path for small histories.
        if h.base.len() >= 4096 || h.mapping[0].len().saturating_add(h.mapping[1].len()) >= 1024 {
            append_history(&mut out, h);
            return out;
        }
        blob(&mut history, &h.base);
        for values in &h.mapping {
            put(&mut history, values.len());
            for v in values {
                history.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    blob(&mut out, &history);
    out
}

#[inline(never)]
fn append_history(out: &mut Vec<u8>, h: &History) {
    // The history size is known from its base and two fixed-width maps.
    // Reserve its final range and encode there, avoiding a full scratch copy.
    let size = h.mapping[0]
        .len()
        .checked_add(h.mapping[1].len())
        .and_then(|n| n.checked_mul(4))
        .and_then(|n| n.checked_add(h.base.len()))
        .and_then(|n| n.checked_add(24))
        .expect("PDB type history exceeds address space");
    put(out, size);
    out.reserve(size);
    blob(out, &h.base);
    for values in &h.mapping {
        put(out, values.len());
        for v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

/// A new graph can acquire references to another module's previously private
/// types. Without all original input maps, conservatively retire that module's
/// ownership proof until a full link records the new users.
pub fn retire_ownership(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut s = state(bytes)?;
    s.owned.fill(false);
    Some(serialize_state(s.types, &s))
}
/// For a module whose re-placing patch appended its new graph (`map`, every
/// record from `start` on new), the new map's ownership proof: an appended
/// record is the module's alone, since other graphs reuse only records
/// their own previous graphs used.
pub fn supersede(state: &State<'_>, map: &Map, start: [usize; 2]) -> Vec<bool> {
    let previous: rustc_hash::FxHashMap<(usize, usize), bool> = state
        .map
        .records
        .iter()
        .zip(&state.owned)
        .filter(|(index, _)| index.value != u32::MAX)
        .map(|(index, &owned)| (position(index), owned))
        .collect();
    map.records
        .iter()
        .map(|index| {
            let (space, i) = position(index);
            i >= start[space] || previous.get(&(space, i)) == Some(&true)
        })
        .collect()
}
// New local graphs may reuse earlier types, reshape exclusively owned records,
// or extend the final type range. No unrelated type index may change.
pub fn rebuild_graph(
    raw: &[u8],
    state: &mut State<'_>,
    old: &[types::Records; 2],
) -> Result<[types::Records; 2]> {
    ensure!(
        state.total == [old[0].len(), old[1].len()],
        "type allocation changed since snapshot"
    );
    for record in types::stable_graph_records(state.types, state.types, &state.map)? {
        let (space, i) = position(&record.index);
        ensure!(
            i < state.after[space] && old[space].get(i) == Some(record.old.as_slice()),
            "type predecessor changed"
        );
    }
    let owned: FxHashSet<_> = state
        .map
        .records
        .iter()
        .zip(&state.owned)
        .filter(|(_, b)| **b)
        .map(|(index, _)| position(index))
        .collect();
    let mut merged = types::merge_prefix(raw, old, state.before)?;
    let after = [merged.records[0].len(), merged.records[1].len()];
    for (space, records) in merged.records.iter_mut().enumerate() {
        ensure!(
            after[space] == state.after[space] || state.after[space] == old[space].len(),
            "type edit would move another module's indices"
        );
        for i in state.before[space]..state.after[space] {
            if !owned.contains(&(space, i)) {
                ensure!(records.get(i) == old[space].get(i), "shared type changed");
            }
        }
        for record in old[space].iter().skip(state.after[space]) {
            records.push(record)?;
        }
        let mut seen = FxHashSet::default();
        ensure!(
            records.iter().all(|r| seen.insert(r)),
            "new type changes later deduplication"
        );
    }
    state.owned = merged
        .map
        .records
        .iter()
        .map(|index| {
            let (space, i) = position(index);
            i >= state.after[space] || owned.contains(&(space, i))
        })
        .collect();
    state.map = merged.map;
    state.after = after;
    state.total = [merged.records[0].len(), merged.records[1].len()];
    Ok(merged.records)
}
