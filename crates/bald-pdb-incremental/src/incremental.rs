//! Rebuild changed modules while retaining type and public/global identities.
//! Type indices may be repaired globally; MSF allocation follows the normal writer.
pub mod reindex;
use reindex::Reindex;

use crate::{
    Module,
    types::{self, FIRST, Index, Map, Space, u16_at, u32_at},
};
use anyhow::{Context, Result, ensure};
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
use bald_pdb_incremental_edits::edits::{same_types, type_digest};
use rustc_hash::FxHashSet;
use std::collections::BTreeMap;

/// `index`'s (space, ordinal) slot in the per-space record tables.
fn position(index: &Index) -> (usize, usize) {
    (
        usize::from(index.space == Space::Id),
        (index.value - FIRST) as usize,
    )
}

fn names(module: &Module<'_>) -> Vec<u8> {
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
struct History {
    base: Vec<u8>,
    mapping: [Vec<u32>; 2],
}
struct State<'a> {
    types: &'a [u8],
    names: std::borrow::Cow<'a, [u8]>,
    /// A module without a recorded state (a re-placed object's first edit).
    fresh: bool,
    map: Map,
    owned: Vec<bool>,
    before: [usize; 2],
    after: [usize; 2],
    total: [usize; 2],
    can_change_types: bool,
    history: Option<History>,
}
fn state(bytes: &[u8]) -> Option<State<'_>> {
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
fn serialize_state(raw: &[u8], s: &State<'_>) -> Vec<u8> {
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
/// A new graph can acquire references to another module's previously private
/// types. Without all original input maps, conservatively retire that module's
/// ownership proof until a full link records the new users.
pub fn retire_ownership(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut s = state(bytes)?;
    s.owned.fill(false);
    Some(serialize_state(s.types, &s))
}
// New local graphs may reuse earlier types, reshape exclusively owned records,
// or extend the final type range. No unrelated type index may change.
fn rebuild_graph(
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
pub struct Change<'a> {
    pub module: usize,
    pub input: Module<'a>,
    pub state: &'a [u8],
    /// (section, offset, old size, new size), for retained image contributions.
    pub sizes: Vec<(u16, u32, u32, u32)>,
    /// For a module laid out again: all its contributions, which replace its
    /// old ones, and its procedure references may change.
    pub contributions: Option<Vec<bald_pdb_model::Contribution>>,
}
/// Reuses module streams and indexes, repairing type indices when needed.
/// Global record identities, source tables and public RVAs must remain stable.
pub struct Update {
    pub reindex: Option<Reindex>,
    pub states: Vec<(usize, Vec<u8>)>,
    pub repacked: bool,
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
}
pub fn prepare(
    bytes: &[u8],
    guid: [u8; 16],
    changes: &[Change<'_>],
    page_size: Option<u32>,
    phase: &mut dyn FnMut(&str),
) -> Result<Update, String> {
    prepare_checked(bytes, guid, changes, page_size, phase).map_err(|error| format!("{error:#}"))
}
fn prepare_checked(
    bytes: &[u8],
    guid: [u8; 16],
    changes: &[Change<'_>],
    page_size: Option<u32>,
    phase: &mut dyn FnMut(&str),
) -> Result<Update> {
    let reader = crate::msf::Reader::new(bytes)?;
    reader.unaliased().context("aliased MSF")?;
    let stream = |i| reader.stream(i)?.context("missing PDB stream");
    let mut streams = BTreeMap::new();
    let mut states = changes
        .iter()
        .map(|c| match c.state {
            // A re-placed module may start from nothing: its graph is appended.
            [] if c.contributions.is_some() => Ok(State {
                types: &[],
                names: std::borrow::Cow::Borrowed(&[]),
                fresh: true,
                map: Map::default(),
                owned: Vec::new(),
                before: [0; 2],
                after: [0; 2],
                total: [0; 2],
                can_change_types: true,
                history: None,
            }),
            bytes => state(bytes).context("bad module cache"),
        })
        .collect::<Result<Vec<_>>>()?;
    phase("pe-patch-type-state");
    let types_changed = changes
        .iter()
        .zip(&states)
        .any(|(c, s)| !same_types(s.types, c.input.types));
    let tpi = if types_changed {
        let bytes = stream(2)?;
        phase("pe-patch-tpi-gather");
        types::Records::from_stream(bytes)?
    } else {
        types::Records::default()
    };
    phase("pe-patch-tpi-index");
    let mut types = [tpi, types::Records::from_stream(stream(4)?)?];
    phase("pe-patch-type-read");
    let mut new_states = Vec::new();
    let mut reindexed = None;
    let mut changed_spaces = [false; 2];
    let replacing = changes.iter().any(|c| c.contributions.is_some());
    let graphs: Vec<_> = changes
        .iter()
        .zip(&states)
        .map(|(c, s)| {
            ensure!(
                s.fresh || names(&c.input) == *s.names,
                "module names changed"
            );
            let same = same_types(s.types, c.input.types);
            ensure!(
                same || s.can_change_types || replacing,
                "type allocation proof retired"
            );
            Ok(match (same, replacing) {
                (true, _) => None,
                // A re-placing patch appends the graph: no records to match.
                (false, true) => Some(Ok(Vec::new())),
                (false, false) => Some(types::stable_graph_records(s.types, c.input.types, &s.map)),
            })
        })
        .collect::<Result<_>>()?;
    if replacing && graphs.iter().any(Option::is_some) {
        // A re-placing patch need not match a full link's bytes: changed
        // graphs append what they no longer share with their old records,
        // and no existing index moves or changes.
        for (i, change) in changes.iter().enumerate() {
            if graphs[i].is_none() {
                continue;
            }
            let state = &mut states[i];
            if state.fresh {
                state.names = std::borrow::Cow::Owned(names(&change.input));
                state.fresh = false;
            }
            let (map, next) = types::append_graph(change.input.types, types, &state.map)?;
            types = next;
            state.owned = vec![false; map.records.len()];
            state.map = map;
            state.total = [types[0].len(), types[1].len()];
            (state.before, state.after) = (state.total, state.total);
            state.history = None;
            let digest = type_digest(change.input.types);
            new_states.push((change.module, serialize_state(&digest, state)));
        }
        phase("pe-patch-type-append");
        changed_spaces = [true; 2];
    } else if graphs.iter().flatten().any(Result::is_err)
        || graphs
            .iter()
            .zip(&states)
            .any(|(g, s)| g.is_some() && s.history.is_some())
    {
        ensure!(
            graphs.iter().filter(|g| g.is_some()).count() == 1,
            "multiple type graphs changed"
        );
        let i = graphs.iter().position(Option::is_some).unwrap();
        let bounded = if states[i].history.is_none() {
            rebuild_graph(changes[i].input.types, &mut states[i], &types).ok()
        } else {
            None
        };
        phase("pe-patch-type-prefix");
        if let Some(next) = bounded {
            types = next;
        } else {
            let (next, repair) = reindex::rebuild(
                changes[i].input.types,
                &mut states[i],
                &types,
                changes[i].module,
                phase,
            )?;
            for (j, state) in states.iter_mut().enumerate() {
                if j != i {
                    repair.update_state(state)?;
                }
            }
            types = next;
            reindexed = Some(repair);
        }
        new_states.push((
            changes[i].module,
            serialize_state(changes[i].input.types, &states[i]),
        ));
        changed_spaces = [true; 2];
    } else {
        let mut replacements: BTreeMap<(usize, usize), Vec<u8>> = BTreeMap::new();
        for (state, graph) in states.iter().zip(graphs) {
            let Some(records) = graph else {
                continue;
            };
            let mut mapped = BTreeMap::new();
            for (i, types::StableRecord { index, old, new }) in records?.into_iter().enumerate() {
                let (space, ordinal) = position(&index);
                ensure!(
                    types[space].get(ordinal) == Some(old.as_slice()),
                    "type predecessor changed"
                );
                if let Some(previous) = mapped.insert((space, ordinal), new.clone()) {
                    ensure!(previous == new, "type alias split");
                }
                if old != new {
                    ensure!(state.owned[i], "shared type changed");
                    replacements.insert((space, ordinal), new);
                }
            }
        }
        for (space, current) in types.iter_mut().enumerate() {
            if !replacements.keys().any(|(s, _)| *s == space) {
                continue;
            }
            *current =
                bald_pdb_incremental_edits::edits::replace_records(current, space, &replacements)?;
        }
        for (space, _) in replacements.keys() {
            changed_spaces[*space] = true;
        }
    }
    phase("pe-patch-type-maps");
    let name_stream = stream(6)?;
    let names = bald_pdb_incremental_edits::edits::name_ids(&name_stream)?;
    let mut updates = Vec::new();
    for (change, state) in changes.iter().zip(&states) {
        let built = crate::build_module_stream(&change.input, &names, &state.map, &types[1])?;
        updates.push((change, built));
    }
    let mut dbi = stream(3)?;
    let module_end = 64usize
        .checked_add(u32_at(&dbi, 24)? as usize)
        .context("DBI overflow")?;
    let contribution_end = module_end
        .checked_add(u32_at(&dbi, 28)? as usize)
        .context("DBI overflow")?;
    let records_stream = u16_at(&dbi, 20)? as usize;
    let mut global = stream(records_stream)?;
    let globals_hash_stream = u16_at(&dbi, 12)? as usize;
    let mut globals_hash: Option<crate::index::GlobalsHash> = None;
    if let Some(repair) = &reindexed {
        streams.extend(reindex::modules(
            &reader,
            &dbi,
            repair,
            &types[1],
            &mut global,
        )?);
    }
    phase("pe-patch-module-symbols");
    for (change, built) in &mut updates {
        let at = bald_pdb_incremental_edits::edits::module_record(&dbi, change.module)?;
        ensure!(
            at + 64 <= module_end && u16_at(&dbi, at + 34)? as usize == 7 + change.module,
            "wrong DBI module"
        );
        let old_size = u32_at(&dbi, at + 36)?;
        let old_lines_end = (old_size as usize)
            .checked_add(u32_at(&dbi, at + 44)? as usize)
            .context("module size overflow")?;
        let previous;
        let old_module = if let Some(data) = streams.get(&(7 + change.module)) {
            data.as_slice()
        } else {
            previous = stream(7 + change.module)?;
            &previous
        };
        let patched = crate::index::patch_procedures(
            old_module,
            old_size,
            &built.bytes,
            built.symbols_size,
            change.module,
            &mut global,
        );
        match patched {
            Ok(()) => {}
            Err(_) if change.contributions.is_some() => {
                if globals_hash.is_none() {
                    globals_hash = Some(crate::index::GlobalsHash::parse(&stream(
                        globals_hash_stream,
                    )?)?);
                }
                phase("pe-patch-globals-parse");
                crate::index::replace_procedures(
                    old_module,
                    old_size,
                    &built.bytes,
                    built.symbols_size,
                    change.module,
                    &mut global,
                    globals_hash.as_mut().unwrap(),
                )?;
            }
            Err(error) => return Err(error),
        }
        if let Some(first) = change.contributions.as_ref().and_then(|c| c.first()) {
            dbi.get_mut(at + 4..at + 32)
                .context("truncated DBI module")?
                .copy_from_slice(&bald_pdb_sections::sections::contribution(first));
        }
        let carried = crate::index::carry_global_references(
            old_module,
            old_lines_end,
            &built.globals,
            &global,
        );
        let references = match carried {
            Ok(references) => references,
            Err(_) if change.contributions.is_some() => {
                phase("pe-patch-procedures");
                if globals_hash.is_none() {
                    globals_hash = Some(crate::index::GlobalsHash::parse(&stream(
                        globals_hash_stream,
                    )?)?);
                }
                crate::index::replace_global_references(
                    &built.globals,
                    &mut global,
                    globals_hash.as_mut().unwrap(),
                )?
            }
            Err(error) => return Err(error),
        };
        built.bytes.truncate(built.bytes.len() - 4);
        built.bytes.extend_from_slice(&references);
        crate::put32(&mut dbi, at + 36, built.symbols_size);
        crate::put32(&mut dbi, at + 44, built.c13_size);
        for &(section, offset, old, new) in &change.sizes {
            if old == new {
                continue;
            }
            let mut found = 0;
            for p in (module_end + 4..contribution_end).step_by(28) {
                if u16_at(&dbi, p)? == section
                    && u32_at(&dbi, p + 4)? == offset
                    && u16_at(&dbi, p + 16)? as usize == change.module
                {
                    ensure!(
                        u32_at(&dbi, p + 8)? == old,
                        "contribution predecessor changed"
                    );
                    crate::put32(&mut dbi, p + 8, new);
                    found += 1;
                }
            }
            ensure!(found == 1, "ambiguous contribution");
            if u16_at(&dbi, at + 4)? == section && u32_at(&dbi, at + 8)? == offset {
                ensure!(u32_at(&dbi, at + 12)? == old, "first contribution changed");
                crate::put32(&mut dbi, at + 12, new);
            }
        }
    }
    if changes.iter().any(|c| c.contributions.is_some()) {
        let replaced: Vec<(usize, &[bald_pdb_model::Contribution])> = changes
            .iter()
            .filter_map(|c| c.contributions.as_deref().map(|list| (c.module, list)))
            .collect();
        bald_pdb_incremental_edits::edits::replace_contributions(
            &mut dbi,
            module_end,
            contribution_end,
            &replaced,
        )?;
    }
    phase("pe-patch-global-references");
    if let Some(hash) = globals_hash {
        streams.insert(globals_hash_stream, hash.encode()?);
        phase("pe-patch-globals-hash");
    }
    streams.insert(records_stream, global);
    streams.insert(3, dbi);
    for (change, built) in updates {
        streams.insert(7 + change.module, built.bytes);
    }
    phase("pe-patch-global-records");
    for (space, records) in types.into_iter().enumerate() {
        if !changed_spaces[space] {
            continue;
        }
        let index = if space == 0 { 2 } else { 4 };
        let hash = u16_at(&stream(index)?, 20)?;
        // Bald places the two type hashes immediately before GSI/PSI/records.
        ensure!(
            usize::from(hash) + 4 - space == records_stream,
            "wrong type hash stream"
        );
        let (data, hashes) = types::stream(records, hash)?;
        streams.insert(index, data);
        streams.insert(usize::from(hash), hashes);
    }
    phase("pe-patch-type-hashes");
    let mut info = stream(1)?;
    info.get_mut(12..28)
        .context("truncated GUID")?
        .copy_from_slice(&guid);
    streams.insert(1, info);
    // A re-placing patch matches a full link in behaviour, not bytes, so it
    // may grow streams in place rather than repack the whole file.
    let written = reader.write_back(streams, page_size, replacing)?;
    phase(match written.how {
        "pages" => "pe-patch-pdb-pages",
        "grow" => "pe-patch-pdb-grow",
        _ => "pe-patch-pdb-repack",
    });
    Ok(Update {
        reindex: reindexed,
        states: new_states,
        repacked: written.repacked,
        writes: written.writes,
        len: written.len,
    })
}
