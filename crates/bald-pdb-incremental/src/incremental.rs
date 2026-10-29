//! Rebuild changed modules while retaining type and public/global identities.
//! Type indices may be repaired globally; MSF allocation follows the normal writer.
pub mod reindex;
use bald_error::implementation::integer_context as int_context;
use reindex::Reindex;

use crate::{
    Module,
    types::{self, FIRST, Index, Map, Space, u16_at, u32_at},
};
use anyhow::{Context, Result, ensure};
use bald_pdb_incremental_edits::edits::{retire_definitions, same_types, type_digest};
use bald_pdb_incremental_state::state::{
    History, State, names, position, rebuild_graph, serialize_state, state, supersede,
};
use bald_pdb_uses::uses::{FileWrites, Uses};
use std::collections::BTreeMap;

pub struct Change<'a> {
    pub module: usize,
    pub input: Module<'a>,
    pub state: &'a [u8],
    /// (section, offset, old size, new size), for retained image contributions.
    pub sizes: Vec<(u16, u32, u32, u32)>,
    /// (section, offset, size, data CRC), for retained image contributions
    /// whose bytes may have changed.
    pub data_crcs: Vec<(u16, u32, u32, u32)>,
    /// For a module laid out again: all its contributions, which replace its
    /// old ones, and its procedure references may change.
    pub contributions: Option<Vec<bald_pdb_model::Contribution>>,
    /// Public symbols the patch defines anew, replacing any of the same
    /// name.
    pub publics: Vec<bald_pdb_model::PublicSymbol<'a>>,
    /// Names whose public symbols go: the module no longer defines them.
    pub retired: Option<bald_pdb_globals::globals::Retired<'a>>,
}
/// Reuses module streams and indexes, repairing type indices when needed.
/// Global record identities, source tables and public RVAs must remain stable.
pub struct Update {
    pub reindex: Option<Reindex>,
    pub states: Vec<(usize, Vec<u8>)>,
    pub repacked: bool,
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
    /// A re-placing patch's writes to the use-count tables.
    pub uses: Option<[FileWrites; 2]>,
}
/// A re-placing patch's use-count tables and edits of the linker's records.
#[derive(Default)]
pub struct Replacing<'a> {
    pub uses: Option<[&'a [u8]; 2]>,
    pub linker: bald_pdb_incremental_linker::LinkerEdits,
    /// A section whose kept modules' contributions moved (the re-sorted
    /// exception table's): its number, and (old offset, new offset) pairs
    /// sorted by old offset.
    pub moved: Option<(u16, Vec<(u32, u32)>)>,
}
/// `sections` is the image's new section table, when the patch changed it.
pub fn prepare(
    bytes: &[u8],
    guid: [u8; 16],
    changes: &[Change<'_>],
    sections: Option<bald_pdb_incremental_edits::sections::Sections<'_>>,
    page_size: Option<u32>,
    replacing: Replacing<'_>,
    phase: &mut dyn FnMut(&str),
) -> Result<Update, String> {
    prepare_checked(bytes, guid, changes, sections, page_size, replacing, phase)
        .map_err(|error| format!("{error:#}"))
}
fn prepare_checked(
    bytes: &[u8],
    guid: [u8; 16],
    changes: &[Change<'_>],
    sections: Option<bald_pdb_incremental_edits::sections::Sections<'_>>,
    page_size: Option<u32>,
    Replacing {
        uses,
        linker: edits,
        moved,
    }: Replacing<'_>,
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
    // Each type stream's hash stream, and its record count before the patch.
    let mut hash_streams = [0; 2];
    // Each type stream's hash stream, read once: its block offsets index the
    // records in parallel, and appended records keep its old hashes.
    let mut old_hashes: [Option<Vec<u8>>; 2] = [None, None];
    let tpi = if types_changed {
        let bytes = stream(2)?;
        hash_streams[0] = u16_at(&bytes, 20)?;
        let hashes = stream(usize::from(hash_streams[0]))?;
        phase("pe-patch-tpi-gather");
        let records = bald_pdb_type_index::records(bytes, &hashes)?;
        old_hashes[0] = Some(hashes);
        records
    } else {
        types::Records::default()
    };
    phase("pe-patch-tpi-index");
    let ipi = stream(4)?;
    hash_streams[1] = u16_at(&ipi, 20)?;
    let ipi_hashes = stream(usize::from(hash_streams[1]))?;
    let mut types = [tpi, bald_pdb_type_index::records(ipi, &ipi_hashes)?];
    old_hashes[1] = Some(ipi_hashes);
    let before = [types[0].len(), types[1].len()];
    let mut appended = false;
    phase("pe-patch-type-read");
    let mut new_states = Vec::new();
    let mut reindexed = None;
    let mut changed_spaces = [false; 2];
    let replacing = changes.iter().any(|c| c.contributions.is_some());
    let graphs: Vec<_> = changes
        .iter()
        .zip(&states)
        .map(|(c, s)| {
            // A re-placing patch extends /names with what modules need.
            ensure!(
                s.fresh || replacing || names(&c.input) == *s.names,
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
    // A re-placing patch moves the edited modules' use counts, and retires
    // what no module uses any more (`bald_pdb_uses`).
    let info = stream(1)?;
    let mut uses = uses
        .filter(|_| replacing)
        .and_then(|[types, globals]| Uses::decode(types, globals, info.get(12..28)?));
    ensure!(
        !replacing || uses.is_some(),
        "the PDB records no use counts"
    );
    let mut retired = rustc_hash::FxHashSet::default();
    let mut retired_ranges = Vec::new();
    if replacing && graphs.iter().any(Option::is_some) {
        // A re-placing patch need not match a full link's bytes: changed
        // graphs append what they no longer share with their old records,
        // and no existing index moves or changes.
        for (i, change) in changes.iter().enumerate() {
            if graphs[i].is_none() {
                continue;
            }
            let state = &mut states[i];
            // Names as they are now: a re-placing patch's modules may name
            // new sources.
            state.names = std::borrow::Cow::Owned(names(&change.input));
            state.fresh = false;
            let start = [types[0].len(), types[1].len()];
            let (map, next) = types::append_graph(change.input.types, types, &state.map)?;
            types = next;
            if let Some(uses) = uses.as_mut() {
                retired.extend(uses.move_types(&state.map, &map, types[0].len())?);
            }
            state.owned = supersede(state, &map, start);
            state.map = map;
            state.total = [types[0].len(), types[1].len()];
            (state.before, state.after) = (state.total, state.total);
            state.history = None;
            let digest = type_digest(change.input.types);
            new_states.push((change.module, serialize_state(&digest, state)));
        }
        // Superseded definitions become forward references, so lookups by
        // name find the appended ones.
        if let (Some(hashes), Some(uses)) = (old_hashes[0].as_mut(), &uses) {
            retired.retain(|&index| uses.type_count(index) == 0);
            retired_ranges = retire_definitions(&mut types[0], hashes, &retired)?;
        }
        phase("pe-patch-type-append");
        changed_spaces = [true; 2];
        appended = true;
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
    let mut dbi = stream(3)?;
    let mut name_stream = stream(6)?;
    // Modules the patch adds (objects it pulled in, and new import thunks'
    // DLLs) come after the DBI's last, each with a new module stream. A
    // change names its object; import thunks' modules are no objects'.
    let linker = bald_pdb_incremental_edits::edits::has_linker_module(&dbi)?;
    let old_linker = bald_pdb_incremental_edits::edits::module_count(&dbi)? - 1;
    let mut objects = bald_pdb_incremental_linker::object_modules(&dbi)?;
    let known = objects.len();
    let added: Vec<&Change<'_>> = changes.iter().filter(|c| c.module >= known).collect();
    let thunks = bald_pdb_incremental_linker::modules::existing_thunks(
        &reader,
        &mut dbi,
        &edits,
        &mut streams,
    )?;
    if replacing {
        let strings = changes.iter().flat_map(|c| {
            c.input
                .sources
                .iter()
                .chain(c.input.symbol_names.iter().map(|(_, _, name)| name))
                .map(String::as_str)
        });
        if let Some(extended) =
            bald_pdb_incremental_edits::modules::extend_names(&name_stream, strings)?
        {
            name_stream = extended;
            streams.insert(6, name_stream.clone());
        }
    }
    let inserted = !added.is_empty() || !thunks.is_empty();
    if inserted {
        ensure!(
            added.iter().enumerate().all(|(k, c)| c.module == known + k),
            "new PDB modules out of order"
        );
        let first = reader.stream_count();
        let mut records: Vec<((&str, &str), u16, u16)> = added
            .iter()
            .enumerate()
            .map(|(k, c)| {
                let name = c.input.name.as_str();
                Ok((
                    (c.input.dbi_name.as_ref())
                        .map_or((name, name), |(m, o)| (m.as_str(), o.as_str())),
                    u16::try_from(first + k).map_err(|e| int_context(e, "too many PDB streams"))?,
                    u16::try_from(c.input.sources.len())
                        .map_err(|e| int_context(e, "too many source files"))?,
                ))
            })
            .collect::<Result<_>>()?;
        records.extend(thunks.records(first + added.len())?);
        bald_pdb_incremental_edits::modules::add_modules(&mut dbi, &records)?;
        let mut sources: Vec<&[String]> =
            added.iter().map(|c| c.input.sources.as_slice()).collect();
        sources.resize(records.len(), &[]);
        bald_pdb_incremental_edits::modules::add_file_info(&mut dbi, &sources, linker)?;
        // A module stream of its signature and no global references.
        for k in 0..added.len() {
            streams.insert(first + k, vec![4, 0, 0, 0, 0, 0, 0, 0]);
        }
        thunks.write(&mut dbi, &mut streams, first + added.len(), &edits)?;
    }
    // Each change's object module, by its DBI index.
    if inserted {
        objects = bald_pdb_incremental_linker::object_modules(&dbi)?;
    }
    let index_of = |module: usize| objects.get(module).copied().context("no such PDB module");
    let names = bald_pdb_incremental_edits::edits::name_ids(&name_stream)?;
    let mut updates = Vec::new();
    for (change, state) in changes.iter().zip(&states) {
        let built = crate::build_module_stream(&change.input, &names, &state.map, &types[1])?;
        updates.push((change, built));
    }
    let module_end = 64usize
        .checked_add(u32_at(&dbi, 24)? as usize)
        .context("DBI overflow")?;
    let contribution_end = module_end
        .checked_add(u32_at(&dbi, 28)? as usize)
        .context("DBI overflow")?;
    let records_stream = u16_at(&dbi, 20)? as usize;
    let mut global = stream(records_stream)?;
    let globals_hash_stream = u16_at(&dbi, 12)? as usize;
    let mut globals_hash: Option<bald_pdb_globals::globals::GlobalsHash> = None;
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
    let mut module_streams = Vec::with_capacity(updates.len());
    for (change, built) in &mut updates {
        let module = index_of(change.module)?;
        let at = bald_pdb_incremental_edits::edits::module_record(&dbi, module)?;
        ensure!(at + 64 <= module_end, "wrong DBI module");
        let module_stream = usize::from(u16_at(&dbi, at + 34)?);
        module_streams.push(module_stream);
        let old_size = u32_at(&dbi, at + 36)?;
        let old_lines_end = (old_size as usize)
            .checked_add(u32_at(&dbi, at + 44)? as usize)
            .context("module size overflow")?;
        let previous;
        let old_module = if let Some(data) = streams.get(&module_stream) {
            data.as_slice()
        } else {
            previous = stream(module_stream)?;
            &previous
        };
        let patched = crate::index::patch_procedures(
            old_module,
            old_size,
            &built.bytes,
            built.symbols_size,
            module,
            &mut global,
        );
        match patched {
            Ok(()) => {}
            Err(_) if change.contributions.is_some() => {
                if globals_hash.is_none() {
                    globals_hash = Some(bald_pdb_globals::globals::GlobalsHash::parse(&stream(
                        globals_hash_stream,
                    )?)?);
                }
                phase("pe-patch-globals-parse");
                bald_pdb_globals::globals::replace_procedures(
                    old_module,
                    old_size,
                    &built.bytes,
                    built.symbols_size,
                    module,
                    &mut global,
                    globals_hash.as_mut().unwrap(),
                )?;
            }
            Err(error) => return Err(error),
        }
        if let Some(first) = change.contributions.as_ref().and_then(|c| c.first()) {
            dbi.get_mut(at + 4..at + 32)
                .context("truncated DBI module")?
                .copy_from_slice(&bald_pdb_sections::sections::contribution(
                    &bald_pdb_model::Contribution {
                        module: u16::try_from(module)?,
                        ..*first
                    },
                ));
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
                    globals_hash = Some(bald_pdb_globals::globals::GlobalsHash::parse(&stream(
                        globals_hash_stream,
                    )?)?);
                }
                let previous: Vec<u32> = old_module
                    .get(old_lines_end + 4..)
                    .unwrap_or_default()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|b| u32::from_le_bytes(*b))
                    .collect();
                bald_pdb_globals::globals::replace_global_references(
                    &built.globals,
                    &previous,
                    &mut global,
                    globals_hash.as_mut().unwrap(),
                    uses.as_mut(),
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
            // An empty section of the module may share the offset.
            let mut found = 0;
            for p in (module_end + 4..contribution_end).step_by(28) {
                if u16_at(&dbi, p)? == section
                    && u32_at(&dbi, p + 4)? == offset
                    && u16_at(&dbi, p + 16)? as usize == module
                    && u32_at(&dbi, p + 8)? == old
                {
                    crate::put32(&mut dbi, p + 8, new);
                    found += 1;
                }
            }
            ensure!(found == 1, "ambiguous or changed contribution");
            if u16_at(&dbi, at + 4)? == section
                && u32_at(&dbi, at + 8)? == offset
                && u32_at(&dbi, at + 12)? == old
            {
                crate::put32(&mut dbi, at + 12, new);
            }
        }
        for &(section, offset, size, crc) in &change.data_crcs {
            let same = |dbi: &[u8], p: usize| -> Result<bool> {
                Ok(u16_at(dbi, p)? == section
                    && u32_at(dbi, p + 4)? == offset
                    && u32_at(dbi, p + 8)? == size)
            };
            let mut found = 0;
            for p in (module_end + 4..contribution_end).step_by(28) {
                if same(&dbi, p)? && u16_at(&dbi, p + 16)? as usize == module {
                    crate::put32(&mut dbi, p + 20, crc);
                    found += 1;
                }
            }
            ensure!(found == 1, "ambiguous or changed contribution");
            if same(&dbi, at + 4)? {
                crate::put32(&mut dbi, at + 24, crc);
            }
        }
    }
    if replacing {
        // A re-placed module's sources may change (a header it now
        // includes): so do its DBI file-info entries, as a full link's.
        let changed = (changes.iter())
            .filter(|c| c.contributions.is_some())
            .map(|c| Ok((index_of(c.module)?, c.input.sources.as_slice())))
            .collect::<Result<Vec<_>>>()?;
        bald_pdb_incremental_edits::modules::replace_file_info(&mut dbi, &changed)?;
    }
    if changes.iter().any(|c| c.contributions.is_some()) || inserted || !edits.is_empty() {
        let mut replaced: Vec<(usize, Vec<bald_pdb_model::Contribution>)> = Vec::new();
        for c in changes {
            if let Some(list) = &c.contributions {
                let module = u16::try_from(index_of(c.module)?)?;
                let list = list
                    .iter()
                    .map(|&c| bald_pdb_model::Contribution { module, ..c });
                replaced.push((usize::from(module), list.collect()));
            }
        }
        if linker && (inserted || !edits.removed.is_empty() || !edits.added.is_empty()) {
            let at = module_end + 4..contribution_end;
            let list = bald_pdb_incremental_linker::modules::contributions(
                &dbi[at], old_linker, &edits, &dbi,
            )?;
            replaced.push((old_linker, list));
        }
        let replaced: Vec<(usize, &[bald_pdb_model::Contribution])> = replaced
            .iter()
            .map(|(m, list)| (*m, list.as_slice()))
            .collect();
        bald_pdb_incremental_edits::edits::replace_contributions(
            &mut dbi,
            module_end,
            contribution_end,
            &replaced,
            moved
                .as_ref()
                .map(|(section, list)| (*section, list.as_slice())),
        )?;
    }
    phase("pe-patch-global-references");
    if let Some(hash) = globals_hash {
        streams.insert(globals_hash_stream, hash.encode()?);
        phase("pe-patch-globals-hash");
    }
    let publics: Vec<bald_pdb_model::PublicSymbol<'_>> = changes
        .iter()
        .flat_map(|c| c.publics.iter().cloned())
        .collect();
    let retiring = changes.iter().any(|c| c.retired.is_some());
    if !publics.is_empty() || retiring {
        let retired = |name: &[u8]| changes.iter().any(|c| c.retired.is_some_and(|f| f(name)));
        let psi_stream = usize::from(u16_at(&dbi, 16)?);
        let psi = bald_pdb_globals::globals::replace_publics(
            &stream(psi_stream)?,
            &mut global,
            &publics,
            retiring.then_some(&retired as bald_pdb_globals::globals::Retired<'_>),
        )?;
        streams.insert(psi_stream, psi);
        phase("pe-patch-publics");
    }
    streams.insert(records_stream, global);
    if let Some(headers) = sections
        && let Some(index) =
            bald_pdb_incremental_edits::sections::replace_section_map(&mut dbi, headers.headers)?
    {
        streams.insert(index, headers.headers.to_vec());
    }
    if linker {
        let sizes: Vec<_> = changes
            .iter()
            .flat_map(|c| c.sizes.iter().copied())
            .collect();
        bald_pdb_incremental_linker::modules::refresh(
            &reader,
            &mut dbi,
            &mut streams,
            sections,
            &sizes,
            &edits.groups,
        )?;
        phase("pe-patch-sections");
    }
    streams.insert(3, dbi);
    for ((_, built), module_stream) in updates.into_iter().zip(module_streams) {
        streams.insert(module_stream, built.bytes);
    }
    phase("pe-patch-global-records");
    // Appended type streams keep every old record where it was.
    let mut kept = bald_pdb_msf::msf::Kept::new();
    for (space, records) in types.into_iter().enumerate() {
        if !changed_spaces[space] {
            continue;
        }
        if appended {
            let end = records
                .offsets
                .get(before[space])
                .map_or(records.bytes.len(), |&o| o as usize);
            // Less, in TPI, the definitions retired in place.
            let mut ranges = Vec::new();
            let mut from = 56;
            for range in retired_ranges.iter().filter(|_| space == 0) {
                ranges.push(from..range.start);
                from = range.end;
            }
            ranges.push(from..end);
            kept.insert(if space == 0 { 2 } else { 4 }, ranges);
        }
        let index = if space == 0 { 2 } else { 4 };
        let hash = hash_streams[space];
        // Bald places the two type hashes immediately before GSI/PSI/records.
        ensure!(
            usize::from(hash) + 4 - space == records_stream,
            "wrong type hash stream"
        );
        // Appended records leave the others' hashes as they were.
        let (data, hashes) = if appended {
            let old = match old_hashes[space].take() {
                Some(old) => old,
                None => stream(usize::from(hash))?,
            };
            types::stream_after(records, hash, before[space], &old)?
        } else {
            types::stream(records, hash)?
        };
        streams.insert(index, data);
        streams.insert(usize::from(hash), hashes);
    }
    phase("pe-patch-type-hashes");
    let mut info = info;
    info.get_mut(12..28)
        .context("truncated GUID")?
        .copy_from_slice(&guid);
    streams.insert(1, info);
    let uses = uses.map(|mut uses| uses.writes(guid));
    // A re-placing patch matches a full link in behaviour, not bytes, so it
    // may grow streams in place rather than repack the whole file.
    let written = reader.write_back(streams, page_size, replacing, &kept)?;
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
        uses,
    })
}
