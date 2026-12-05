//! Merging into type streams a link already wrote, for incremental links.
//! Their deduplication tables must index the existing records as the full
//! merge did: each cycle as a unit, every other record in the hash chains.

use anyhow::{Context, Result, bail, ensure};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_codeview_types::{
    FIRST, Map, Records, Reference, Space, Table, merge_records, parse_record, record_iter, u32_at,
};
use rustc_hash::{FxHashMap, FxHasher};
use std::{
    collections::hash_map::Entry,
    hash::{Hash, Hasher},
};

/// The cycles among `members` (ascending, 0-based) of an existing stream
/// that a merge wrote as units: each `(first, len)`, its records contiguous.
/// A cycle needs a reference to the same or a later record, so a stream
/// without one is not searched.
pub fn cycles(records: &Records, members: &[usize]) -> Result<Vec<(usize, usize)>> {
    let n = records.len();
    ensure!(members.last().is_none_or(|&last| last < n), "invalid type record");
    let mut member = vec![false; n];
    members.iter().for_each(|&i| member[i] = true);
    let mut targets = Vec::new();
    let mut spans = vec![(0u32, 0u32); n];
    let mut forward = false;
    let mut scratch = Vec::new();
    for &i in members {
        let bytes = &records[i];
        scratch.clear();
        // Records the merger cannot parse (LF_UDT_MOD_SRC_LINE) reference
        // no other record in their stream.
        let Ok(record) = parse_record(bytes, &mut scratch) else { continue };
        let start = targets.len() as u32;
        for reference in scratch.iter().filter(|r| r.space == record.space) {
            let Some(target) = u32_at(bytes, reference.at as usize)?.checked_sub(FIRST) else { continue };
            let target = target as usize;
            if target < n && member[target] {
                forward |= target >= i;
                targets.push(target);
            }
        }
        spans[i] = (start, targets.len() as u32);
    }
    let mut found = Vec::new();
    if forward {
        let mut done: Vec<bool> = member.iter().map(|&m| !m).collect();
        bald_graph_components::components::<anyhow::Error>(
            &mut done,
            |i, k| Ok(targets[spans[i].0 as usize..spans[i].1 as usize].get(k).map(|&t| Some(t))),
            |cycle, cyclic| {
                if cyclic && cycle[cycle.len() - 1] - cycle[0] + 1 == cycle.len() {
                    found.push((cycle[0], cycle.len()));
                }
                Ok(())
            },
        )?;
        found.sort_unstable();
    }
    Ok(found)
}

/// A cycle's records for `Table::insert_cycle`: each one's bytes, and the
/// offsets of its references to positions in the cycle.
pub type CycleRecords = Vec<(Vec<u8>, Vec<usize>)>;

/// A cycle's canonical encoding and its records for `Table::insert_cycle`,
/// as the merge keys one: references from a record to another record of the
/// cycle (`first` its first index) become positions, and `translate` gives
/// every other reference's value.
pub fn cycle_key(
    records: &[&[u8]],
    first: u32,
    mut translate: impl FnMut(Reference, u32) -> Result<u32>,
) -> Result<(Vec<u8>, CycleRecords)> {
    let mut key = Vec::new();
    let mut encoded = Vec::with_capacity(records.len());
    let mut references = Vec::new();
    for &record in records {
        references.clear();
        let space = parse_record(record, &mut references)?.space;
        let mut bytes = record.to_vec();
        let mut internal = Vec::new();
        for &reference in &references {
            let at = reference.at as usize;
            let value = u32_at(record, at)?;
            if value < FIRST {
                continue;
            }
            let value = match value.checked_sub(first) {
                Some(position) if reference.space == space && (position as usize) < records.len() => {
                    internal.push(at);
                    position
                }
                _ => translate(reference, value)?,
            };
            Le::put_at::<u32>(&mut bytes, at, value);
        }
        key.extend_from_slice(&bytes);
        key.extend_from_slice(&(internal.len() as u16).to_le_bytes());
        key.extend(internal.iter().flat_map(|&at| (at as u16).to_le_bytes()));
        encoded.push((bytes, internal));
    }
    Ok((key, encoded))
}

/// A table over existing `records` that deduplicates against the `seeds`
/// (0-based) as the merge that wrote them did; anything else inserted is
/// appended. Each of the seeds' `cycles` is indexed by its canonical
/// encoding; other records go in the hash chains. With `unique`, seeds the
/// merge would have deduplicated are an error: re-merging them would not
/// reproduce these records.
pub fn indexed(records: Records, seeds: impl IntoIterator<Item = usize>, unique: bool) -> Result<Table> {
    let n = records.len();
    let mut table =
        Table { next: vec![u32::MAX; n], records, heads: FxHashMap::default(), cycles: FxHashMap::default() };
    let mut seeds: Vec<usize> = seeds.into_iter().collect();
    seeds.sort_unstable();
    seeds.dedup();
    let cycles = cycles(&table.records, &seeds)?;
    let mut in_cycle = vec![false; if cycles.is_empty() { 0 } else { n }];
    for &(first, len) in &cycles {
        in_cycle[first..first + len].fill(true);
        let members: Vec<&[u8]> = (first..first + len).map(|i| &table.records[i]).collect();
        let first = FIRST + first as u32;
        let (key, _) = cycle_key(&members, first, |_, value| Ok(value))?;
        match table.cycles.entry(key.into()) {
            // The merge reuses the first of identical cycles.
            Entry::Occupied(_) if unique => bail!("duplicate type cycle at {first:#x}"),
            Entry::Occupied(_) => {}
            Entry::Vacant(entry) => {
                entry.insert(first);
            }
        }
    }
    for i in seeds {
        if in_cycle.get(i) == Some(&true) {
            continue;
        }
        let record = &table.records[i];
        let mut hash = FxHasher::default();
        record.hash(&mut hash);
        let head = table.heads.entry(hash.finish()).or_insert(u32::MAX);
        if unique {
            let mut current = *head;
            while current != u32::MAX {
                ensure!(&table.records[current as usize] != record, "duplicate type {:#x}", FIRST + i as u32);
                current = table.next[current as usize];
            }
        }
        table.next[i] = *head;
        *head = i as u32;
    }
    Ok(table)
}

/// The first `len` records, in a new stream.
fn prefix(records: &Records, len: usize) -> Result<Records> {
    let mut prefix = Records::default();
    for record in records.iter().take(len) {
        prefix.push(record)?;
    }
    Ok(prefix)
}

pub struct PrefixMerge {
    pub map: Map,
    pub records: [Records; 2],
}
/// Run the production DFS/interner against exactly the types preceding a module.
pub fn merge_prefix(raw: &[u8], old: &[Records; 2], before: [usize; 2]) -> Result<PrefixMerge> {
    let table = |space: usize| -> Result<Table> {
        ensure!(before[space] <= old[space].len(), "invalid type prefix");
        indexed(prefix(&old[space], before[space])?, 0..before[space], true).context("duplicate prefix type")
    };
    let (mut tpi, mut ipi) = (table(0)?, table(1)?);
    let map = embedded_map(raw, &mut tpi, &mut ipi)?;
    Ok(PrefixMerge { map, records: [tpi.records, ipi.records] })
}

/// Merge an object's embedded `.debug$T` stream (signature included) into
/// `tpi`/`ipi`, returning its index map.
pub fn embedded_map(raw: &[u8], tpi: &mut Table, ipi: &mut Table) -> Result<Map> {
    let mut references: Vec<Reference> = Vec::new();
    let records = if raw.is_empty() {
        Vec::new()
    } else {
        ensure!(u32_at(raw, 0)? == 4, "unsupported type signature");
        record_iter(&raw[4..]).map(|r| parse_record(r?, &mut references)).collect::<Result<Vec<_>>>()?
    };
    Ok(Map::embedded(merge_records(&records, &references, None, tpi, ipi)?))
}

/// Append an object's edited type graph to the type streams, reusing only
/// the records its previous graph mapped to (`previous`); no existing index
/// changes.
pub fn append_graph(raw: &[u8], records: [Records; 2], previous: &Map) -> Result<(Map, [Records; 2])> {
    let [tpi, ipi] = records;
    let seeds = |space: Space| {
        previous
            .records
            .iter()
            .filter(move |index| index.space == space && index.value != u32::MAX)
            .map(|index| (index.value - FIRST) as usize)
    };
    let mut tpi = indexed(tpi, seeds(Space::Type), false)?;
    let mut ipi = indexed(ipi, seeds(Space::Id), false)?;
    let map = embedded_map(raw, &mut tpi, &mut ipi)?;
    Ok((map, [tpi.records, ipi.records]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(stream: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        let size = (4 + payload.len()).next_multiple_of(4);
        stream.extend_from_slice(&((size - 2) as u16).to_le_bytes());
        stream.extend_from_slice(&kind.to_le_bytes());
        stream.extend_from_slice(payload);
        for n in (1..=size - 4 - payload.len()).rev() {
            stream.push(0xf0 + n as u8);
        }
    }

    /// A random object type stream of pointers and argument lists, with
    /// cycles and forward references, sometimes repeating `shared`.
    fn object(random: &mut impl FnMut(u64) -> u64, shared: &[u8]) -> Vec<u8> {
        if random(3) == 0 {
            return shared.to_vec();
        }
        let len = 1 + random(7) as u32;
        let mut stream = 4u32.to_le_bytes().to_vec();
        for _ in 0..len {
            if random(3) == 0 {
                let count = 1 + random(3) as u32;
                let mut args = count.to_le_bytes().to_vec();
                (0..count).for_each(|_| args.extend_from_slice(&(FIRST + random(len.into()) as u32).to_le_bytes()));
                record(&mut stream, 0x1201, &args);
            } else {
                let target = if random(4) == 0 { 0x74 } else { FIRST + random(len.into()) as u32 };
                record(&mut stream, 0x1002, &[target.to_le_bytes(), 0x1000cu32.to_le_bytes()].concat());
            }
        }
        stream
    }

    /// Indexing a merged stream and merging more objects into it is merging
    /// them all from the start, and re-merging what it holds adds nothing.
    #[test]
    fn indexed_streams_continue_the_merge_with_cycles() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut random = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut cyclic = 0;
        for _ in 0..500 {
            let shared = object(&mut random, &[]);
            let objects: Vec<Vec<u8>> = (0..1 + random(5)).map(|_| object(&mut random, &shared)).collect();
            let split = random(objects.len() as u64 + 1) as usize;
            let (mut tpi, mut ipi) = (Table::default(), Table::default());
            let maps: Vec<Map> = objects.iter().map(|raw| embedded_map(raw, &mut tpi, &mut ipi).unwrap()).collect();
            let all = tpi.records.len();
            cyclic += usize::from(!tpi.cycles.is_empty());

            let (mut prefix, mut ids) = (Table::default(), Table::default());
            for raw in &objects[..split] {
                embedded_map(raw, &mut prefix, &mut ids).unwrap();
            }
            let len = prefix.records.len();
            let mut resumed = indexed(prefix.records, 0..len, true).unwrap();
            for (raw, map) in objects[split..].iter().zip(&maps[split..]) {
                assert_eq!(embedded_map(raw, &mut resumed, &mut ids).unwrap().records, map.records);
            }
            assert_eq!(resumed.records.bytes, tpi.records.bytes);

            let mut again = indexed(resumed.records, 0..all, true).unwrap();
            for (raw, map) in objects.iter().zip(&maps) {
                assert_eq!(embedded_map(raw, &mut again, &mut ids).unwrap().records, map.records);
            }
            assert_eq!(again.records.len(), all);
        }
        assert!(cyclic > 100, "only {cyclic} merges had cycles");
    }

    #[test]
    fn unique_indexing_rejects_duplicates_and_keeps_the_first_cycle() {
        let mut stream = 4u32.to_le_bytes().to_vec();
        for target in [FIRST + 1, FIRST, FIRST + 3, FIRST + 2] {
            record(&mut stream, 0x1002, &[target.to_le_bytes(), 0x1000cu32.to_le_bytes()].concat());
        }
        let mut records = Records::default();
        for r in record_iter(&stream[4..]) {
            records.push(r.unwrap()).unwrap();
        }
        // Two identical rings: a merge would have written one.
        let error = indexed(records, 0..4, true).err().unwrap();
        assert!(format!("{error:#}").contains("duplicate type cycle at 0x1002"), "{error:#}");
        let mut records = Records::default();
        for r in record_iter(&stream[4..]) {
            records.push(r.unwrap()).unwrap();
        }
        let mut table = indexed(records, 0..4, false).unwrap();
        let mut ids = Table::default();
        let ring = [4u32.to_le_bytes().to_vec(), stream[4..28].to_vec()].concat();
        let map = embedded_map(&ring, &mut table, &mut ids).unwrap();
        assert_eq!(map.records.iter().map(|i| i.value).collect::<Vec<_>>(), [FIRST, FIRST + 1]);
        assert_eq!(table.records.len(), 4);
    }
}
