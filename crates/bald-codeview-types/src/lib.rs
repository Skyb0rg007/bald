use anyhow::{Context, Result, bail, ensure};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_error::implementation::integer_context as int_context;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::{
    hash::{Hash, Hasher},
    sync::Arc,
};

use bald_pdb_model::{hash_string_v1, push32};
pub const FIRST: u32 = 0x1000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Space {
    Type,
    Id,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Index {
    pub space: Space,
    pub value: u32,
}
#[derive(Clone, Copy)]
pub struct Reference {
    pub at: u16,
    pub space: Space,
}
pub struct Record<'a> {
    pub bytes: &'a [u8],
    // References share one buffer per input stream, avoiding a small heap
    // allocation for almost every compiler type record.
    pub refs_start: u32,
    pub refs_len: u16,
    pub space: Space,
}

impl Record<'_> {
    pub fn references<'r>(&self, references: &'r [Reference]) -> &'r [Reference] {
        let start = self.refs_start as usize;
        &references[start..start + usize::from(self.refs_len)]
    }
}

pub fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    bald_binary_read::read_u16_le(b, at)
        .with_context(|| if at > usize::MAX - 2 { "CodeView offset overflow" } else { "truncated CodeView u16" })
}
pub fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    bald_binary_read::read_u32_le(b, at)
        .with_context(|| if at > usize::MAX - 4 { "CodeView offset overflow" } else { "truncated CodeView u32" })
}
pub fn cstring_end(b: &[u8], at: usize) -> Result<usize> {
    let tail = b.get(at..).context("truncated CodeView string")?;
    Ok(at + memchr::memchr(0, tail).context("unterminated CodeView string")? + 1)
}
pub fn numeric_end(b: &[u8], at: usize) -> Result<usize> {
    let kind = u16_at(b, at)?;
    let size = match kind {
        0..0x8000 => 0,
        0x8000 => 1,
        // LF_REAL16 is a 2-byte half float.
        0x8001 | 0x8002 | 0x801c => 2,
        0x8003..=0x8005 => 4,
        0x8006 | 0x8009 | 0x800a | 0x801a => 8,
        0x8007 => 10,
        0x8008 | 0x800d | 0x8017..=0x8019 => 16,
        0x800b => 6,
        0x800c => 8,
        0x800e => 20,
        0x800f => 32,
        0x8010 => 2 + usize::from(u16_at(b, at + 2)?),
        // LF_UTF8STRING is NUL-terminated, not length-prefixed.
        0x801b => return cstring_end(b, at + 2),
        _ => bail!("unsupported CodeView numeric leaf {kind:#06x}"),
    };
    let end = at + 2 + size;
    ensure!(end <= b.len(), "truncated CodeView numeric leaf");
    Ok(end)
}

/// Length-prefixed records, including prefix, excluding the C13 signature.
/// The length includes record padding, so no speculative alignment is needed.
pub fn records(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    record_iter(bytes).collect()
}
/// Stream validated record views without allocating a second pointer table.
pub fn record_iter(mut bytes: &[u8]) -> impl Iterator<Item = Result<&[u8]>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let record = (|| {
            let size = usize::from(u16_at(bytes, 0)?) + 2;
            ensure!(size >= 4, "CodeView record is shorter than its header");
            let record = bytes.get(..size).context("truncated CodeView record")?;
            bytes = &bytes[size..];
            Ok(record)
        })();
        if record.is_err() {
            bytes = &[];
        }
        Some(record)
    })
}

fn intro_virtual(attrs: u16) -> bool {
    matches!((attrs >> 2) & 7, 4 | 6)
}
fn add_refs(b: &[u8], refs: &mut Vec<Reference>, at: usize, count: usize, space: Space) -> Result<()> {
    ensure!(count <= b.len().saturating_sub(at) / 4 && at <= b.len(), "truncated CodeView type references");
    ensure!(b.len() <= u16::MAX as usize + 2, "CodeView record exceeds its 16-bit length");
    refs.extend((0..count).map(|i| Reference { at: (at + i * 4) as u16, space }));
    Ok(())
}

pub fn parse_record<'a>(b: &'a [u8], refs: &mut Vec<Reference>) -> Result<Record<'a>> {
    use Space::{Id, Type};
    let kind = u16_at(b, 2)?;
    let space = if (0x1601..=0x1607).contains(&kind) { Id } else { Type };
    let refs_start = refs.len();
    // Offsets below include the four-byte record prefix.
    match kind {
        0x1001 | 0x1205 => add_refs(b, refs, 4, 1, Type)?,
        0x1002 => {
            add_refs(b, refs, 4, 1, Type)?;
            let attrs = u32_at(b, 8)?;
            ensure!(!matches!(attrs & 31, 3..=9), "based CodeView pointers are not supported");
            if matches!((attrs >> 5) & 7, 2 | 3) {
                add_refs(b, refs, 12, 1, Type)?;
            }
        }
        0x1008 => {
            add_refs(b, refs, 4, 1, Type)?;
            add_refs(b, refs, 12, 1, Type)?;
        }
        0x1009 => {
            add_refs(b, refs, 4, 3, Type)?;
            add_refs(b, refs, 20, 1, Type)?;
        }
        0x1201 | 0x1604 => add_refs(b, refs, 8, u32_at(b, 4)? as usize, if kind == 0x1201 { Type } else { Id })?,
        0x1503 | 0x151d | 0x1602 => add_refs(b, refs, 4, 2, Type)?,
        0x1504 | 0x1505 | 0x1519 | 0x1608 | 0x1609 | 0x160b => add_refs(b, refs, 8, 3, Type)?,
        0x1506 | 0x160a => add_refs(b, refs, 8, 1, Type)?,
        0x1507 => add_refs(b, refs, 8, 2, Type)?,
        0x1601 => {
            add_refs(b, refs, 4, 1, Id)?;
            add_refs(b, refs, 8, 1, Type)?;
        }
        0x1603 => add_refs(b, refs, 6, usize::from(u16_at(b, 4)?), Id)?,
        0x1605 => add_refs(b, refs, 4, 1, Id)?,
        0x1606 => {
            add_refs(b, refs, 4, 1, Type)?;
            add_refs(b, refs, 8, 1, Id)?;
        }
        // MOD_SRC_LINE references a PDB /names offset, not an object-file ID.
        0x1607 => {
            bail!("LF_UDT_MOD_SRC_LINE requires a PDB string table, not embedded object types")
        }
        0x1206 => {
            let mut at = 4;
            while at < b.len() {
                let attrs = u16_at(b, at)?;
                add_refs(b, refs, at + 4, 1, Type)?;
                at += if intro_virtual(attrs) { 12 } else { 8 };
                ensure!(at <= b.len(), "truncated CodeView method list");
            }
        }
        0x1203 => {
            let mut at = 4;
            while at < b.len() {
                if b[at] >= 0xf0 {
                    let size = usize::from(b[at] & 15);
                    ensure!(size > 0 && size <= 3 && at + size <= b.len(), "invalid CodeView field padding");
                    for i in 0..size {
                        ensure!(b[at + i] == 0xf0 + (size - i) as u8, "invalid CodeView field padding");
                    }
                    at += size;
                    continue;
                }
                let leaf = u16_at(b, at)?;
                let start = at;
                at = match leaf {
                    0x1400 | 0x151a => {
                        add_refs(b, refs, start + 4, 1, Type)?;
                        numeric_end(b, start + 8)?
                    }
                    0x1401 | 0x1402 => {
                        add_refs(b, refs, start + 4, 2, Type)?;
                        numeric_end(b, numeric_end(b, start + 12)?)?
                    }
                    0x1502 => cstring_end(b, numeric_end(b, start + 4)?)?,
                    0x150d => {
                        add_refs(b, refs, start + 4, 1, Type)?;
                        cstring_end(b, numeric_end(b, start + 8)?)?
                    }
                    0x150e | 0x150f | 0x1510 | 0x1512 => {
                        add_refs(b, refs, start + 4, 1, Type)?;
                        cstring_end(b, start + 8)?
                    }
                    0x1511 => {
                        add_refs(b, refs, start + 4, 1, Type)?;
                        cstring_end(b, start + if intro_virtual(u16_at(b, start + 2)?) { 12 } else { 8 })?
                    }
                    0x1404 | 0x1409 => {
                        add_refs(b, refs, start + 4, 1, Type)?;
                        start + 8
                    }
                    0x140a => {
                        add_refs(b, refs, start + 4, 1, Type)?;
                        start + 12
                    }
                    _ => bail!("unsupported CodeView field leaf {leaf:#06x}"),
                };
                ensure!(at <= b.len(), "truncated CodeView field list");
            }
        }
        0x000a => {
            let count = usize::from(u16_at(b, 4)?);
            ensure!(6 + count.div_ceil(2) <= b.len(), "truncated LF_VTSHAPE");
        }
        0x000e => {
            u16_at(b, 4)?;
        }
        0x150a => {
            add_refs(b, refs, 4, 1, Type)?;
            cstring_end(b, 8)?;
        } // LF_ALIAS
        0x1515 => {
            bail!("LF_TYPESERVER2 must be the first and only object type record")
        }
        0x1509 => bail!("LF_PRECOMP must be the first object type record"),
        0x0014 => bail!("LF_ENDPRECOMP requires the PCH object merger"),
        _ => bail!("unsupported CodeView type leaf {kind:#06x}"),
    }
    let minimum = match kind {
        0x1001 | 0x1205 => 10,
        0x1002 => 12,
        0x1008 => 16,
        0x1009 => 28,
        0x1606 => 16,
        0x151d => 20,
        _ => 4,
    };
    ensure!(b.len() >= minimum, "truncated CodeView type payload");
    match kind {
        0x1503 => {
            cstring_end(b, numeric_end(b, 12)?)?;
        }
        0x1504 | 0x1505 | 0x1519 | 0x1506 | 0x1507 | 0x1608..=0x160b => {
            let (start, options) = udt_name(b, kind)?.context("not a user-defined type")?;
            let end = cstring_end(b, start)?;
            if options & 0x200 != 0 {
                cstring_end(b, end)?;
            }
        }
        0x1601 | 0x1602 => {
            cstring_end(b, 12)?;
        }
        0x1605 => {
            cstring_end(b, 8)?;
        }
        0x151d => {
            let length = u32_at(b, 16)? as usize;
            ensure!(length <= b.len() - 20, "truncated vtable names");
        }
        0x1002 if matches!((u32_at(b, 8)? >> 5) & 7, 2 | 3) => {
            u16_at(b, 16)?;
        }
        _ => {}
    }
    u32::try_from(refs.len()).map_err(|e| int_context(e, "too many CodeView references"))?;
    Ok(Record {
        bytes: b,
        refs_start: u32::try_from(refs_start).map_err(|e| int_context(e, "too many CodeView references"))?,
        refs_len: u16::try_from(refs.len() - refs_start)
            .map_err(|e| int_context(e, "too many references in one CodeView record"))?,
        space,
    })
}

pub fn fuzz_decoders(data: &[u8]) {
    let mut candidates = Vec::with_capacity(2);
    candidates.push(data.to_vec());
    if data.len() <= usize::from(u16::MAX) - 2 {
        let mut framed = Vec::with_capacity(data.len() + 2);
        framed.extend_from_slice(&(data.len() as u16 + 2).to_le_bytes());
        framed.extend_from_slice(data);
        candidates.push(framed);
    }
    for candidate in &candidates {
        let mut references = Vec::new();
        for record in record_iter(candidate) {
            let Ok(record) = record else {
                break;
            };
            let _ = parse_record(record, &mut references);
        }
    }
}

/// Packed type records avoid a heap allocation and a pointer-sized Vec header
/// for every unique type. Large applications contain millions of these.
pub struct Records {
    pub bytes: Vec<u8>,
    pub offsets: Vec<u32>,
}
impl Default for Records {
    fn default() -> Self {
        // Leave the TPI/IPI header in place so stream assembly can transfer
        // the complete payload without another multi-gigabyte allocation.
        Self { bytes: vec![0; 56], offsets: Vec::new() }
    }
}
impl Records {
    /// Keep the gathered stream allocation; only its record-offset table is new.
    pub fn from_stream(mut bytes: Vec<u8>) -> Result<Self> {
        ensure!(u32_at(&bytes, 4)? == 56 && u32_at(&bytes, 8)? == FIRST, "unsupported type stream");
        let count = u32_at(&bytes, 12)?.checked_sub(FIRST).context("invalid type range")? as usize;
        let payload = bytes.get(56..).context("truncated types")?;
        ensure!(
            bytes.len() <= u32::MAX as usize
                && payload.len() == u32_at(&bytes, 16)? as usize
                && count <= payload.len() / 4,
            "invalid type stream size"
        );
        let mut offsets = Vec::with_capacity(count);
        let mut at = 56;
        for record in record_iter(payload) {
            offsets.push(at as u32);
            at += record?.len();
        }
        ensure!(offsets.len() == count, "type count mismatch");
        bytes[..56].fill(0);
        Ok(Self { bytes, offsets })
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }
    pub fn get(&self, index: usize) -> Option<&[u8]> {
        let &start = self.offsets.get(index)?;
        let end = self.offsets.get(index + 1).map_or(self.bytes.len(), |&n| n as usize);
        Some(&self.bytes[start as usize..end])
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        (0..self.len()).map(|i| self.get(i).unwrap())
    }
    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self.bytes.len().checked_add(bytes.len()).context("PDB type stream overflow")?;
        ensure!(end <= u32::MAX as usize, "PDB type stream exceeds 4 GiB");
        self.offsets.push(self.bytes.len() as u32);
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}
impl std::ops::Index<usize> for Records {
    type Output = [u8];
    fn index(&self, index: usize) -> &Self::Output {
        self.get(index).unwrap()
    }
}

#[derive(Default)]
pub struct Table {
    pub records: Records,
    // A hash is only a lookup accelerator: compare complete remapped records
    // along the collision chain before deduplicating. Store each payload once.
    pub heads: FxHashMap<u64, u32>,
    pub next: Vec<u32>,
    /// Each distinct cycle's canonical encoding (see `merge_cycle`) and the
    /// index of its first record; its records are contiguous.
    pub cycles: FxHashMap<Box<[u8]>, u32>,
}
impl Table {
    pub fn insert(&mut self, bytes: &[u8]) -> Result<u32> {
        let mut hash = FxHasher::default();
        bytes.hash(&mut hash);
        let hash = hash.finish();
        self.insert_hashed(bytes, hash)
    }
    /// A table over existing `records` that deduplicates only against the
    /// `seeds` (0-based); anything else inserted is appended.
    fn seeded(records: Records, seeds: impl IntoIterator<Item = usize>) -> Result<Self> {
        let mut table = Self {
            next: vec![u32::MAX; records.len()],
            records,
            heads: FxHashMap::default(),
            cycles: FxHashMap::default(),
        };
        let mut seeds: Vec<usize> = seeds.into_iter().collect();
        seeds.sort_unstable();
        seeds.dedup();
        for i in seeds {
            let record = table.records.get(i).context("invalid type seed")?;
            let mut hash = FxHasher::default();
            record.hash(&mut hash);
            let head = table.heads.entry(hash.finish()).or_insert(u32::MAX);
            table.next[i] = *head;
            *head = i as u32;
        }
        Ok(table)
    }
    pub fn insert_hashed(&mut self, bytes: &[u8], hash: u64) -> Result<u32> {
        let entry = self.heads.entry(hash).or_insert(u32::MAX);
        let head = *entry;
        let mut current = head;
        while current != u32::MAX {
            if self.records.get(current as usize).unwrap() == bytes {
                return Ok(FIRST + current);
            }
            current = self.next[current as usize];
        }
        let index = Self::next_index(&self.records)?;
        *entry = index - FIRST;
        self.next.push(head);
        self.records.push(bytes)?;
        Ok(index)
    }
    /// Insert a cycle's records, given with the references inside the cycle
    /// as offsets of placeholder positions (see `merge_cycle`). An identical
    /// cycle reuses its records. Return the index of the first record.
    ///
    /// The records are not entered in the deduplication chains, so a record
    /// outside a cycle never deduplicates against one inside. The parallel
    /// merger's fingerprints keep the two apart in the same way.
    pub fn insert_cycle(&mut self, key: Vec<u8>, members: &[(Vec<u8>, Vec<usize>)]) -> Result<u32> {
        if let Some(&first) = self.cycles.get(key.as_slice()) {
            return Ok(first);
        }
        let first = Self::next_index(&self.records)?;
        u32::try_from(members.len()).ok().and_then(|n| first.checked_add(n - 1)).context("PDB type index overflow")?;
        let mut bytes = Vec::new();
        for (record, internal) in members {
            bytes.clear();
            bytes.extend_from_slice(record);
            for &at in internal {
                let position = u32_at(&bytes, at)?;
                Le::put_at::<u32>(&mut bytes, at, first + position);
            }
            self.next.push(u32::MAX);
            self.records.push(&bytes)?;
        }
        self.cycles.insert(key.into(), first);
        Ok(first)
    }
    fn next_index(records: &Records) -> Result<u32> {
        u32::try_from(records.len()).ok().and_then(|n| n.checked_add(FIRST)).context("PDB type index overflow")
    }
}
/// An embedded object has one mixed namespace. A type-server has two maps,
/// stored together and shared by every object referring to that PDB.
#[derive(Clone, Default)]
pub struct Map {
    pub records: Arc<[Index]>,
    pub id_start: Option<usize>,
}
impl Map {
    pub fn embedded(records: Vec<Index>) -> Self {
        Self { records: records.into(), id_start: None }
    }
    pub fn remap(&self, value: u32, space: Space) -> Result<u32> {
        let records = match self.id_start {
            Some(start) if space == Space::Id => &self.records[start..],
            Some(start) => &self.records[..start],
            None => &self.records,
        };
        remap(records, value, space)
    }
}

pub struct Merged {
    pub maps: Vec<Map>,
    pub types: Records,
    pub ids: Records,
    /// Modules whose compiler PDB cannot be used, and why: they have no debug information.
    pub unusable: Vec<(usize, String)>,
}

pub fn merge_records(
    records: &[Record<'_>],
    references: &[Reference],
    id_start: Option<usize>,
    tpi: &mut Table,
    ipi: &mut Table,
) -> Result<Vec<Index>> {
    merge_records_seeded(records, references, id_start, tpi, ipi, &[])
}

pub fn merge_records_seeded(
    records: &[Record<'_>],
    references: &[Reference],
    id_start: Option<usize>,
    tpi: &mut Table,
    ipi: &mut Table,
    prefix: &[Index],
) -> Result<Vec<Index>> {
    let dependency = |value: u32, space: Space| {
        (value - FIRST) as usize + if space == Space::Id { id_start.unwrap_or(0) } else { 0 }
    };
    let mut map: Vec<Option<Index>> = vec![None; records.len()];
    for (slot, &index) in map.iter_mut().zip(prefix) {
        *slot = Some(index);
    }
    let mut visiting = vec![false; records.len()];
    // Explicit DFS supports non-topological inputs without recursive
    // call-stack growth or repeated whole-stream retry passes.
    let mut stack = Vec::new();
    // Most input records deduplicate. Reuse one remapping buffer and copy a
    // payload into the packed table only when it is actually new.
    let mut bytes = Vec::new();
    let mut cyclic = false;
    'roots: for root in 0..records.len() {
        if map[root].is_some() {
            continue;
        }
        if is_precompiled_end(records[root].bytes) {
            map[root] = Some(Index { space: Space::Type, value: u32::MAX });
            continue;
        }
        stack.push((root, 0usize));
        visiting[root] = true;
        while let Some((index, next_ref)) = stack.last_mut() {
            let index = *index;
            let rec = &records[index];
            if let Some(reference) = rec.references(references).get(*next_ref) {
                *next_ref += 1;
                let value = u32_at(rec.bytes, reference.at as usize)?;
                if value < FIRST {
                    ensure!(reference.space == Space::Type || value == 0, "nonzero simple item ID {value:#x}");
                    continue;
                }
                let dependency = dependency(value, reference.space);
                let target = records.get(dependency).context("CodeView type index is out of range")?;
                ensure!(target.space == reference.space, "CodeView type/item index namespace mismatch");
                ensure!(!is_precompiled_end(target.bytes), "removed CodeView type referenced");
                if map[dependency].is_none() {
                    if visiting[dependency] {
                        cyclic = true;
                        break 'roots;
                    }
                    visiting[dependency] = true;
                    stack.push((dependency, 0));
                }
                continue;
            }
            bytes.clear();
            bytes.extend_from_slice(rec.bytes);
            for reference in rec.references(references) {
                let value = u32_at(&bytes, reference.at as usize)?;
                if value >= FIRST {
                    Le::put_at::<u32>(
                        &mut bytes,
                        reference.at as usize,
                        map[dependency(value, reference.space)].expect("visited type dependency").value,
                    );
                }
            }
            pad_record(&mut bytes);
            let length = u16::try_from(bytes.len() - 2).map_err(|e| int_context(e, "PDB type record is too large"))?;
            Le::put_at::<u16>(&mut bytes, 0, length);
            let value = if rec.space == Space::Type { tpi.insert(&bytes)? } else { ipi.insert(&bytes)? };
            map[index] = Some(Index { space: rec.space, value });
            visiting[index] = false;
            stack.pop();
        }
    }
    if cyclic {
        // Every record the DFS finished is outside any cycle: a cycle through
        // it would have been found before it finished. The components of the
        // rest therefore continue its postorder, as one full pass would.
        let mut done: Vec<bool> = map.iter().map(Option::is_some).collect();
        for (index, record) in records.iter().enumerate() {
            if !done[index] && is_precompiled_end(record.bytes) {
                map[index] = Some(Index { space: Space::Type, value: u32::MAX });
                done[index] = true;
            }
        }
        components(records, references, id_start, &mut done, |members, cycle| {
            let table = if records[members[0]].space == Space::Type { &mut *tpi } else { &mut *ipi };
            if cycle {
                merge_cycle(records, references, members, &dependency, &mut map, table)
            } else {
                let index = members[0];
                let rec = &records[index];
                bytes.clear();
                bytes.extend_from_slice(rec.bytes);
                for reference in rec.references(references) {
                    let value = u32_at(&bytes, reference.at as usize)?;
                    if value >= FIRST {
                        let target = map[dependency(value, reference.space)].expect("merged type dependency");
                        Le::put_at::<u32>(&mut bytes, reference.at as usize, target.value);
                    }
                }
                pad_record(&mut bytes);
                let length =
                    u16::try_from(bytes.len() - 2).map_err(|e| int_context(e, "PDB type record is too large"))?;
                Le::put_at::<u16>(&mut bytes, 0, length);
                map[index] = Some(Index { space: rec.space, value: table.insert(&bytes)? });
                Ok(())
            }
        })?;
    }
    Ok(map.into_iter().map(|v| v.expect("merged all records")).collect())
}

/// The record a reference leads to, if any, after checking the reference
/// as the mergers require.
fn target(
    records: &[Record<'_>],
    id_start: Option<usize>,
    record: &Record<'_>,
    reference: Reference,
) -> Result<Option<usize>> {
    let value = u32_at(record.bytes, reference.at as usize)?;
    if value < FIRST {
        ensure!(reference.space == Space::Type || value == 0, "nonzero simple item ID {value:#x}");
        return Ok(None);
    }
    let target = (value - FIRST) as usize + if reference.space == Space::Id { id_start.unwrap_or(0) } else { 0 };
    let found = records.get(target).context("CodeView type index is out of range")?;
    ensure!(found.space == reference.space, "CodeView type/item index namespace mismatch");
    ensure!(!is_precompiled_end(found.bytes), "removed CodeView type referenced");
    Ok(Some(target))
}

/// The strongly connected components of the records not yet `done`, in
/// the order and form `bald_graph_components::components` gives, with every
/// reference checked as the mergers require.
pub fn components(
    records: &[Record<'_>],
    references: &[Reference],
    id_start: Option<usize>,
    done: &mut [bool],
    emit: impl FnMut(&[usize], bool) -> Result<()>,
) -> Result<()> {
    bald_graph_components::components(
        done,
        |index, i| {
            let record = &records[index];
            record
                .references(references)
                .get(i)
                .map(|&reference| target(records, id_start, record, reference))
                .transpose()
        },
        emit,
    )
}

/// Merge a cycle's records as one unit. Its canonical encoding gives each
/// record, in input order, its remapped bytes with every reference inside
/// the cycle replaced by the target's position in the cycle, and the offsets
/// of those references. An identical earlier cycle supplies its indices;
/// otherwise the records take consecutive new ones.
fn merge_cycle(
    records: &[Record<'_>],
    references: &[Reference],
    members: &[usize],
    dependency: &impl Fn(u32, Space) -> usize,
    map: &mut [Option<Index>],
    table: &mut Table,
) -> Result<()> {
    let space = records[members[0]].space;
    let mut key = Vec::new();
    let mut encoded = Vec::with_capacity(members.len());
    for &member in members {
        let record = &records[member];
        ensure!(record.space == space, "CodeView type/item index namespace mismatch");
        let mut bytes = record.bytes.to_vec();
        let mut internal = Vec::new();
        for reference in record.references(references) {
            let at = reference.at as usize;
            let value = u32_at(&bytes, at)?;
            if value < FIRST {
                continue;
            }
            let target = dependency(value, reference.space);
            let value = if let Ok(position) = members.binary_search(&target) {
                internal.push(at);
                position as u32
            } else {
                map[target].expect("merged type dependency").value
            };
            Le::put_at::<u32>(&mut bytes, at, value);
        }
        pad_record(&mut bytes);
        let length = u16::try_from(bytes.len() - 2).map_err(|e| int_context(e, "PDB type record is too large"))?;
        Le::put_at::<u16>(&mut bytes, 0, length);
        key.extend_from_slice(&bytes);
        key.extend_from_slice(&(internal.len() as u16).to_le_bytes());
        key.extend(internal.iter().flat_map(|&at| (at as u16).to_le_bytes()));
        encoded.push((bytes, internal));
    }
    let first = table.insert_cycle(key, &encoded)?;
    for (position, &member) in members.iter().enumerate() {
        map[member] = Some(Index { space, value: first + position as u32 });
    }
    Ok(())
}

/// CodeView types in a PDB must be four-byte aligned, even for producers
/// that omit padding in the object stream.
fn pad_record(bytes: &mut Vec<u8>) {
    let padding = (4 - bytes.len() % 4) % 4;
    for n in (1..=padding).rev() {
        bytes.push(0xf0 + n as u8);
    }
}

fn remap(map: &[Index], value: u32, space: Space) -> Result<u32> {
    if value < FIRST {
        ensure!(space == Space::Type || value == 0, "nonzero simple CodeView item ID");
        return Ok(value);
    }
    let mapped = map.get((value - FIRST) as usize).context("CodeView symbol type index is out of range")?;
    ensure!(mapped.space == space, "CodeView symbol type/item namespace mismatch");
    ensure!(mapped.value != u32::MAX, "removed CodeView type referenced");
    Ok(mapped.value)
}

// PDB hashBufV8: reflected CRC32 with a zero initial accumulator, no final xor.
pub fn record_crc(bytes: &[u8]) -> u32 {
    bald_pdb_model::record_crc(bytes)
}

/// A user-defined type record's name offset and property bits. The kinds
/// MSVC 2019 and later emit (LF_CLASS2, LF_STRUCTURE2, LF_UNION2 and
/// LF_INTERFACE2) widen the property field to 32 bits and move the member
/// count, a numeric leaf, after the type indices, which keep their offsets.
fn udt_name(b: &[u8], kind: u16) -> Result<Option<(usize, u16)>> {
    Ok(Some(match kind {
        0x1504 | 0x1505 | 0x1519 => (numeric_end(b, 20)?, u16_at(b, 6)?),
        0x1608 | 0x1609 | 0x160b => (numeric_end(b, numeric_end(b, 20)?)?, u16_at(b, 4)?),
        0x160a => (numeric_end(b, numeric_end(b, 12)?)?, u16_at(b, 4)?),
        0x1506 => (numeric_end(b, 12)?, u16_at(b, 6)?),
        0x1507 => (16, u16_at(b, 6)?),
        _ => return Ok(None),
    }))
}

fn type_hash(bytes: &[u8]) -> Result<u32> {
    let kind = u16_at(bytes, 2)?;
    if matches!(kind, 0x1606 | 0x1607) {
        return Ok(hash_string_v1(bytes.get(4..8).context("truncated UDT source record")?));
    }
    let Some((name_start, options)) = udt_name(bytes, kind)? else {
        return Ok(record_crc(bytes));
    };
    let end = cstring_end(bytes, name_start)?;
    let name = &bytes[name_start..end - 1];
    let unique = options & 0x200 != 0;
    let anonymous = unique
        && [b"<unnamed-tag>".as_slice(), b"__unnamed"]
            .iter()
            .any(|n| name == *n || name.strip_suffix(*n).is_some_and(|p| p.ends_with(b"::")));
    if options & 0x80 == 0 && !anonymous {
        if options & 0x100 == 0 {
            return Ok(hash_string_v1(name));
        }
        if unique {
            return Ok(hash_string_v1(&bytes[end..cstring_end(bytes, end)? - 1]));
        }
    }
    Ok(record_crc(bytes))
}

/// A record's value in its type stream's hash stream.
pub fn hash_value(bytes: &[u8]) -> Result<u32> {
    Ok(type_hash(bytes)? % 0x3ffff)
}

pub fn stream(records: Records, hash_stream: u16) -> Result<(Vec<u8>, Vec<u8>)> {
    stream_after(records, hash_stream, 0, &[])
}

/// `stream` for records that only appended to the first `kept` of a type
/// stream whose hash stream (as `stream` writes it) was `old_hashes`: the
/// kept records' hash values and offsets carry over, and only the appended
/// ones are hashed.
pub fn stream_after(records: Records, hash_stream: u16, kept: usize, old_hashes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let old_offsets = old_hashes.get(kept * 4..).unwrap_or(&[]);
    let reusable = kept <= records.len()
        && old_hashes.len() >= kept * 4
        && old_offsets.len().is_multiple_of(8)
        && old_offsets.as_chunks::<8>().0.iter().all(|pair| Le::get_at::<u32>(pair, 0) < FIRST + kept as u32);
    let kept = if reusable { kept } else { 0 };
    let mut hashes = vec![0; records.len().checked_mul(4).context("PDB type hash stream overflow")?];
    hashes[..kept * 4].copy_from_slice(&old_hashes[..kept * 4]);
    // Hash values are independent once indices have been remapped. Write each
    // result to its fixed slot, preserving wire order and the earliest error.
    if let Some((_, error)) = hashes[kept * 4..]
        .par_chunks_mut(4)
        .enumerate()
        .map(|(i, destination)| (i + kept, destination))
        .filter_map(|(i, destination)| match type_hash(records.get(i).unwrap()) {
            Ok(hash) => {
                destination.copy_from_slice(&(hash % 0x3ffff).to_le_bytes());
                None
            }
            Err(error) => Some((i, error)),
        })
        .min_by_key(|(i, _)| *i)
    {
        return Err(error);
    }
    let mut offsets = if kept == 0 { Vec::new() } else { old_offsets.to_vec() };
    for (i, record) in records.iter().enumerate().skip(kept) {
        let offset = records.offsets[i] - 56;
        if i == 0 || offset as usize / 8192 != (offset as usize + record.len()) / 8192 {
            push32(&mut offsets, FIRST + u32::try_from(i)?);
            push32(&mut offsets, offset);
        }
    }
    let count = records.len();
    let mut out = records.bytes;
    Le::put_at::<u32>(&mut out, 0, 20040203);
    Le::put_at::<u32>(&mut out, 4, 56);
    Le::put_at::<u32>(&mut out, 8, FIRST);
    Le::put_at::<u32>(&mut out, 12, FIRST.checked_add(u32::try_from(count)?).context("too many PDB types")?);
    let size = u32::try_from(out.len() - 56).map_err(|e| int_context(e, "PDB type stream exceeds 4 GiB"))?;
    Le::put_at::<u32>(&mut out, 16, size);
    Le::put_at::<u16>(&mut out, 20, hash_stream);
    Le::put_at::<u16>(&mut out, 22, u16::MAX);
    Le::put_at::<u32>(&mut out, 24, 4);
    Le::put_at::<u32>(&mut out, 28, 0x3ffff);
    let hash_size = u32::try_from(hashes.len())?;
    Le::put_at::<u32>(&mut out, 36, hash_size);
    Le::put_at::<u32>(&mut out, 40, hash_size);
    Le::put_at::<u32>(&mut out, 44, u32::try_from(offsets.len())?);
    Le::put_at::<u32>(&mut out, 48, hash_size);
    hashes.extend_from_slice(&offsets);
    Ok((out, hashes))
}

pub struct PrefixMerge {
    pub map: Map,
    pub records: [Records; 2],
}
/// Run the production DFS/interner against exactly the types preceding a module.
pub fn merge_prefix(raw: &[u8], old: &[Records; 2], before: [usize; 2]) -> Result<PrefixMerge> {
    let mut tables = [Table::default(), Table::default()];
    for (space, table) in tables.iter_mut().enumerate() {
        ensure!(before[space] <= old[space].len(), "invalid type prefix");
        for (i, record) in old[space].iter().take(before[space]).enumerate() {
            ensure!(table.insert(record)? == FIRST + i as u32, "duplicate prefix type");
        }
    }
    let [mut tpi, mut ipi] = tables;
    let map = embedded_map(raw, &mut tpi, &mut ipi)?;
    Ok(PrefixMerge { map, records: [tpi.records, ipi.records] })
}

/// Merge an object's embedded `.debug$T` stream (signature included) into
/// `tpi`/`ipi`, returning its index map.
pub fn embedded_map(raw: &[u8], tpi: &mut Table, ipi: &mut Table) -> Result<Map> {
    let mut references = Vec::new();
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
    let mut tpi = Table::seeded(tpi, seeds(Space::Type))?;
    let mut ipi = Table::seeded(ipi, seeds(Space::Id))?;
    let map = embedded_map(raw, &mut tpi, &mut ipi)?;
    Ok((map, [tpi.records, ipi.records]))
}

/// Preserve the existing DFS/dedup order only when the input graph is unchanged.
/// Payloads may grow, but references must retain their positions and indices.
pub struct StableRecord {
    pub index: Index,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}
pub fn stable_graph_records(old: &[u8], new: &[u8], map: &Map) -> Result<Vec<StableRecord>> {
    if old.is_empty() && new.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(u32_at(old, 0)? == 4 && u32_at(new, 0)? == 4, "unsupported incremental type signature");
    let shared = std::ptr::eq(old, new);
    let old = records(&old[4..])?;
    // Identical immutable input needs only one validated record-view table.
    let new =
        if shared { std::borrow::Cow::Borrowed(old.as_slice()) } else { std::borrow::Cow::Owned(records(&new[4..])?) };
    ensure!(old.len() == new.len() && old.len() == map.records.len(), "type graph size changed");
    let mut output = Vec::with_capacity(old.len());
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for (i, (old, new)) in old.iter().zip(new.iter()).enumerate() {
        a.clear();
        b.clear();
        let ra = parse_record(old, &mut a)?;
        let rb = parse_record(new, &mut b)?;
        ensure!(ra.space == rb.space && a.len() == b.len(), "type graph shape changed");
        for (a, b) in a.iter().zip(&b) {
            ensure!(
                a.at == b.at
                    && a.space == b.space
                    && (u32_at(old, a.at as usize)? == u32_at(new, b.at as usize)?
                        || (a.space == Space::Type
                            && u32_at(old, a.at as usize)? < FIRST
                            && u32_at(new, b.at as usize)? < FIRST)),
                "type graph edge changed"
            );
        }
        let remap_record = |record: &[u8]| -> Result<Vec<u8>> {
            let mut bytes = record.to_vec();
            for r in &a {
                let v = map.remap(u32_at(record, r.at as usize)?, r.space)?;
                Le::put_at::<u32>(&mut bytes, r.at as usize, v);
            }
            pad_record(&mut bytes);
            let len = u16::try_from(bytes.len() - 2)?;
            Le::put_at::<u16>(&mut bytes, 0, len);
            Ok(bytes)
        };
        output.push(StableRecord { index: map.records[i], old: remap_record(old)?, new: remap_record(new)? });
    }
    Ok(output)
}

pub fn is_precompiled_end(record: &[u8]) -> bool {
    record.get(2..4) == Some(&0x0014u16.to_le_bytes())
}

#[cfg(test)]
mod stream_tests {
    use super::*;

    /// `count` LF_POINTER records, enough to cross several 8 KiB blocks.
    fn records(count: u32) -> Records {
        let mut records = Records::default();
        for i in 0..count {
            let mut record = vec![0; 12];
            Le::put_at::<u16>(&mut record, 0, 10);
            Le::put_at::<u16>(&mut record, 2, 0x1002);
            Le::put_at::<u32>(&mut record, 4, 0x74 + i % 7);
            Le::put_at::<u32>(&mut record, 8, 0x1000c + i);
            records.push(&record).unwrap();
        }
        records
    }

    #[test]
    fn appended_streams_keep_old_hashes_and_match_a_full_rebuild() {
        let (_, old_hashes) = stream(records(2000), 7).unwrap();
        let full = stream(records(3500), 7).unwrap();
        assert_eq!(stream_after(records(3500), 7, 2000, &old_hashes).unwrap(), full);
        // Hashes that do not belong to the kept records are recomputed.
        assert_eq!(stream_after(records(3500), 7, 2000, &old_hashes[..12]).unwrap(), full);
    }
}
