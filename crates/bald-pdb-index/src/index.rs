//! Global/public name indexes and the public address map. The on-disk GSI
//! buckets use 12-byte inflated hash-record offsets, but 8-byte wire records.
use crate::types::{cstring_end, numeric_end, record_iter, u16_at, u32_at};
use anyhow::{Context, Result, ensure};
use bald_parallel_write::SharedMut;
use bald_pdb_model::{Module, PublicSymbol, hash_string_v1, push32, put32};
#[cfg(test)]
use bald_pdb_model::{begin_symbol_record, finish_symbol_record};
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::FxHasher;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

pub struct Entry<'a> {
    pub name: &'a [u8],
    pub offset: u32,
}
pub struct Streams {
    pub records: Vec<u8>,
    pub globals: Vec<u8>,
    pub publics: Vec<u8>,
    /// Per module, the global-record offsets of its file-scope S_UDT and
    /// S_CONSTANT records, in the module's order: its global references.
    pub module_refs: Vec<Vec<u32>>,
}
pub fn name(record: &[u8], at: usize) -> Result<&[u8]> {
    Ok(&record[at..cstring_end(record, at)? - 1])
}
/// The part of `name` an S_PUB32 or S_PROCREF record holds: as lld-link
/// does, a longer name is cut so the record stays within CodeView's
/// 0xFF00-byte limit. Hashes and lookups still take the whole name.
pub fn record_name(name: &[u8]) -> &[u8] {
    &name[..name.len().min(MAX_RECORD_NAME)]
}
/// The longest name an S_PUB32 or S_PROCREF record holds whole.
pub const MAX_RECORD_NAME: usize = 0xff00 - 14 - 1;
/// An S_PUB32 or S_PROCREF record: 14 fixed bytes, the name (`record_name`),
/// and a NUL, padded to 4.
pub fn named_record_size(name: &[u8]) -> Result<usize> {
    Ok((record_name(name).len() + 18) & !3)
}
#[inline]
pub fn compare(a: &[u8], b: &[u8], both_ascii: bool) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        if both_ascii {
            if a.len() < 16 {
                a.iter()
                    .map(u8::to_ascii_lowercase)
                    .cmp(b.iter().map(u8::to_ascii_lowercase))
            } else {
                a[0].to_ascii_lowercase()
                    .cmp(&b[0].to_ascii_lowercase())
                    .then_with(|| compare_folded(&a[1..], &b[1..]))
            }
        } else {
            a.cmp(b)
        }
    })
}
// Compare whole words before resolving the first differing byte. Decorated
// C++ names frequently share a long scope/type prefix within a GSI bucket.
#[inline(never)]
fn compare_folded(a: &[u8], b: &[u8]) -> Ordering {
    fn lowercase(word: u64) -> u64 {
        // Mask high bits before lane-wise addition so carries cannot cross
        // bytes. Only ASCII A..Z get bit 5 set; high bytes stay unchanged.
        let low = word & 0x7f7f_7f7f_7f7f_7f7f;
        let upper = (low + 0x3f3f_3f3f_3f3f_3f3f)
            & !(low + 0x2525_2525_2525_2525)
            & !word
            & 0x8080_8080_8080_8080;
        word | (upper >> 2)
    }
    let (a_words, a_tail) = a.as_chunks::<8>();
    let (b_words, b_tail) = b.as_chunks::<8>();
    for (a, b) in a_words.iter().zip(b_words) {
        // Big-endian words have the same ordering as their byte sequences.
        let a = lowercase(u64::from_be_bytes(*a));
        let b = lowercase(u64::from_be_bytes(*b));
        if a != b {
            return a.cmp(&b);
        }
    }
    a_tail
        .iter()
        .map(u8::to_ascii_lowercase)
        .cmp(b_tail.iter().map(u8::to_ascii_lowercase))
}

#[inline]
fn compare_hash_records(
    (ha, a, aa): &(u32, &Entry<'_>, bool),
    (hb, b, ba): &(u32, &Entry<'_>, bool),
) -> Ordering {
    ha.cmp(hb)
        .then_with(|| compare(a.name, b.name, *aa && *ba))
        .then(a.offset.cmp(&b.offset))
}

fn sort_hash_records(order: &mut [(u32, &Entry<'_>, bool)]) {
    if order.len() < 16_384 || rayon::current_num_threads() != 1 {
        order.par_sort_unstable_by(compare_hash_records);
        return;
    }
    // Preserve the comparison sort's linear behavior on monotonic input.
    if order.is_sorted_by(|a, b| compare_hash_records(a, b).is_le()) {
        return;
    }
    if order.is_sorted_by(|a, b| compare_hash_records(a, b).is_ge()) {
        order.reverse();
        return;
    }
    // GSI's fixed bucket domain lets us partition in linear time, in place,
    // before independently sorting names within each bucket.
    let mut ends = vec![0usize; 4096];
    for &(bucket, _, _) in order.iter() {
        ends[bucket as usize] += 1;
    }
    let mut next = Vec::with_capacity(4096);
    let mut total = 0;
    for end in &mut ends {
        next.push(total);
        total += *end;
        *end = total;
    }
    for bucket in 0..4096 {
        while next[bucket] < ends[bucket] {
            let at = next[bucket];
            let actual = order[at].0 as usize;
            if actual == bucket {
                next[bucket] += 1;
            } else {
                order.swap(at, next[actual]);
                next[actual] += 1;
            }
        }
    }
    let large = order.len() / 8;
    order
        .par_chunk_by_mut(|a, b| a.0 == b.0)
        .for_each(|bucket| {
            if bucket.len() > large {
                bucket.par_sort_unstable_by(compare_hash_records);
            } else {
                bucket.sort_unstable_by(compare_hash_records);
            }
        });
}

pub fn hash_stream(entries: &[Entry<'_>]) -> Result<Vec<u8>> {
    let mut order: Vec<_> = entries
        .par_iter()
        .map(|e| (hash_string_v1(e.name) % 4096, e, e.name.is_ascii()))
        .collect();
    sort_hash_records(&mut order);
    let mut bitmap = [0u32; 129]; // 4096 buckets and the reserved free-chain bit
    let mut buckets = Vec::new();
    // The fixed header/bitmap and at most one start per occupied bucket
    // bound the output, so records never regrow and copy the whole buffer.
    let capacity = entries
        .len()
        .checked_mul(8)
        .and_then(|bytes| bytes.checked_add(532 + entries.len().min(4096) * 4))
        .context("PDB hash stream size overflow")?;
    let mut out = Vec::with_capacity(capacity);
    out.resize(16, 0);
    let mut previous = None;
    for (i, (bucket, entry, _)) in order.iter().enumerate() {
        if previous != Some(*bucket) {
            bitmap[*bucket as usize / 32] |= 1 << (*bucket % 32);
            push32(
                &mut buckets,
                u32::try_from(i.checked_mul(12).context("PDB hash bucket overflow")?)?,
            );
            previous = Some(*bucket);
        }
        let offset = entry
            .offset
            .checked_add(1)
            .context("PDB symbol offset overflow")?;
        out.extend_from_slice(&(u64::from(offset) | (1u64 << 32)).to_le_bytes());
    }
    finish_hash_stream(out, bitmap, buckets)
}

/// Seal GSI hash records with their common header, bucket bitmap and offsets.
pub fn finish_hash_stream(
    mut out: Vec<u8>,
    bitmap: [u32; 129],
    buckets: Vec<u8>,
) -> Result<Vec<u8>> {
    put32(&mut out, 0, u32::MAX);
    put32(&mut out, 4, 0xeffe0000u32 + 19990810);
    let record_size = u32::try_from(out.len() - 16)?;
    put32(&mut out, 8, record_size);
    put32(&mut out, 12, u32::try_from(516 + buckets.len())?);
    out.reserve(516 + buckets.len());
    for word in bitmap {
        push32(&mut out, word);
    }
    out.extend(buckets);
    Ok(out)
}

pub struct GlobalRecord<'a> {
    pub hash: u64,
    pub record: &'a [u8],
    pub name: &'a [u8],
    pub kind: u16,
    pub offset: u32,
}

pub fn global_records(stream: &[u8], size: u32) -> Result<Vec<GlobalRecord<'_>>> {
    let mut selected = Vec::new();
    let mut depth = 0usize;
    let mut offset = 4usize;
    for record in record_iter(&stream[4..size as usize]) {
        let record = record?;
        let kind = u16_at(record, 2)?;
        let record_name = match kind {
            0x110f | 0x1110 => Some(name(record, 39)?),
            0x110d | 0x1113 => Some(name(record, 14)?),
            0x110c | 0x1112 if depth == 0 => Some(name(record, 14)?),
            0x1108 if depth == 0 => Some(name(record, 8)?),
            0x1107 if depth == 0 => Some(name(record, numeric_end(record, 8)?)?),
            _ => None,
        };
        if let Some(name) = record_name {
            // Hash type/constant records on the scope-scanning workers. The
            // ordered merge below still compares complete bytes on collisions.
            let mut hasher = FxHasher::default();
            if matches!(kind, 0x1107 | 0x1108) {
                record.hash(&mut hasher);
            }
            selected.push(GlobalRecord {
                hash: hasher.finish(),
                record,
                name,
                kind,
                offset: u32::try_from(offset)?,
            });
        }
        match kind {
            0x1102 | 0x1103 | 0x110f | 0x1110 | 0x1132 | 0x114d | 0x1155 | 0x115d => depth += 1,
            0x0006 | 0x114e => depth = depth.checked_sub(1).context("unbalanced PDB scope")?,
            _ => {}
        }
        offset += record.len();
    }
    Ok(selected)
}

/// A module's global data and file-scope type/constant records, which its stream
/// omits (see `bald_pdb_symbols::symbols::append`).
pub fn scope_free_records(records: &[u8]) -> Result<Vec<GlobalRecord<'_>>> {
    let mut selected = Vec::new();
    for record in record_iter(records) {
        let record = record?;
        let kind = u16_at(record, 2)?;
        let record_name = match kind {
            0x1108 => name(record, 8)?,
            0x110d | 0x1113 => name(record, 14)?,
            0x1107 => name(record, numeric_end(record, 8)?)?,
            _ => anyhow::bail!("unexpected global-only CodeView record {kind:#x}"),
        };
        let mut hasher = FxHasher::default();
        record.hash(&mut hasher);
        selected.push(GlobalRecord {
            hash: hasher.finish(),
            record,
            name: record_name,
            kind,
            offset: 0,
        });
    }
    Ok(selected)
}

// Preserve first-occurrence order and exact equality even when hashes collide.
// Returns the record's global offset, and whether this occurrence is its first.
fn global_record_offset<'a>(
    seen: &mut HashTable<(u64, &'a [u8], u32)>,
    hash: u64,
    record: &'a [u8],
    offset_if_new: u32,
) -> (u32, bool) {
    if let Some(&(_, _, offset)) = seen.find(hash, |&(_, bytes, _)| bytes == record) {
        return (offset, false);
    }
    seen.insert_unique(hash, (hash, record, offset_if_new), |&(hash, _, _)| hash);
    (offset_if_new, true)
}

pub fn build(
    modules: &[Module<'_>],
    linker_publics: &[PublicSymbol<'_>],
    streams: &[Vec<u8>],
    sizes: &[u32],
    module_globals: &[Vec<u8>],
    phase: &mut dyn FnMut(&str),
) -> Result<Streams> {
    ensure!(
        module_globals.len() == streams.len(),
        "global-only record lists do not match the module streams"
    );
    let mut public_entries = Vec::new();
    let mut address_map = Vec::new();
    let mut public_plan = Vec::new();
    let mut public_size = 0usize;
    // The record stream has no sorting requirement. Its PSI hash and address
    // indexes below supply their own required order; retain module order here.
    for p in modules
        .iter()
        .flat_map(|m| &m.symbols)
        .chain(linker_publics)
    {
        let size = named_record_size(p.name)?;
        let offset = u32::try_from(public_size)?;
        public_entries.push(Entry {
            name: p.name,
            offset,
        });
        address_map.push((p.section, p.offset, p.name, offset));
        public_plan.push((p, public_size, size));
        public_size = public_size
            .checked_add(size)
            .context("PDB public stream overflow")?;
    }
    phase("pe-pdb-public-plan");
    // Parse module scopes in parallel. Global type/constant deduplication and
    // final offsets are assigned in module order below.
    let selected: Vec<Result<_>> = streams
        .par_iter()
        .zip(sizes.par_iter())
        .zip(module_globals.par_iter())
        .map(|((stream, &size), globals)| {
            Ok((global_records(stream, size)?, scope_free_records(globals)?))
        })
        .collect();
    phase("pe-pdb-global-scan");
    let mut globals = Vec::new();
    let mut seen = HashTable::new();
    let mut total_size = public_size;
    let mut plans = Vec::with_capacity(selected.len());
    let mut module_refs = Vec::with_capacity(selected.len());
    for (module, selected) in selected.into_iter().enumerate() {
        let (selected, scope_free) = selected?;
        let mut plan = Vec::new();
        let mut refs = Vec::with_capacity(scope_free.len());
        for entry in scope_free {
            let (offset, first) = global_record_offset(
                &mut seen,
                entry.hash,
                entry.record,
                u32::try_from(total_size)?,
            );
            refs.push(offset);
            if first {
                globals.push(Entry {
                    name: entry.name,
                    offset,
                });
                let size = entry.record.len();
                total_size = total_size
                    .checked_add(size)
                    .context("PDB symbols size overflow")?;
                plan.push((entry, offset as usize, size));
            }
        }
        module_refs.push(refs);
        for entry in selected {
            if matches!(entry.kind, 0x1107 | 0x1108)
                && !global_record_offset(
                    &mut seen,
                    entry.hash,
                    entry.record,
                    u32::try_from(total_size)?,
                )
                .1
            {
                continue;
            }
            let size = if matches!(entry.kind, 0x110f | 0x1110) {
                u16::try_from(module + 1)?;
                named_record_size(entry.name)?
            } else {
                entry.record.len()
            };
            let offset = u32::try_from(total_size)?;
            globals.push(Entry {
                name: entry.name,
                offset,
            });
            total_size = total_size
                .checked_add(size)
                .context("PDB symbols size overflow")?;
            plan.push((entry, offset as usize, size));
        }
        plans.push(plan);
    }
    // Offsets are final, so populate one allocation in parallel rather than
    // growing (and faulting in) the large globals stream on one thread.
    let mut records = vec![0; total_size];
    let shared = SharedMut::new(&mut records);
    public_plan.par_iter().for_each(|(p, at, size)| {
        // SAFETY: the checked prefix sum above gives each record an exclusive
        // range, including its NUL and alignment padding in the zeroed output.
        let out = unsafe { shared.range(*at..*at + *size) };
        out[..2].copy_from_slice(&((*size - 2) as u16).to_le_bytes());
        out[2..4].copy_from_slice(&0x110eu16.to_le_bytes());
        put32(out, 4, if p.function { 2 } else { 0 });
        put32(out, 8, p.offset);
        out[12..14].copy_from_slice(&p.section.to_le_bytes());
        let name = record_name(p.name);
        out[14..14 + name.len()].copy_from_slice(name);
    });
    plans.par_iter().enumerate().for_each(|(module, plan)| {
        for (entry, offset, size) in plan {
            // SAFETY: the checked prefix sum assigns every record one disjoint
            // range within the allocation, after the public-record prefix.
            let out = unsafe { shared.range(*offset..*offset + *size) };
            if matches!(entry.kind, 0x110f | 0x1110) {
                out[..2].copy_from_slice(&((*size - 2) as u16).to_le_bytes());
                let kind: u16 = if entry.kind == 0x110f { 0x1127 } else { 0x1125 };
                out[2..4].copy_from_slice(&kind.to_le_bytes());
                out[8..12].copy_from_slice(&entry.offset.to_le_bytes());
                out[12..14].copy_from_slice(&((module + 1) as u16).to_le_bytes());
                let name = record_name(entry.name);
                out[14..14 + name.len()].copy_from_slice(name);
            } else {
                out.copy_from_slice(entry.record);
            }
        }
    });
    phase("pe-pdb-global-records");
    let hash = hash_stream(&public_entries)?;
    phase("pe-pdb-public-index");
    let mut psi = vec![0; 28];
    put32(&mut psi, 0, u32::try_from(hash.len())?);
    put32(
        &mut psi,
        4,
        u32::try_from(
            address_map
                .len()
                .checked_mul(4)
                .context("PDB address map overflow")?,
        )?,
    );
    psi.extend(hash);
    address_map.par_sort_unstable();
    for (_, _, _, offset) in address_map {
        push32(&mut psi, offset);
    }
    phase("pe-pdb-address-index");
    let globals = hash_stream(&globals)?;
    phase("pe-pdb-global-index");
    Ok(Streams {
        records,
        globals,
        publics: psi,
        module_refs,
    })
}

/// The global-reference list for a rebuilt module, proving that its file-scope
/// S_UDT/S_CONSTANT records (`globals`) are exactly those its previous stream
/// referenced in the retained global record stream `global`. A module whose
/// set changed needs a full global rebuild, so that is an error.
pub fn carry_global_references(
    old_module: &[u8],
    old_lines_end: usize,
    globals: &[u8],
    global: &[u8],
) -> Result<Vec<u8>> {
    let size = u32_at(old_module, old_lines_end)? as usize;
    let list = old_module
        .get(old_lines_end + 4..)
        .filter(|list| list.len() == size && size.is_multiple_of(4))
        .context("invalid PDB module global-reference list")?;
    let mut expected = record_iter(globals);
    for offset in list.as_chunks::<4>().0 {
        let offset = u32::from_le_bytes(*offset) as usize;
        let len = usize::from(u16_at(global, offset)?) + 2;
        let referenced = global
            .get(offset..offset + len)
            .context("global reference outside the symbol records")?;
        let rebuilt = expected.next().transpose()?;
        ensure!(rebuilt == Some(referenced), "global record changed");
    }
    ensure!(expected.next().is_none(), "global record changed");
    Ok(old_module[old_lines_end..].to_vec())
}

pub fn patch_procedures(
    old: &[u8],
    old_size: u32,
    new: &[u8],
    new_size: u32,
    module: usize,
    global: &mut [u8],
) -> Result<()> {
    let a = global_records(old, old_size)?;
    let b = global_records(new, new_size)?;
    ensure!(
        a.len() == b.len(),
        "global record count changed from {} to {}",
        a.len(),
        b.len()
    );
    let mut patches = rustc_hash::FxHashMap::default();
    for (a, b) in a.iter().zip(&b) {
        ensure!(
            a.kind == b.kind && a.name == b.name,
            "global identity changed: {:#x} `{}` became {:#x} `{}`",
            a.kind,
            String::from_utf8_lossy(a.name),
            b.kind,
            String::from_utf8_lossy(b.name)
        );
        if matches!(a.kind, 0x110f | 0x1110) {
            patches.insert(a.offset, (b.offset, a.name, a.kind, false));
        } else {
            ensure!(a.record == b.record, "global record changed");
        }
    }
    let mut at = 0;
    while at < global.len() {
        let len = usize::from(u16_at(global, at)?) + 2;
        ensure!(
            len >= 4 && at + len <= global.len(),
            "truncated global record"
        );
        let kind = u16_at(global, at + 2)?;
        if matches!(kind, 0x1125 | 0x1127) && usize::from(u16_at(global, at + 12)?) == module + 1 {
            let old = u32_at(global, at + 8)?;
            let (new, name, procedure, seen) = patches
                .get_mut(&old)
                .context("unknown procedure reference")?;
            // S_PROCREF holds the name truncated as `record_name` does.
            let name = record_name(name);
            ensure!(
                !*seen && kind == if *procedure == 0x110f { 0x1127 } else { 0x1125 },
                "ambiguous procedure reference"
            );
            ensure!(
                global.get(at + 14..at + 14 + name.len()) == Some(name),
                "procedure name changed"
            );
            put32(global, at + 8, *new);
            *seen = true;
        }
        at += len;
    }
    ensure!(patches.values().all(|p| p.3), "missing procedure reference");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::records;
    fn fixture_record(kind: u16, prefix: usize, name: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let start = begin_symbol_record(&mut out, kind);
        out.resize(4 + prefix, 0);
        out.extend_from_slice(name);
        if !name.is_empty() {
            out.push(0);
        }
        finish_symbol_record(&mut out, start).unwrap();
        out
    }

    #[test]
    fn shared_record_allocation_preserves_public_prefix_and_global_offsets() {
        let module = Module {
            name: "public.obj".into(),
            dbi_name: None,
            symbols: vec![bald_pdb_model::PublicSymbol {
                name: b"entry",
                section: 2,
                offset: 17,
                function: true,
            }],
            types: &[],
            codeview_symbols: vec![],
            symbol_names: vec![],
            inlinee_indices: vec![],
            frame_data: Vec::new(),
            old_fpo: Vec::new(),
            c13: vec![],
            c13_patches: Vec::new(),
            checksum_names: vec![],
            sources: vec![],
        };
        let udt = fixture_record(0x1108, 4, b"Type");
        let mut stream = 4u32.to_le_bytes().to_vec();
        stream.extend_from_slice(&udt);
        let size = stream.len() as u32;
        let indexes = build(
            &[module],
            &[],
            &[stream],
            &[size],
            &[Vec::new()],
            &mut |_| {},
        )
        .unwrap();
        let output = records(&indexes.records).unwrap();
        assert_eq!(output.len(), 2);
        assert_eq!(u16_at(output[0], 2).unwrap(), 0x110e);
        assert_eq!(u32_at(output[0], 4).unwrap(), 2);
        assert_eq!(u32_at(output[0], 8).unwrap(), 17);
        assert_eq!(u16_at(output[0], 12).unwrap(), 2);
        assert_eq!(&output[0][14..], b"entry\0");
        assert_eq!(output[1], udt);
        // The GSI offset is one-based and includes the complete public prefix.
        assert_eq!(
            u32_at(&indexes.globals, 16).unwrap(),
            output[0].len() as u32 + 1
        );
    }

    #[test]
    fn global_record_hash_collisions_keep_distinct_records_through_growth() {
        let records: Vec<_> = (0..256u32).map(u32::to_le_bytes).collect();
        let mut seen = HashTable::new();
        for (offset, record) in records.iter().enumerate() {
            assert_eq!(
                global_record_offset(&mut seen, 7, record, offset as u32),
                (offset as u32, true)
            );
        }
        for (offset, record) in records.iter().enumerate().rev() {
            assert_eq!(
                global_record_offset(&mut seen, 7, record, u32::MAX),
                (offset as u32, false)
            );
        }
        assert_eq!(seen.len(), records.len());
    }

    #[test]
    fn scope_free_records_are_shared_and_referenced_by_every_module() {
        let udt = fixture_record(0x1108, 4, b"Type");
        let other = fixture_record(0x1108, 4, b"Other");
        let constant = fixture_record(0x1107, 6, b"constant");
        let proc = fixture_record(0x1110, 35, b"procedure");
        let end = fixture_record(0x0006, 0, b"");
        let mut stream = 4u32.to_le_bytes().to_vec();
        stream.extend_from_slice(&proc);
        stream.extend_from_slice(&end);
        let streams = vec![stream.clone(), stream];
        let sizes: Vec<_> = streams.iter().map(|s| s.len() as u32).collect();
        let globals = vec![
            [udt.clone(), constant].concat(),
            [other, udt.clone()].concat(),
        ];
        let indexes = build(&[], &[], &streams, &sizes, &globals, &mut |_| {}).unwrap();
        let output = records(&indexes.records).unwrap();
        // Each distinct record appears once; procedures still get references.
        assert_eq!(
            output
                .iter()
                .map(|r| u16_at(r, 2).unwrap())
                .collect::<Vec<_>>(),
            [0x1108, 0x1107, 0x1125, 0x1108, 0x1125]
        );
        let offsets: Vec<u32> = output
            .iter()
            .scan(0u32, |at, r| {
                let here = *at;
                *at += r.len() as u32;
                Some(here)
            })
            .collect();
        assert_eq!(
            indexes.module_refs,
            [vec![offsets[0], offsets[1]], vec![offsets[3], offsets[0]]]
        );
        let mixed = [udt.as_slice(), &proc].concat();
        assert!(
            scope_free_records(&mixed).is_err(),
            "procedure records must stay in module streams"
        );
    }

    #[test]
    fn procedure_references_match_truncated_long_names() {
        let long = vec![b'p'; MAX_RECORD_NAME + 100];
        let proc = fixture_record(0x1110, 35, &long);
        let end = fixture_record(0x0006, 0, b"");
        let stream = [4u32.to_le_bytes().as_slice(), &proc, &end].concat();
        let size = stream.len() as u32;
        let mut global = fixture_record(0x1125, 10, record_name(&long));
        global[8..12].copy_from_slice(&4u32.to_le_bytes());
        global[12..14].copy_from_slice(&1u16.to_le_bytes());
        patch_procedures(&stream, size, &stream, size, 0, &mut global).unwrap();
    }

    #[test]
    fn carried_references_require_the_same_records() {
        let udt = fixture_record(0x1108, 4, b"Type");
        let other = fixture_record(0x1108, 4, b"Other");
        let global = [udt.clone(), other.clone()].concat();
        let mut module = vec![0xaa; 12]; // symbols and lines
        module.extend_from_slice(&8u32.to_le_bytes());
        module.extend_from_slice(&0u32.to_le_bytes());
        module.extend_from_slice(&(udt.len() as u32).to_le_bytes());
        let carried =
            carry_global_references(&module, 12, &[udt.clone(), other.clone()].concat(), &global)
                .unwrap();
        assert_eq!(carried, module[12..]);
        assert!(
            carry_global_references(&module, 12, &[other.clone(), udt.clone()].concat(), &global)
                .is_err()
        );
        assert!(carry_global_references(&module, 12, &udt, &global).is_err());
        assert!(
            carry_global_references(&module, 12, &[udt.clone(), other, udt].concat(), &global)
                .is_err()
        );
    }

    #[test]
    fn parallel_global_scan_preserves_scopes_deduplication_and_module_references() {
        let udt = fixture_record(0x1108, 4, b"Type");
        let constant = fixture_record(0x1107, 6, b"constant");
        let local = fixture_record(0x110c, 10, b"local");
        let global = fixture_record(0x110d, 10, b"global");
        let proc = fixture_record(0x1110, 35, b"procedure");
        let local_proc = fixture_record(0x110f, 35, b"static_procedure");
        let end = fixture_record(0x0006, 0, b"");
        let mut first = 4u32.to_le_bytes().to_vec();
        for record in [
            &udt, &udt, &proc, &udt, &local, &global, &end, &local, &constant,
        ] {
            first.extend_from_slice(record);
        }
        let mut second = 4u32.to_le_bytes().to_vec();
        for record in [&udt, &constant, &local, &local_proc, &end] {
            second.extend_from_slice(record);
        }
        let streams = vec![first, second];
        let sizes = streams
            .iter()
            .map(|stream| stream.len() as u32)
            .collect::<Vec<_>>();
        let indexes = build(
            &[],
            &[],
            &streams,
            &sizes,
            &[Vec::new(), Vec::new()],
            &mut |_| {},
        )
        .unwrap();
        let output = records(&indexes.records).unwrap();
        assert_eq!(
            output
                .iter()
                .map(|record| u16_at(record, 2).unwrap())
                .collect::<Vec<_>>(),
            [0x1108, 0x1125, 0x110d, 0x110c, 0x1107, 0x110c, 0x1127]
        );
        assert_eq!(output[0], udt);
        assert_eq!(output[2], global);
        assert_eq!(output[3], local);
        assert_eq!(output[4], constant);
        assert_eq!(u32_at(output[1], 8).unwrap(), (4 + udt.len() * 2) as u32);
        assert_eq!(u16_at(output[1], 12).unwrap(), 1);
        assert_eq!(
            u32_at(output[6], 8).unwrap(),
            (4 + udt.len() + constant.len() + local.len()) as u32
        );
        assert_eq!(u16_at(output[6], 12).unwrap(), 2);
        assert_eq!(u32_at(&indexes.globals, 8).unwrap(), 7 * 8);
        let invalid = vec![4, 0, 0, 0, 2, 0, 6, 0];
        assert!(global_records(&invalid, invalid.len() as u32).is_err());
    }

    #[test]
    fn case_collisions_keep_offset_zero_and_wire_bucket_offsets() {
        let entries = [
            Entry {
                name: b"foo",
                offset: 64,
            },
            Entry {
                name: b"Foo",
                offset: 0,
            },
        ];
        let hash = hash_stream(&entries).unwrap();
        assert_eq!(u32_at(&hash, 8).unwrap(), 16);
        assert_eq!(u32_at(&hash, 12).unwrap(), 520);
        assert_eq!(u32_at(&hash, 16).unwrap(), 1); // offset zero, on disk one
        assert_eq!(u32_at(&hash, 24).unwrap(), 65);
        assert_eq!(u32_at(&hash, hash.len() - 4).unwrap(), 0);
        assert_eq!(compare(b"z", b"aa", true), Ordering::Less);
        assert_eq!(compare(b"foo", b"Foo", true), Ordering::Equal);
        assert_eq!(
            compare("\u{00c4}".as_bytes(), "\u{00e4}".as_bytes(), false),
            Ordering::Less
        );
    }
}
