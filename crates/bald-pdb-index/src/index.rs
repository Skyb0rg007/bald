//! Global/public name indexes and the public address map. The on-disk GSI
//! buckets use 12-byte inflated hash-record offsets, but 8-byte wire records.
use crate::types::{cstring_end, numeric_end, record_iter, u16_at};
use crate::{Module, hash_string_v1, push32, put32};
#[cfg(test)]
use crate::{begin_symbol_record, finish_symbol_record};
use anyhow::{Context, Result};
use bald_parallel_write::SharedMut;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::FxHasher;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

struct Entry<'a> {
    name: &'a [u8],
    offset: u32,
}
pub struct Streams {
    pub records: Vec<u8>,
    pub globals: Vec<u8>,
    pub publics: Vec<u8>,
}
fn name(record: &[u8], at: usize) -> Result<&[u8]> {
    Ok(&record[at..cstring_end(record, at)? - 1])
}
fn compare(a: &[u8], b: &[u8], both_ascii: bool) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        if both_ascii {
            a.iter()
                .map(u8::to_ascii_lowercase)
                .cmp(b.iter().map(u8::to_ascii_lowercase))
        } else {
            a.cmp(b)
        }
    })
}
fn hash_stream(entries: &[Entry<'_>]) -> Result<Vec<u8>> {
    let mut order: Vec<_> = entries
        .par_iter()
        .map(|e| (hash_string_v1(e.name) % 4096, e, e.name.is_ascii()))
        .collect();
    order.par_sort_unstable_by(|(ha, a, aa), (hb, b, ba)| {
        ha.cmp(hb)
            .then_with(|| compare(a.name, b.name, *aa && *ba))
            .then(a.offset.cmp(&b.offset))
    });
    let mut bitmap = [0u32; 129]; // 4096 buckets and the reserved free-chain bit
    let mut buckets = Vec::new();
    let mut out = vec![0; 16];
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
        push32(
            &mut out,
            entry
                .offset
                .checked_add(1)
                .context("PDB symbol offset overflow")?,
        );
        push32(&mut out, 1);
    }
    put32(&mut out, 0, u32::MAX);
    put32(&mut out, 4, 0xeffe0000u32 + 19990810);
    let record_size = u32::try_from(out.len() - 16)?;
    put32(&mut out, 8, record_size);
    put32(&mut out, 12, u32::try_from(516 + buckets.len())?);
    for word in bitmap {
        push32(&mut out, word);
    }
    out.extend(buckets);
    Ok(out)
}

struct GlobalRecord<'a> {
    hash: u64,
    record: &'a [u8],
    name: &'a [u8],
    kind: u16,
    offset: u32,
}

fn global_records(stream: &[u8], size: u32) -> Result<Vec<GlobalRecord<'_>>> {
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
            0x1102 | 0x1103 | 0x110f | 0x1110 | 0x114d | 0x1155 | 0x115d => depth += 1,
            0x0006 | 0x114e => depth = depth.checked_sub(1).context("unbalanced PDB scope")?,
            _ => {}
        }
        offset += record.len();
    }
    Ok(selected)
}

// Preserve first-occurrence order and exact equality even when hashes collide.
fn insert_global_record<'a>(
    seen: &mut HashTable<(u64, &'a [u8])>,
    hash: u64,
    record: &'a [u8],
) -> bool {
    if seen.find(hash, |&(_, bytes)| bytes == record).is_some() {
        return false;
    }
    seen.insert_unique(hash, (hash, record), |&(hash, _)| hash);
    true
}

pub fn build(
    modules: &[Module<'_>],
    streams: &[Vec<u8>],
    sizes: &[u32],
    phase: &mut dyn FnMut(&str),
) -> Result<Streams> {
    let mut public_entries = Vec::new();
    let mut address_map = Vec::new();
    let mut public_plan = Vec::new();
    let mut public_size = 0usize;
    // The record stream has no sorting requirement. Its PSI hash and address
    // indexes below supply their own required order; retain module order here.
    for p in modules.iter().flat_map(|m| &m.symbols) {
        let size = p
            .name
            .len()
            .checked_add(18)
            .context("PDB public record overflow")?
            & !3;
        u16::try_from(size - 2).context("CodeView symbol record is too large")?;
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
    // Parse module scopes in parallel, retaining indexed module order. Global
    // type/constant deduplication and final offsets are assigned in that order
    // below, exactly as in the scalar writer.
    let selected: Vec<Result<_>> = streams
        .par_iter()
        .zip(sizes.par_iter())
        .map(|(stream, &size)| global_records(stream, size))
        .collect();
    phase("pe-pdb-global-scan");
    let mut globals = Vec::new();
    let mut seen = HashTable::new();
    let mut total_size = public_size;
    let mut plans = Vec::with_capacity(selected.len());
    for (module, selected) in selected.into_iter().enumerate() {
        let mut plan = Vec::new();
        for entry in selected? {
            if matches!(entry.kind, 0x1107 | 0x1108)
                && !insert_global_record(&mut seen, entry.hash, entry.record)
            {
                continue;
            }
            let size = if matches!(entry.kind, 0x110f | 0x1110) {
                u16::try_from(module + 1)?;
                let size = entry
                    .name
                    .len()
                    .checked_add(18)
                    .context("PDB procedure reference size overflow")?
                    & !3;
                u16::try_from(size - 2).context("CodeView symbol record is too large")?;
                size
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
    // Assign offsets and first-occurrence deduplication in module order, then
    // populate one final allocation in parallel. Repeated Vec growth previously
    // copied the large globals stream and faulted all its pages on one thread.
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
        out[14..14 + p.name.len()].copy_from_slice(p.name);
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
                out[14..14 + entry.name.len()].copy_from_slice(entry.name);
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
    })
}

pub fn patch_procedures(
    old: &[u8],
    old_size: u32,
    new: &[u8],
    new_size: u32,
    module: usize,
    global: &mut [u8],
) -> Result<()> {
    use crate::types::u32_at;
    use anyhow::ensure;
    let a = global_records(old, old_size)?;
    let b = global_records(new, new_size)?;
    ensure!(a.len() == b.len(), "global record count changed");
    let mut patches = rustc_hash::FxHashMap::default();
    for (a, b) in a.iter().zip(&b) {
        ensure!(
            a.kind == b.kind && a.name == b.name,
            "global identity changed"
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
            ensure!(
                !*seen && kind == if *procedure == 0x110f { 0x1127 } else { 0x1125 },
                "ambiguous procedure reference"
            );
            ensure!(
                global.get(at + 14..at + 14 + name.len()) == Some(*name),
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
    use crate::types::{records, u32_at};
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
            symbols: vec![crate::PublicSymbol {
                name: b"entry",
                section: 2,
                offset: 17,
                function: true,
            }],
            types: &[],
            codeview_symbols: vec![],
            symbol_names: vec![],
            inlinee_indices: vec![],
            c13: vec![],
            c13_patches: Vec::new(),
            checksum_names: vec![],
            sources: vec![],
        };
        let udt = fixture_record(0x1108, 4, b"Type");
        let mut stream = 4u32.to_le_bytes().to_vec();
        stream.extend_from_slice(&udt);
        let size = stream.len() as u32;
        let indexes = build(&[module], &[stream], &[size], &mut |_| {}).unwrap();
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
        for record in &records {
            assert!(insert_global_record(&mut seen, 7, record));
        }
        for record in records.iter().rev() {
            assert!(!insert_global_record(&mut seen, 7, record));
        }
        assert_eq!(seen.len(), records.len());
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
        let indexes = build(&[], &streams, &sizes, &mut |_| {}).unwrap();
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
