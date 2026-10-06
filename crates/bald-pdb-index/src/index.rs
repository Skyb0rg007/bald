//! Global/public name indexes and the public address map. The on-disk GSI
//! buckets use 12-byte inflated hash-record offsets, but 8-byte wire records.
use crate::types::{cstring_end, numeric_end, record_iter, u16_at, u32_at};
use crate::{Module, hash_string_v1, push32, put32};
#[cfg(test)]
use crate::{begin_symbol_record, finish_symbol_record};
use anyhow::{Context, Result, ensure};
use bald_parallel_write::SharedMut;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::{FxHashSet, FxHasher};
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
    /// Per module, the global-record offsets of its file-scope S_UDT and
    /// S_CONSTANT records, in the module's order: its global references.
    pub module_refs: Vec<Vec<u32>>,
}
fn name(record: &[u8], at: usize) -> Result<&[u8]> {
    Ok(&record[at..cstring_end(record, at)? - 1])
}
/// An S_PUB32 or S_PROCREF record: 14 fixed bytes, the name, and a NUL,
/// padded to 4.
fn named_record_size(name: &[u8]) -> Result<usize> {
    let size = name
        .len()
        .checked_add(18)
        .context("PDB symbol record size overflow")?
        & !3;
    u16::try_from(size - 2).context("CodeView symbol record is too large")?;
    Ok(size)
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

/// A module's file-scope S_UDT and S_CONSTANT records, which its stream
/// omits (see `bald_pdb_symbols::symbols::append`).
fn scope_free_records(records: &[u8]) -> Result<Vec<GlobalRecord<'_>>> {
    let mut selected = Vec::new();
    for record in record_iter(records) {
        let record = record?;
        let kind = u16_at(record, 2)?;
        let record_name = match kind {
            0x1108 => name(record, 8)?,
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
    for p in modules.iter().flat_map(|m| &m.symbols) {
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
        let indexes = build(&[module], &[stream], &[size], &[Vec::new()], &mut |_| {}).unwrap();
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
            [udt.clone(), constant.clone()].concat(),
            [other.clone(), udt.clone()].concat(),
        ];
        let indexes = build(&[], &streams, &sizes, &globals, &mut |_| {}).unwrap();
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
            "only S_UDT/S_CONSTANT may be global-only"
        );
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
            carry_global_references(
                &module,
                12,
                &[udt.clone(), other.clone(), udt].concat(),
                &global
            )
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

/// The name of a record in the global record stream, for its hash entry.
fn global_name(record: &[u8]) -> Result<&[u8]> {
    match u16_at(record, 2)? {
        0x1125 | 0x1127 | 0x110c | 0x110d | 0x1112 | 0x1113 | 0x110e => name(record, 14),
        0x1108 => name(record, 8),
        0x1107 => name(record, numeric_end(record, 8)?),
        kind => anyhow::bail!("unexpected global CodeView record {kind:#x}"),
    }
}

/// The globals hash (GSI) of a PDB being patched, by bucket, so a patch
/// changes only the buckets of the names it drops and adds. Each bucket
/// keeps the full writer's order: name, then record offset.
pub struct GlobalsHash {
    buckets: Vec<Vec<u32>>,
}

const GSI_BUCKETS: usize = 4096;

fn bucket_of(name: &[u8]) -> usize {
    hash_string_v1(name) as usize % GSI_BUCKETS
}

impl GlobalsHash {
    pub fn parse(gsi: &[u8]) -> Result<Self> {
        ensure!(u32_at(gsi, 0)? == u32::MAX, "unsupported globals hash");
        let size = u32_at(gsi, 8)? as usize;
        let records = gsi.get(16..16 + size).context("truncated globals hash")?;
        let offsets: Vec<u32> = records
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| {
                u32::from_le_bytes(entry[..4].try_into().unwrap())
                    .checked_sub(1)
                    .context("invalid globals hash entry")
            })
            .collect::<Result<_>>()?;
        let bitmap = 16 + size;
        let mut starts = bitmap + 516;
        let mut buckets = vec![Vec::new(); GSI_BUCKETS];
        let mut present = Vec::new();
        for (b, bucket) in buckets.iter_mut().enumerate() {
            if u32_at(gsi, bitmap + b / 32 * 4)? & (1 << (b % 32)) != 0 {
                present.push((b, u32_at(gsi, starts)? as usize / 12));
                starts += 4;
            }
            let _ = bucket;
        }
        for (i, &(b, first)) in present.iter().enumerate() {
            let last = present.get(i + 1).map_or(offsets.len(), |next| next.1);
            buckets[b] = offsets
                .get(first..last)
                .context("invalid globals hash bucket")?
                .to_vec();
        }
        Ok(GlobalsHash { buckets })
    }

    /// Drop the entries of `names` whose records `drop` selects.
    fn remove_all(&mut self, names: &[&[u8]], global: &[u8], drop: impl Fn(&[u8]) -> bool + Sync) {
        let mut by_bucket: rustc_hash::FxHashMap<usize, rustc_hash::FxHashSet<&[u8]>> =
            rustc_hash::FxHashMap::default();
        for &name in names {
            by_bucket.entry(bucket_of(name)).or_default().insert(name);
        }
        let mut touched: Vec<(usize, &mut Vec<u32>)> = self
            .buckets
            .iter_mut()
            .enumerate()
            .filter(|(b, _)| by_bucket.contains_key(b))
            .collect();
        touched.par_iter_mut().for_each(|(b, bucket)| {
            let names = &by_bucket[b];
            bucket.retain(|&offset| {
                !record_at(global, offset)
                    .is_ok_and(|r| global_name(r).is_ok_and(|n| names.contains(n)) && drop(r))
            });
        });
    }

    /// For each (name, record), an entry whose record is identical.
    fn find_all(&self, wanted: &[(&[u8], &[u8])], global: &[u8]) -> Vec<Option<u32>> {
        wanted
            .par_iter()
            .map(|&(name, record)| {
                self.buckets[bucket_of(name)]
                    .iter()
                    .copied()
                    .find(|&offset| record_at(global, offset).is_ok_and(|r| r == record))
            })
            .collect()
    }

    /// Add entries, each bucket sorted once as the full writer orders it.
    fn insert_all(&mut self, entries: &[(&[u8], u32)], global: &[u8]) -> Result<()> {
        let mut by_bucket: rustc_hash::FxHashMap<usize, Vec<u32>> =
            rustc_hash::FxHashMap::default();
        for &(name, offset) in entries {
            by_bucket.entry(bucket_of(name)).or_default().push(offset);
        }
        let mut touched: Vec<(usize, &mut Vec<u32>)> = self
            .buckets
            .iter_mut()
            .enumerate()
            .filter(|(b, _)| by_bucket.contains_key(b))
            .collect();
        touched
            .par_iter_mut()
            .try_for_each(|(b, bucket)| -> Result<()> {
                bucket.extend_from_slice(&by_bucket[b]);
                let mut keyed = bucket
                    .iter()
                    .map(|&offset| Ok((global_name(record_at(global, offset)?)?, offset)))
                    .collect::<Result<Vec<_>>>()?;
                keyed.sort_by(|(a, ao), (b, bo)| {
                    compare(a, b, a.is_ascii() && b.is_ascii()).then(ao.cmp(bo))
                });
                **bucket = keyed.into_iter().map(|(_, offset)| offset).collect();
                Ok(())
            })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bitmap = [0u32; 129];
        let mut starts = Vec::new();
        let mut out = vec![0; 16];
        let mut count = 0usize;
        for (b, bucket) in self.buckets.iter().enumerate() {
            if bucket.is_empty() {
                continue;
            }
            bitmap[b / 32] |= 1 << (b % 32);
            push32(
                &mut starts,
                u32::try_from(count * 12).context("PDB hash bucket overflow")?,
            );
            for &offset in bucket {
                push32(
                    &mut out,
                    offset
                        .checked_add(1)
                        .context("PDB symbol offset overflow")?,
                );
                push32(&mut out, 1);
            }
            count += bucket.len();
        }
        put32(&mut out, 0, u32::MAX);
        put32(&mut out, 4, 0xeffe0000u32 + 19990810);
        let record_size = u32::try_from(out.len() - 16)?;
        put32(&mut out, 8, record_size);
        put32(&mut out, 12, u32::try_from(516 + starts.len())?);
        for word in bitmap {
            push32(&mut out, word);
        }
        out.extend(starts);
        Ok(out)
    }
}

fn record_at(global: &[u8], offset: u32) -> Result<&[u8]> {
    let at = offset as usize;
    let len = usize::from(u16_at(global, at)?) + 2;
    global
        .get(at..at + len)
        .context("global hash entry outside the records")
}

/// When a re-placed module's procedures changed, drop its old procedure
/// references from the globals hash, and append references to its new
/// procedures to `global`. The retired records stay as unreachable bytes,
/// so every other record, publics included, keeps its offset. Its changed
/// global data records are retired and appended the same way.
pub fn replace_procedures(
    old: &[u8],
    old_size: u32,
    new: &[u8],
    new_size: u32,
    module: usize,
    global: &mut Vec<u8>,
    hash: &mut GlobalsHash,
) -> Result<()> {
    let procedure = |kind: u16| matches!(kind, 0x110f | 0x1110);
    let a = global_records(old, old_size)?;
    let b = global_records(new, new_size)?;
    fn data<'r>(records: &[GlobalRecord<'r>]) -> FxHashSet<&'r [u8]> {
        records
            .iter()
            .filter(|r| !matches!(r.kind, 0x110f | 0x1110 | 0x1107 | 0x1108))
            .map(|r| r.record)
            .collect()
    }
    let (old_data, new_data) = (data(&a), data(&b));
    let gone: FxHashSet<&[u8]> = old_data.difference(&new_data).copied().collect();
    let gone_names: Vec<&[u8]> = a
        .iter()
        .filter(|r| gone.contains(r.record))
        .map(|r| r.name)
        .collect();
    hash.remove_all(&gone_names, global, |record| gone.contains(record));
    let imod = u16::try_from(module + 1).context("PDB module index exceeds u16")?;
    let retired = |record: &[u8]| {
        u16_at(record, 2).is_ok_and(|kind| matches!(kind, 0x1125 | 0x1127))
            && u16_at(record, 12).is_ok_and(|m| m == imod)
    };
    let old_names: Vec<&[u8]> = a
        .iter()
        .filter(|r| procedure(r.kind))
        .map(|r| r.name)
        .collect();
    hash.remove_all(&old_names, global, retired);
    let mut added = Vec::new();
    for r in b.iter().filter(|r| procedure(r.kind)) {
        let size = named_record_size(r.name)?;
        let offset = u32::try_from(global.len()).context("PDB symbols size overflow")?;
        let mut record = vec![0; size];
        record[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        let kind: u16 = if r.kind == 0x110f { 0x1127 } else { 0x1125 };
        record[2..4].copy_from_slice(&kind.to_le_bytes());
        record[8..12].copy_from_slice(&r.offset.to_le_bytes());
        record[12..14].copy_from_slice(&imod.to_le_bytes());
        record[14..14 + r.name.len()].copy_from_slice(r.name);
        global.extend_from_slice(&record);
        added.push((r.name, offset));
    }
    for r in b
        .iter()
        .filter(|r| new_data.contains(r.record) && !old_data.contains(r.record))
    {
        let offset = u32::try_from(global.len()).context("PDB symbols size overflow")?;
        global.extend_from_slice(r.record);
        added.push((r.name, offset));
    }
    hash.insert_all(&added, global)?;
    Ok(())
}

/// A re-placed module's global-reference list for its file-scope S_UDT and
/// S_CONSTANT records (`records`): each refers to an identical record the
/// stream already has, or to one appended to it and indexed.
pub fn replace_global_references(
    records: &[u8],
    global: &mut Vec<u8>,
    hash: &mut GlobalsHash,
) -> Result<Vec<u8>> {
    let wanted = scope_free_records(records)?;
    let pairs: Vec<(&[u8], &[u8])> = wanted.iter().map(|r| (r.name, r.record)).collect();
    let found = hash.find_all(&pairs, global);
    let mut list = Vec::new();
    let mut added: Vec<(&[u8], u32)> = Vec::new();
    // New records identical to one another share one appended copy.
    let mut appended: rustc_hash::FxHashMap<&[u8], u32> = rustc_hash::FxHashMap::default();
    for (record, found) in wanted.iter().zip(found) {
        let offset = match found.or_else(|| appended.get(record.record).copied()) {
            Some(offset) => offset,
            None => {
                let offset = u32::try_from(global.len()).context("PDB symbols size overflow")?;
                global.extend_from_slice(record.record);
                appended.insert(record.record, offset);
                added.push((record.name, offset));
                offset
            }
        };
        push32(&mut list, offset);
    }
    hash.insert_all(&added, global)?;
    let mut out = Vec::with_capacity(list.len() + 4);
    push32(&mut out, u32::try_from(list.len())?);
    out.extend(list);
    Ok(out)
}

#[cfg(test)]
mod globals_hash_tests {
    use super::*;

    fn procref(name: &str, module: u16) -> Vec<u8> {
        let size = named_record_size(name.as_bytes()).unwrap();
        let mut record = vec![0; size];
        record[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&0x1125u16.to_le_bytes());
        record[12..14].copy_from_slice(&module.to_le_bytes());
        record[14..14 + name.len()].copy_from_slice(name.as_bytes());
        record
    }

    #[test]
    fn bucket_edits_match_a_full_rebuild() {
        let names: Vec<String> = (0..5000).map(|i| format!("function_{i}")).collect();
        let mut global = Vec::new();
        let mut entries = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let offset = global.len() as u32;
            global.extend(procref(name, 1 + (i % 3) as u16));
            entries.push((name.clone(), offset));
        }
        let encode = |entries: &[(String, u32)]| {
            hash_stream(
                &entries
                    .iter()
                    .map(|(name, offset)| Entry {
                        name: name.as_bytes(),
                        offset: *offset,
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let original = encode(&entries);
        let mut hash = GlobalsHash::parse(&original).unwrap();
        assert_eq!(hash.encode().unwrap(), original);
        // Drop one module's reference to function_7 and add a new name.
        hash.remove_all(&[b"function_7"], &global, |r| u16_at(r, 12).unwrap() == 2);
        let offset = global.len() as u32;
        global.extend(procref("added_function", 2));
        hash.insert_all(&[(b"added_function", offset)], &global)
            .unwrap();
        entries.retain(|(name, _)| name != "function_7");
        entries.push(("added_function".into(), offset));
        assert_eq!(hash.encode().unwrap(), encode(&entries));
        let record = procref("added_function", 2);
        let found = hash.find_all(&[(b"added_function", &record)], &global);
        assert_eq!(found, [Some(offset)]);
    }
}
