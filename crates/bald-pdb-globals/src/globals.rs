//! Edits a re-placing PDB patch makes to the globals: the GSI hash, edited
//! by bucket, and the global records whose references change.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{numeric_end, u16_at, u32_at};
use bald_error::implementation::integer_context as int_context;
use bald_pdb_index::index::{
    GlobalRecord, MAX_RECORD_NAME, compare, global_records, name, named_record_size, record_name,
    scope_free_records,
};
use bald_pdb_model::{hash_string_v1, push32};
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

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
        ensure!(
            u32_at(gsi, 4)? == 0xeffe0000u32 + 19990810,
            "unsupported globals hash version"
        );
        let size = u32_at(gsi, 8)? as usize;
        ensure!(size.is_multiple_of(8), "partial globals hash record");
        let bucket_size = u32_at(gsi, 12)? as usize;
        ensure!(
            (516..=516 + GSI_BUCKETS * 4).contains(&bucket_size)
                && (bucket_size - 516).is_multiple_of(4),
            "invalid globals bucket size"
        );
        ensure!(
            gsi.len().checked_sub(16 + bucket_size) == Some(size),
            "globals hash size mismatch"
        );
        let records = gsi.get(16..16 + size).context("truncated globals hash")?;
        let record_count = records.len() / 8;
        let bitmap = 16 + size;
        let mut starts = bitmap + 516;
        let mut buckets = vec![Vec::new(); GSI_BUCKETS];
        // Visit occupied bits instead of testing every bucket. The outer
        // stream-size check already bounds this complete fixed bitmap.
        let mut present = Vec::with_capacity((bucket_size - 516) / 4);
        for (word, bytes) in gsi[bitmap..bitmap + 512]
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
        {
            let mut bits = u32::from_le_bytes(*bytes);
            while bits != 0 {
                let b = word * 32 + bits.trailing_zeros() as usize;
                let start = u32_at(gsi, starts)? as usize;
                ensure!(start.is_multiple_of(12), "unaligned globals bucket start");
                present.push((b, start / 12));
                starts += 4;
                bits &= bits - 1;
            }
        }
        ensure!(
            u32_at(gsi, bitmap + 512)? == 0,
            "reserved globals bucket is occupied"
        );
        ensure!(starts == gsi.len(), "globals bitmap/count mismatch");
        ensure!(
            present.first().map_or(records.is_empty(), |p| p.1 == 0),
            "unreachable globals hash records"
        );
        for (i, &(b, first)) in present.iter().enumerate() {
            let last = present.get(i + 1).map_or(record_count, |next| next.1);
            ensure!(first < last, "empty or reversed globals bucket");
            let source = records
                .get(first * 8..last * 8)
                .context("invalid globals hash bucket")?;
            // Decode directly into the final bucket. Avoid a temporary flat
            // offset vector and copying every offset a second time.
            let mut offsets = Vec::with_capacity(last - first);
            for entry in source.as_chunks::<8>().0 {
                offsets.push(
                    u32::from_le_bytes(entry[..4].try_into().unwrap())
                        .checked_sub(1)
                        .context("invalid globals hash entry")?,
                );
            }
            buckets[b] = offsets;
        }
        Ok(GlobalsHash { buckets })
    }

    /// Drop the entries of `names` whose records `drop` picks; return their
    /// record offsets. A name is hashed whole but matched as its record
    /// holds it (`record_name`).
    fn remove_all(
        &mut self,
        names: &[&[u8]],
        global: &[u8],
        drop: impl Fn(&[u8]) -> bool + Sync,
    ) -> Vec<u32> {
        let mut by_bucket: rustc_hash::FxHashMap<usize, rustc_hash::FxHashSet<&[u8]>> =
            rustc_hash::FxHashMap::default();
        for &name in names {
            (by_bucket.entry(bucket_of(name)).or_default()).insert(record_name(name));
        }
        let mut touched: Vec<(usize, &mut Vec<u32>)> = self
            .buckets
            .iter_mut()
            .enumerate()
            .filter(|(b, _)| by_bucket.contains_key(b))
            .collect();
        touched
            .par_iter_mut()
            .flat_map_iter(|(b, bucket)| {
                let names = &by_bucket[b];
                let mut removed = Vec::new();
                bucket.retain(|&offset| {
                    let gone = record_at(global, offset)
                        .is_ok_and(|r| global_name(r).is_ok_and(|n| names.contains(n)) && drop(r));
                    if gone {
                        removed.push(offset);
                    }
                    !gone
                });
                removed
            })
            .collect()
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
                // Cache ASCII classification once per record, as the full
                // index writer does. On 64-bit hosts the flag uses tuple padding.
                let needs_comparison = bucket.len() > 1;
                let mut keyed = bucket
                    .iter()
                    .map(|&offset| {
                        let name = global_name(record_at(global, offset)?)?;
                        Ok((name, offset, needs_comparison && name.is_ascii()))
                    })
                    .collect::<Result<Vec<_>>>()?;
                keyed
                    .sort_by(|(a, ao, aa), (b, bo, ba)| compare(a, b, *aa && *ba).then(ao.cmp(bo)));
                **bucket = keyed.into_iter().map(|(_, offset, _)| offset).collect();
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
                u32::try_from(count * 12)
                    .map_err(|e| int_context(e, "PDB hash bucket overflow"))?,
            );
            for &offset in bucket {
                let offset = offset
                    .checked_add(1)
                    .context("PDB symbol offset overflow")?;
                out.extend_from_slice(&(u64::from(offset) | (1u64 << 32)).to_le_bytes());
            }
            count += bucket.len();
        }
        bald_pdb_index::index::finish_hash_stream(out, bitmap, starts)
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
    // Data records are not deduplicated: other modules may hold identical
    // ones (a selectany or C++ inline variable's S_GDATA32 in every module
    // that defines it), so the module's copies of each are counted, and
    // only the copies it lost leave the hash.
    let data = |r: &&GlobalRecord<'_>| !matches!(r.kind, 0x110f | 0x1110 | 0x1107 | 0x1108);
    let mut copies: rustc_hash::FxHashMap<&[u8], [usize; 2]> = rustc_hash::FxHashMap::default();
    for (side, records) in [&a, &b].into_iter().enumerate() {
        for r in records.iter().filter(data) {
            copies.entry(r.record).or_default()[side] += 1;
        }
    }
    let quota: rustc_hash::FxHashMap<&[u8], AtomicUsize> = (copies.iter())
        .filter(|(_, [old, new])| old > new)
        .map(|(&record, [old, new])| (record, AtomicUsize::new(old - new)))
        .collect();
    let gone_names: Vec<&[u8]> = (a.iter())
        .filter(|r| quota.contains_key(r.record))
        .map(|r| r.name)
        .collect();
    let _ = hash.remove_all(&gone_names, global, |record| {
        quota.get(record).is_some_and(|left| {
            let mut n = left.load(Relaxed);
            while n != 0 {
                match left.compare_exchange_weak(n, n - 1, Relaxed, Relaxed) {
                    Ok(_) => return true,
                    Err(actual) => n = actual,
                }
            }
            false
        })
    });
    let imod =
        u16::try_from(module + 1).map_err(|e| int_context(e, "PDB module index exceeds u16"))?;
    let retired = |record: &[u8]| {
        u16_at(record, 2).is_ok_and(|kind| matches!(kind, 0x1125 | 0x1127))
            && u16_at(record, 12).is_ok_and(|m| m == imod)
    };
    let old_names: Vec<&[u8]> = a
        .iter()
        .filter(|r| procedure(r.kind))
        .map(|r| r.name)
        .collect();
    let _ = hash.remove_all(&old_names, global, retired);
    let mut added = Vec::new();
    for r in b.iter().filter(|r| procedure(r.kind)) {
        let size = named_record_size(r.name)?;
        let offset =
            u32::try_from(global.len()).map_err(|e| int_context(e, "PDB symbols size overflow"))?;
        let start = global.len();
        global.resize(start + size, 0);
        let record = &mut global[start..];
        record[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        let kind: u16 = if r.kind == 0x110f { 0x1127 } else { 0x1125 };
        record[2..4].copy_from_slice(&kind.to_le_bytes());
        record[8..12].copy_from_slice(&r.offset.to_le_bytes());
        record[12..14].copy_from_slice(&imod.to_le_bytes());
        let name = record_name(r.name);
        record[14..14 + name.len()].copy_from_slice(name);
        added.push((r.name, offset));
    }
    // The copies the module gained are appended.
    for r in b.iter().filter(data) {
        let Some(count) = copies.get_mut(r.record).filter(|count| count[1] > count[0]) else {
            continue;
        };
        count[1] -= 1;
        let offset =
            u32::try_from(global.len()).map_err(|e| int_context(e, "PDB symbols size overflow"))?;
        global.extend_from_slice(r.record);
        added.push((r.name, offset));
    }
    hash.insert_all(&added, global)?;
    Ok(())
}

/// Drop the global records at `offsets`, which no module refers to any
/// more, from the globals hash; their bytes stay, unreachable.
fn retire_records(hash: &mut GlobalsHash, global: &[u8], offsets: &[u32]) {
    let names: Vec<&[u8]> = (offsets.iter())
        .filter_map(|&offset| global_name(record_at(global, offset).ok()?).ok())
        .collect();
    let gone: FxHashSet<usize> = offsets.iter().map(|&o| o as usize).collect();
    let _ = hash.remove_all(&names, global, |record| {
        gone.contains(&(record.as_ptr() as usize - global.as_ptr() as usize))
    });
}

/// A re-placed module's global-reference list for its file-scope S_UDT and
/// S_CONSTANT records (`records`): each refers to an identical record the
/// stream already has, or to one appended to it and indexed.
pub fn replace_global_references(
    records: &[u8],
    previous: &[u32],
    global: &mut Vec<u8>,
    hash: &mut GlobalsHash,
    uses: Option<&mut bald_pdb_uses::uses::Uses>,
) -> Result<Vec<u8>> {
    let wanted = scope_free_records(records)?;
    // Most records are as they were: their old references stand.
    let old: rustc_hash::FxHashMap<&[u8], u32> = previous
        .iter()
        .filter_map(|&offset| Some((record_at(global, offset).ok()?, offset)))
        .collect();
    let mut found: Vec<Option<u32>> = wanted.iter().map(|r| old.get(r.record).copied()).collect();
    let missing: Vec<usize> = (0..wanted.len()).filter(|&i| found[i].is_none()).collect();
    let pairs: Vec<(&[u8], &[u8])> = missing
        .iter()
        .map(|&i| (wanted[i].name, wanted[i].record))
        .collect();
    for (&i, offset) in missing.iter().zip(hash.find_all(&pairs, global)) {
        found[i] = offset;
    }
    drop(old);
    let mut list = Vec::new();
    let mut added: Vec<(&[u8], u32)> = Vec::new();
    // New records identical to one another share one appended copy.
    let mut appended: rustc_hash::FxHashMap<&[u8], u32> = rustc_hash::FxHashMap::default();
    for (record, found) in wanted.iter().zip(found) {
        let offset = match found.or_else(|| appended.get(record.record).copied()) {
            Some(offset) => offset,
            None => {
                let offset = u32::try_from(global.len())
                    .map_err(|e| int_context(e, "PDB symbols size overflow"))?;
                global.extend_from_slice(record.record);
                appended.insert(record.record, offset);
                added.push((record.name, offset));
                offset
            }
        };
        push32(&mut list, offset);
    }
    hash.insert_all(&added, global)?;
    // The records no module refers to any more, counted (`uses`), go.
    if let Some(uses) = uses {
        let new: Vec<u32> = (list.as_chunks::<4>().0.iter())
            .map(|b| u32::from_le_bytes(*b))
            .collect();
        retire_records(hash, global, &uses.move_globals(previous, &new)?);
    }
    let mut out = Vec::with_capacity(list.len() + 4);
    push32(&mut out, u32::try_from(list.len())?);
    out.extend(list);
    Ok(out)
}

/// The publics stream (PSI) with these names' public records replaced:
/// any old S_PUB32 of the same name leaves its hash and address map, and a
/// new record, appended to the symbol records, takes its place in both.
/// Which names' public symbols go.
pub type Retired<'a> = &'a (dyn Fn(&[u8]) -> bool + Sync);

pub fn replace_publics(
    psi: &[u8],
    global: &mut Vec<u8>,
    publics: &[bald_pdb_model::PublicSymbol<'_>],
    retired: Option<Retired<'_>>,
) -> Result<Vec<u8>> {
    if publics.is_empty() && retired.is_none() {
        return Ok(psi.to_vec());
    }
    let hash_len = u32_at(psi, 0)? as usize;
    let map_len = u32_at(psi, 4)? as usize;
    ensure!(map_len.is_multiple_of(4), "partial PSI address-map entry");
    let mut hash = GlobalsHash::parse(psi.get(28..28 + hash_len).context("truncated PSI")?)?;
    let mut map: Vec<u32> = psi
        .get(28 + hash_len..28 + hash_len + map_len)
        .context("truncated PSI address map")?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b))
        .collect();
    let mut names: Vec<&[u8]> = publics.iter().map(|p| p.name).collect();
    // Publics of names the image no longer defines go too.
    if let Some(retired) = retired {
        for &offset in &map {
            let name = name(record_at(global, offset)?, 14)?;
            // A cut name (`record_name`) is not the name a link retires,
            // nor the one its hash bucket was picked by.
            ensure!(
                name.len() < MAX_RECORD_NAME,
                "a public's name is cut short in its record"
            );
            if retired(name) {
                names.push(name);
            }
        }
    }
    let is_public = |record: &[u8]| u16_at(record, 2).is_ok_and(|kind| kind == 0x110e);
    let removed: FxHashSet<u32> = hash
        .remove_all(&names, global, is_public)
        .into_iter()
        .collect();
    map.retain(|offset| !removed.contains(offset));
    let mut added = Vec::with_capacity(publics.len());
    for public in publics {
        let size = named_record_size(public.name)?;
        let offset =
            u32::try_from(global.len()).map_err(|e| int_context(e, "PDB symbols size overflow"))?;
        let start = global.len();
        global.resize(start + size, 0);
        let record = &mut global[start..];
        record[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&0x110eu16.to_le_bytes());
        record[4..8]
            .copy_from_slice(&u32::from(if public.function { 2u8 } else { 0 }).to_le_bytes());
        record[8..12].copy_from_slice(&public.offset.to_le_bytes());
        record[12..14].copy_from_slice(&public.section.to_le_bytes());
        let name = record_name(public.name);
        record[14..14 + name.len()].copy_from_slice(name);
        added.push((public.name, offset));
    }
    hash.insert_all(&added, global)?;
    // The address map is sorted by (section, offset, name, record offset):
    // merge the new entries into it.
    let global: &[u8] = global;
    let key = |offset: u32| -> Result<(u16, u32, &[u8], u32)> {
        let record = record_at(global, offset)?;
        Ok((
            u16_at(record, 12)?,
            u32_at(record, 8)?,
            name(record, 14)?,
            offset,
        ))
    };
    let mut new_keys: Vec<_> = added
        .iter()
        .map(|&(_, offset)| key(offset))
        .collect::<Result<_>>()?;
    new_keys.sort_unstable();
    let mut keyed = Vec::with_capacity(map.len() + new_keys.len());
    let mut next = new_keys.iter().peekable();
    for &offset in &map {
        let old = key(offset)?;
        while let Some(new) = next.next_if(|new| **new < old) {
            keyed.push(new.3);
        }
        keyed.push(offset);
    }
    keyed.extend(next.map(|new| new.3));
    let hash = hash.encode()?;
    let mut out = vec![0u8; 28];
    out[..4].copy_from_slice(&u32::try_from(hash.len())?.to_le_bytes());
    out[4..8].copy_from_slice(&u32::try_from(keyed.len() * 4)?.to_le_bytes());
    out.extend_from_slice(&hash);
    for offset in keyed {
        push32(&mut out, offset);
    }
    Ok(out)
}

#[cfg(test)]
mod globals_hash_tests {
    use super::*;
    use bald_pdb_index::index::{Entry, hash_stream};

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
        let removed = hash.remove_all(&[b"function_7"], &global, |r| u16_at(r, 12).unwrap() == 2);
        assert_eq!(removed.len(), 1);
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
    #[test]
    fn bucket_insertions_preserve_long_mixed_name_order_and_ties() {
        let prefix = "LongScopeName".repeat(20);
        let names: Vec<_> = (0..8192)
            .map(|i| format!("{}{prefix}::{:04x}", ["A", "a", "λ"][i % 3], i / 3))
            .collect();
        let mut global = Vec::new();
        let mut entries = Vec::new();
        for name in names.iter().take(4096) {
            let offset = global.len() as u32;
            global.extend(procref(name, 1));
            entries.push(Entry {
                name: name.as_bytes(),
                offset,
            });
        }
        let mut hash = GlobalsHash::parse(&hash_stream(&entries).unwrap()).unwrap();
        let mut added = Vec::new();
        // Repeated names at distinct offsets exercise the record-offset tie.
        for name in names.iter().skip(4096).chain(names.iter().take(128)) {
            let offset = global.len() as u32;
            global.extend(procref(name, 2));
            added.push((name.as_bytes(), offset));
            entries.push(Entry {
                name: name.as_bytes(),
                offset,
            });
        }
        hash.insert_all(&added, &global).unwrap();
        assert_eq!(hash.encode().unwrap(), hash_stream(&entries).unwrap());
    }

    /// Run with --ignored --nocapture. Keeps private bucket insertion isolated
    /// from record parsing, hash encoding, public-address merging and setup.
    #[test]
    #[ignore = "component performance measurement"]
    fn benchmark_insert_buckets() {
        use std::{hint::black_box, time::Instant};
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            for (size, count, iterations) in [("empty", 0, 1000), ("single", 1, 1000),
                ("small", 32, 500), ("medium", 16384, 10), ("large", 131072, 2)] {
                for shape in ["short", "long", "mixed"] {
                    let names: Vec<_> = (0..count).map(|i| {
                        let prefix = if shape == "long" { "ScopeName".repeat(28) } else { String::new() };
                        format!("{}{prefix}symbol_{:08x}",
                            if shape == "mixed" && i % 7 == 0 { "λ" } else { "A" },
                            i * 7919 % count)
                    }).collect();
                    let mut global = Vec::new();
                    let mut added = Vec::new();
                    for name in &names {
                        let offset = global.len() as u32;
                        global.extend(procref(name, 1));
                        added.push((name.as_bytes(), offset));
                    }
                    let entries: Vec<_> = added.iter().map(|&(name, offset)| Entry { name, offset }).collect();
                    let expected = hash_stream(&entries).unwrap();
                    let mut elapsed = 0;
                    for _ in 0..iterations {
                        let mut hash = GlobalsHash { buckets: vec![Vec::new(); GSI_BUCKETS] };
                        let start = Instant::now();
                        hash.insert_all(black_box(&added), black_box(&global)).unwrap();
                        elapsed += start.elapsed().as_nanos();
                        assert_eq!(hash.encode().unwrap(), expected);
                    }
                    let fingerprint = expected.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
                    println!("BENCH {{\"case\":\"{size}-{shape}\",\"iterations\":{iterations},\"ns\":{elapsed},\"records\":{count},\"fingerprint\":{fingerprint}}}");
                }
            }
        });
    }

    fn public(name: &str, section: u16, offset: u32) -> Vec<u8> {
        let size = named_record_size(name.as_bytes()).unwrap();
        let mut record = vec![0; size];
        record[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&0x110eu16.to_le_bytes());
        record[8..12].copy_from_slice(&offset.to_le_bytes());
        record[12..14].copy_from_slice(&section.to_le_bytes());
        record[14..14 + name.len()].copy_from_slice(name.as_bytes());
        record
    }

    /// A publics stream as a full link writes it: the hash, then the
    /// address map sorted by (section, offset, name, record).
    fn publics_stream(entries: &[(String, u32)], global: &[u8]) -> Vec<u8> {
        let list: Vec<Entry<'_>> = entries
            .iter()
            .map(|(name, offset)| Entry {
                name: name.as_bytes(),
                offset: *offset,
            })
            .collect();
        let hash = hash_stream(&list).unwrap();
        let mut map: Vec<u32> = entries.iter().map(|e| e.1).collect();
        map.sort_by_key(|&offset| {
            let record = record_at(global, offset).unwrap();
            let at = (u16_at(record, 12).unwrap(), u32_at(record, 8).unwrap());
            (at, name(record, 14).unwrap().to_vec(), offset)
        });
        let mut out = vec![0u8; 28];
        out[..4].copy_from_slice(&(hash.len() as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(map.len() as u32 * 4).to_le_bytes());
        out.extend_from_slice(&hash);
        for offset in map {
            push32(&mut out, offset);
        }
        out
    }

    #[test]
    fn public_edits_match_a_full_rebuild() {
        let mut global = Vec::new();
        let mut entries = Vec::new();
        for i in 0..3000u32 {
            let name = format!("public_{i}");
            let offset = global.len() as u32;
            global.extend(public(&name, 1 + (i % 3) as u16, i * 7919 % 5000));
            entries.push((name, offset));
        }
        let original = publics_stream(&entries, &global);
        let end = global.len() as u32;
        let changed = [
            bald_pdb_model::PublicSymbol {
                name: b"public_5",
                section: 2,
                offset: 17,
                function: false,
            },
            bald_pdb_model::PublicSymbol {
                name: b"fresh",
                section: 1,
                offset: 3,
                function: false,
            },
        ];
        let replaced = replace_publics(
            &original,
            &mut global,
            &changed,
            Some(&|name: &[u8]| name == b"public_9"),
        )
        .unwrap();
        entries.retain(|(name, _)| name != "public_5" && name != "public_9");
        entries.push(("public_5".into(), end));
        let fresh = end + named_record_size(b"public_5").unwrap() as u32;
        entries.push(("fresh".into(), fresh));
        assert_eq!(replaced, publics_stream(&entries, &global));
    }

    /// Another module's identical data record (an inline variable's
    /// S_GDATA32) keeps its entry when a re-placed module drops its own.
    #[test]
    fn dropped_data_records_leave_other_modules_copies() {
        let mut gdata = vec![0u8; 16];
        gdata[..2].copy_from_slice(&14u16.to_le_bytes());
        gdata[2..4].copy_from_slice(&0x110du16.to_le_bytes());
        gdata[14..16].copy_from_slice(b"v\0");
        let global = [gdata.clone(), gdata.clone()].concat();
        let entries = [(b"v".as_slice(), 0u32), (b"v".as_slice(), 16)]
            .map(|(name, offset)| Entry { name, offset });
        let mut hash = GlobalsHash::parse(&hash_stream(&entries).unwrap()).unwrap();
        let old = [4u32.to_le_bytes().as_slice(), &gdata].concat();
        let new = 4u32.to_le_bytes().to_vec();
        let mut patched = global.clone();
        replace_procedures(&old, old.len() as u32, &new, 4, 0, &mut patched, &mut hash).unwrap();
        assert_eq!(patched, global);
        let kept = [Entry {
            name: b"v",
            offset: 16,
        }];
        assert_eq!(hash.encode().unwrap(), hash_stream(&kept).unwrap());
    }
}
