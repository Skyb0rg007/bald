//! Edits a PDB patch makes to whole tables: a module's DBI section
//! contributions, and records of a type stream.
use anyhow::{Context, Result, ensure};
use bald_codeview_types as types;
use bald_error::implementation::integer_context as int_context;
use bald_pdb_model::Contribution;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

/// Replace re-placed modules' section contributions in the DBI stream's
/// sorted contribution array, which may change length. `moved` names a
/// section whose other contributions moved too, such as the records a
/// re-sorted exception table shifted: (old offset, new offset), sorted.
pub fn replace_contributions(
    dbi: &mut Vec<u8>,
    module_end: usize,
    contribution_end: usize,
    modules: &[(usize, &[Contribution])],
    moved: Option<(u16, &[(u32, u32)])>,
) -> Result<()> {
    let replaced: FxHashSet<usize> = modules.iter().map(|m| m.0).collect();
    let old = dbi.get(module_end + 4..contribution_end).context("truncated DBI contributions")?;
    ensure!(old.len().is_multiple_of(28), "unsupported DBI contribution version");
    let key = |e: &[u8; 28]| {
        (
            u16::from_le_bytes([e[0], e[1]]),
            u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            u16::from_le_bytes([e[16], e[17]]),
        )
    };
    // A kept entry at its new offset, if it moved.
    let shifted = |e: &[u8; 28]| -> Option<[u8; 28]> {
        let (section, list) = moved?;
        if u16::from_le_bytes([e[0], e[1]]) != section {
            return None;
        }
        let offset = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let at = list.binary_search_by_key(&offset, |m| m.0).ok()?;
        let mut e = *e;
        e[4..8].copy_from_slice(&list[at].1.to_le_bytes());
        Some(e)
    };
    let mut added: Vec<[u8; 28]> =
        modules.iter().flat_map(|(_, list)| list.iter().map(bald_pdb_sections::sections::contribution)).collect();
    let mut kept: Vec<&[u8; 28]> = Vec::with_capacity(old.len() / 28);
    for e in old.as_chunks::<28>().0 {
        if replaced.contains(&usize::from(u16::from_le_bytes([e[16], e[17]]))) {
            continue;
        }
        match shifted(e) {
            Some(e) => added.push(e),
            None => kept.push(e),
        }
    }
    added.sort_by_key(key);
    // The kept entries are in order already, unless a writer sorted them
    // otherwise: merge the new ones in.
    if !kept.is_sorted_by_key(|e| key(e)) {
        kept.sort_by_key(|e| key(e));
    }
    // Copied whole: a splice would write the list a byte at a time.
    let size = (kept.len() + added.len()) * 28;
    let mut out = Vec::with_capacity(dbi.len() - old.len() + size);
    out.extend_from_slice(&dbi[..module_end + 4]);
    let mut next = added.iter().peekable();
    for entry in kept {
        while let Some(new) = next.next_if(|new| key(new) < key(entry)) {
            out.extend_from_slice(new);
        }
        out.extend_from_slice(entry);
    }
    for new in next {
        out.extend_from_slice(new);
    }
    out.extend_from_slice(&dbi[contribution_end..]);
    *dbi = out;
    let size = u32::try_from(size + 4).map_err(|e| int_context(e, "DBI contributions overflow"))?;
    dbi[28..32].copy_from_slice(&size.to_le_bytes());
    Ok(())
}

/// `current` with `space`'s replacements applied. Records are deduplicated,
/// so a replacement may equal no other record: only records of a
/// replacement's length can, and those are compared in parallel. Unchanged
/// ranges are copied whole.
pub fn replace_records(
    current: &types::Records,
    space: usize,
    replacements: &BTreeMap<(usize, usize), Vec<u8>>,
) -> Result<types::Records> {
    use rayon::prelude::*;
    let replaced: BTreeMap<usize, &[u8]> =
        replacements.range((space, 0)..(space + 1, 0)).map(|(&(_, i), bytes)| (i, bytes.as_slice())).collect();
    let values: FxHashSet<&[u8]> = replaced.values().copied().collect();
    ensure!(values.len() == replaced.len(), "type edit changes deduplication");
    let lengths: FxHashSet<usize> = values.iter().map(|v| v.len()).collect();
    let collides = (0..current.len()).into_par_iter().any(|i| {
        let record = current.get(i).unwrap();
        lengths.contains(&record.len()) && !replaced.contains_key(&i) && values.contains(record)
    });
    ensure!(!collides, "type edit changes deduplication");
    let mut updated =
        types::Records { bytes: Vec::with_capacity(current.bytes.len()), offsets: Vec::with_capacity(current.len()) };
    // Keep the stream header the records follow.
    let header = current.offsets.first().map_or(current.bytes.len(), |&o| o as usize);
    updated.bytes.extend_from_slice(&current.bytes[..header]);
    let mut next = 0usize;
    for (&index, &bytes) in &replaced {
        ensure!(index < current.len(), "type replacement out of range");
        if index > next {
            let start = current.offsets[next] as usize;
            let end = current.offsets[index] as usize;
            let delta = updated.bytes.len() as i64 - start as i64;
            updated.offsets.extend(current.offsets[next..index].iter().map(|&o| (o as i64 + delta) as u32));
            updated.bytes.extend_from_slice(&current.bytes[start..end]);
        }
        updated.push(bytes)?;
        next = index + 1;
    }
    if next < current.len() {
        let start = current.offsets[next] as usize;
        let delta = updated.bytes.len() as i64 - start as i64;
        updated.offsets.extend(current.offsets[next..].iter().map(|&o| (o as i64 + delta) as u32));
        updated.bytes.extend_from_slice(&current.bytes[start..]);
    }
    ensure!(updated.bytes.len() <= u32::MAX as usize, "PDB type stream exceeds 4 GiB");
    Ok(updated)
}

/// The names stream's strings by offset.
pub fn name_ids(bytes: &[u8]) -> Result<FxHashMap<&str, u32>> {
    ensure!(types::u32_at(bytes, 0)? == 0xeffe_effe && types::u32_at(bytes, 4)? == 1, "unsupported names stream");
    let len = types::u32_at(bytes, 8)? as usize;
    let names = bytes.get(12..12 + len).context("truncated names")?;
    let mut out = FxHashMap::default();
    let mut at = 1;
    while at < names.len() {
        let end = types::cstring_end(names, at)?;
        out.insert(std::str::from_utf8(&names[at..end - 1])?, u32::try_from(at)?);
        at = end;
    }
    Ok(out)
}

/// The number of module records in the DBI stream.
pub fn module_count(dbi: &[u8]) -> Result<usize> {
    let end = 64 + types::u32_at(dbi, 24)? as usize;
    let (mut at, mut count) = (64, 0);
    while at < end {
        let a = types::cstring_end(dbi, at + 64)?;
        let b = types::cstring_end(dbi, a)?;
        at = (b + 3) & !3;
        count += 1;
    }
    Ok(count)
}

/// Whether the last module is lld-link's `* Linker *`, which stays last:
/// modules a patch adds go before it.
pub fn has_linker_module(dbi: &[u8]) -> Result<bool> {
    let count = module_count(dbi)?;
    if count == 0 {
        return Ok(false);
    }
    let at = module_record(dbi, count - 1)? + 64;
    let end = types::cstring_end(dbi, at)?;
    Ok(dbi.get(at..end - 1) == Some(bald_pdb_linker::NAME.as_bytes()))
}

pub fn module_record(dbi: &[u8], module: usize) -> Result<usize> {
    let mut at = 64;
    for _ in 0..module {
        let a = types::cstring_end(dbi, at + 64)?;
        let b = types::cstring_end(dbi, a)?;
        at = (b + 3) & !3;
    }
    Ok(at)
}

/// A re-placing patch's type state keeps a digest of a module's type
/// records in their place: it compares them, never reads them.
const DIGEST: &[u8; 2] = b"\xffD";

/// The digest form of a module's type records.
pub fn type_digest(raw: &[u8]) -> Vec<u8> {
    if is_digest(raw) {
        return raw.to_vec();
    }
    let mut out = DIGEST.to_vec();
    out.extend_from_slice(&twox_hash::XxHash3_128::oneshot(raw).to_le_bytes());
    out
}

fn is_digest(stored: &[u8]) -> bool {
    stored.len() == 18 && stored.starts_with(DIGEST)
}

/// Leave each full struct, class, union, interface or enum definition among
/// the TPI `superseded` (indices a re-placed module alone used, and uses no
/// more) a forward reference with no fields, in place, and rehash it in
/// `hashes`: a name lookup or forward reference then finds only the new
/// definition, as in a fresh PDB. Returns the byte ranges it changed.
pub fn retire_definitions(
    records: &mut types::Records,
    hashes: &mut [u8],
    superseded: &FxHashSet<u32>,
) -> Result<Vec<std::ops::Range<usize>>> {
    let mut changed = Vec::new();
    for &index in superseded {
        let ordinal = (index - types::FIRST) as usize;
        let record = records.get(ordinal).context("superseded type is missing")?;
        // Each kind's member count and properties, and its field list,
        // derivation list and vtable shape fields. MSVC's LF_CLASS2 family
        // has 32-bit properties ahead of the fields and the count after.
        let (count, property, fields): (usize, usize, &[usize]) = match types::u16_at(record, 2)? {
            0x1504 | 0x1505 | 0x1519 => (4, 6, &[8, 12, 16]),
            0x1608 | 0x1609 | 0x160b => (20, 4, &[8, 12, 16]),
            0x160a => (12, 4, &[8]),
            0x1506 => (4, 6, &[8]),
            0x1507 => (4, 6, &[12]),
            _ => continue,
        };
        let options = types::u16_at(record, property)?;
        if options & 0x80 != 0 {
            continue;
        }
        // The newer kinds' count is a numeric leaf: one of 0x8000 or more
        // is an integer leaf, which becomes the same leaf holding zero.
        let count_len = match types::u16_at(record, count)? {
            _ if count == 4 => 2,
            value if value < 0x8000 => 2,
            0x8000 => 3,
            0x8001 | 0x8002 => 4,
            0x8003 | 0x8004 => 6,
            0x8009 | 0x800a => 10,
            _ => continue,
        };
        let start = records.offsets[ordinal] as usize;
        let end = start + record.len();
        let bytes = &mut records.bytes[start..end];
        let value = if count_len == 2 { count } else { count + 2 };
        (bytes.get_mut(value..count + count_len)).context("a superseded type's member count is cut short")?.fill(0);
        bytes[property..property + 2].copy_from_slice(&(options | 0x80).to_le_bytes());
        for &at in fields {
            bytes[at..at + 4].fill(0);
        }
        let hash = types::hash_value(bytes)?;
        hashes
            .get_mut(ordinal * 4..ordinal * 4 + 4)
            .context("type hash stream is short")?
            .copy_from_slice(&hash.to_le_bytes());
        changed.push(start..end);
    }
    changed.sort_unstable_by_key(|range| range.start);
    Ok(changed)
}

/// Leave each `LF_UDT_SRC_LINE`/`LF_UDT_MOD_SRC_LINE` among the IPI records
/// `old` (a re-placed module's, before `appended`) that names a type one
/// appended there names too naming no type, in place, rehashed in `hashes`:
/// where a type is declared then has only its new answer, as in a fresh
/// PDB. Returns the byte ranges it changed.
pub fn retire_source_lines(
    records: &mut types::Records,
    hashes: &mut [u8],
    old: &[u32],
    appended: std::ops::Range<usize>,
) -> Result<Vec<std::ops::Range<usize>>> {
    let udt = |record: &[u8]| -> Option<u32> {
        if !matches!(types::u16_at(record, 2).ok()?, 0x1606 | 0x1607) {
            return None;
        }
        Some(u32::from_le_bytes(record.get(4..8)?.try_into().ok()?)).filter(|&udt| udt != 0)
    };
    let named: FxHashSet<u32> = appended.clone().filter_map(|i| records.get(i).and_then(udt)).collect();
    let mut changed = Vec::new();
    if named.is_empty() {
        return Ok(changed);
    }
    for &index in old {
        let ordinal = (index - types::FIRST) as usize;
        if ordinal >= appended.start || !records.get(ordinal).and_then(udt).is_some_and(|u| named.contains(&u)) {
            continue;
        }
        let start = records.offsets[ordinal] as usize;
        let end = start + records.get(ordinal).context("a source line record is missing")?.len();
        records.bytes[start + 4..start + 8].fill(0);
        let hash = types::hash_value(&records.bytes[start..end])?;
        hashes
            .get_mut(ordinal * 4..ordinal * 4 + 4)
            .context("ID hash stream is short")?
            .copy_from_slice(&hash.to_le_bytes());
        changed.push(start..end);
    }
    changed.sort_unstable_by_key(|range| range.start);
    changed.dedup();
    Ok(changed)
}

/// Whether recorded type records (raw, or their digest) are `input`.
pub fn same_types(stored: &[u8], input: &[u8]) -> bool {
    if is_digest(stored) { stored == type_digest(input).as_slice() } else { stored == input }
}

#[cfg(test)]
mod tests;
