//! Edits that add modules to a PDB: their DBI module records, their source
//! files in the DBI file-info substream, and new strings in `/names`.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{u16_at, u32_at};
use bald_pdb_model::{hash_string_v1, push16, push32};
use rustc_hash::FxHashMap;

/// `/names` with the `wanted` strings it lacks added, its hash rebuilt as
/// Bald's writer builds it; `None` if it has them all.
pub fn extend_names<'a>(
    stream: &[u8],
    wanted: impl IntoIterator<Item = &'a str>,
) -> Result<Option<Vec<u8>>> {
    ensure!(
        u32_at(stream, 0)? == 0xeffe_effe && u32_at(stream, 4)? == 1,
        "unsupported names stream"
    );
    let len = u32_at(stream, 8)? as usize;
    let mut buffer = stream
        .get(12..12 + len)
        .context("truncated names")?
        .to_vec();
    let mut ids: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
    let mut at = 1;
    while at < buffer.len() {
        let end = at
            + buffer[at..]
                .iter()
                .position(|&b| b == 0)
                .context("unterminated name")?;
        ids.entry(buffer[at..end].to_vec()).or_insert(at as u32);
        at = end + 1;
    }
    let mut added = false;
    for name in wanted {
        if name.is_empty() || ids.contains_key(name.as_bytes()) {
            continue;
        }
        let id = u32::try_from(buffer.len()).context("PDB name table exceeds 4 GiB")?;
        ids.insert(name.as_bytes().to_vec(), id);
        buffer.extend_from_slice(name.as_bytes());
        buffer.push(0);
        added = true;
    }
    if !added {
        return Ok(None);
    }
    let capacity = (ids.len() * 2).max(1).next_power_of_two();
    let mut buckets = vec![0u32; capacity];
    for (name, &id) in &ids {
        let mut i = hash_string_v1(name) as usize & (capacity - 1);
        while buckets[i] != 0 {
            i = (i + 1) & (capacity - 1);
        }
        buckets[i] = id;
    }
    let mut out = Vec::new();
    push32(&mut out, 0xeffe_effe);
    push32(&mut out, 1);
    push32(&mut out, u32::try_from(buffer.len())?);
    out.extend_from_slice(&buffer);
    push32(&mut out, u32::try_from(capacity)?);
    for bucket in buckets {
        push32(&mut out, bucket);
    }
    push32(&mut out, u32::try_from(ids.len() + 1)?);
    Ok(Some(out))
}

/// Append DBI module records for new modules: (module and object names,
/// module stream, source-file count), before a trailing `* Linker *`
/// module. Their first contribution and sizes come later.
pub fn add_modules(dbi: &mut Vec<u8>, new: &[((&str, &str), u16, u16)]) -> Result<()> {
    let module_end = if crate::edits::has_linker_module(dbi)? {
        let count = crate::edits::module_count(dbi)?;
        crate::edits::module_record(dbi, count - 1)?
    } else {
        64 + u32_at(dbi, 24)? as usize
    };
    let mut records = Vec::new();
    for &((module, object), stream, sources) in new {
        let mut record = vec![0u8; 64];
        record[34..36].copy_from_slice(&stream.to_le_bytes());
        // A module stream of just its CodeView signature.
        record[36..40].copy_from_slice(&4u32.to_le_bytes());
        record[48..50].copy_from_slice(&sources.to_le_bytes());
        for name in [module, object] {
            record.extend_from_slice(name.as_bytes());
            record.push(0);
        }
        record.resize(record.len().next_multiple_of(4), 0);
        records.extend_from_slice(&record);
    }
    dbi.splice(module_end..module_end, records.iter().copied());
    let size = u32_at(dbi, 24)? + u32::try_from(records.len())?;
    dbi[24..28].copy_from_slice(&size.to_le_bytes());
    Ok(())
}

/// Append new modules' source files to the DBI file-info substream, the
/// last module staying last when `before_last` (`* Linker *`, which has
/// none).
pub fn add_file_info(dbi: &mut Vec<u8>, sources: &[&[String]], before_last: bool) -> Result<()> {
    let start =
        64 + u32_at(dbi, 24)? as usize + u32_at(dbi, 28)? as usize + u32_at(dbi, 32)? as usize;
    let len = u32_at(dbi, 36)? as usize;
    let info = dbi
        .get(start..start + len)
        .context("truncated DBI file info")?;
    let modules = usize::from(u16_at(info, 0)?);
    let counts: Vec<u16> = (0..modules)
        .map(|i| u16_at(info, 4 + modules * 2 + i * 2))
        .collect::<Result<_>>()?;
    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
    let offsets_at = 4 + modules * 4;
    let offsets: Vec<u32> = (0..total)
        .map(|i| u32_at(info, offsets_at + i * 4))
        .collect::<Result<_>>()?;
    let names_at = offsets_at + total * 4;
    let names = info.get(names_at..).context("truncated DBI file names")?;
    // The names buffer ends after its last name; padding follows.
    let mut buffer_len = 0;
    let mut ids: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
    for &offset in &offsets {
        let at = offset as usize;
        let end = at
            + names
                .get(at..)
                .and_then(|n| n.iter().position(|&b| b == 0))
                .context("bad file name")?;
        ids.insert(names[at..end].to_vec(), offset);
        buffer_len = buffer_len.max(end + 1);
    }
    let mut buffer = names[..buffer_len].to_vec();
    let mut all_counts = counts;
    let last = before_last.then(|| all_counts.pop()).flatten();
    let mut all_offsets = offsets;
    for module in sources {
        all_counts.push(u16::try_from(module.len()).context("too many source files")?);
        for source in module.iter() {
            let offset = match ids.get(source.as_bytes()) {
                Some(&offset) => offset,
                None => {
                    let offset = u32::try_from(buffer.len())?;
                    ids.insert(source.as_bytes().to_vec(), offset);
                    buffer.extend_from_slice(source.as_bytes());
                    buffer.push(0);
                    offset
                }
            };
            all_offsets.push(offset);
        }
    }
    all_counts.extend(last);
    let mut out = Vec::new();
    push16(
        &mut out,
        u16::try_from(all_counts.len()).context("PDB module count exceeds u16")?,
    );
    push16(&mut out, ids.len().min(usize::from(u16::MAX)) as u16);
    for index in 0..all_counts.len() {
        push16(&mut out, index as u16);
    }
    for count in all_counts {
        push16(&mut out, count);
    }
    for offset in all_offsets {
        push32(&mut out, offset);
    }
    out.extend_from_slice(&buffer);
    out.resize(out.len().next_multiple_of(4), 0);
    let new_len = u32::try_from(out.len())?;
    dbi.splice(start..start + len, out);
    dbi[36..40].copy_from_slice(&new_len.to_le_bytes());
    Ok(())
}
