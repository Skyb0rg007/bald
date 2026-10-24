use anyhow::{Context, Result, ensure};
use bald_codeview_types::u32_at;
use bald_pdb_model::{hash_string_v1, push32};
use rustc_hash::FxHashMap;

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
