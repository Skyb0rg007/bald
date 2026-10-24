//! Named streams and injected source descriptors used by /NATVIS.
use anyhow::{Context, Result, ensure};
use bald_pdb_model::{hash_string_v1, push32, put32};
use rustc_hash::FxHashSet;

pub fn virtual_name(name: &str) -> String {
    name.to_ascii_lowercase().replace('/', "\\")
}

pub fn add(
    sources: &[(String, Vec<u8>)],
    names: &rustc_hash::FxHashMap<&str, u32>,
    streams: &mut Vec<Vec<u8>>,
) -> Result<Vec<(String, u32)>> {
    let mut named = vec![("/LinkInfo".to_owned(), 5), ("/names".to_owned(), 6)];
    if sources.is_empty() {
        return Ok(named);
    }
    let header_index = streams.len();
    streams.push(Vec::new());
    named.push(("/src/headerblock".into(), u32::try_from(header_index)?));
    let mut entries = Vec::new();
    let mut seen = FxHashSet::default();
    for (name, content) in sources {
        let virtual_name = virtual_name(name);
        ensure!(
            seen.insert(virtual_name.clone()),
            "duplicate injected source: {name}"
        );
        let key = names[virtual_name.as_str()];
        let mut entry = vec![0; 40];
        put32(&mut entry, 0, 40);
        put32(&mut entry, 4, 19980827);
        // PDB uses the reflected CRC polynomial with both init and xor-out 0.
        let mut crc = 0u32;
        for &byte in content {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
            }
        }
        put32(&mut entry, 8, crc);
        put32(&mut entry, 12, u32::try_from(content.len())?);
        put32(&mut entry, 16, names[name.as_str()]);
        put32(&mut entry, 20, 1);
        put32(&mut entry, 24, key);
        entries.push((u32::from(key as u16), key, entry));
        named.push((
            format!("/src/files/{virtual_name}"),
            u32::try_from(streams.len())?,
        ));
        streams.push(content.clone());
    }
    let mut header = vec![0; 64];
    header.extend_from_slice(&table(&entries)?);
    let size = u32::try_from(header.len())?;
    put32(&mut header, 0, 19980827);
    put32(&mut header, 4, size);
    streams[header_index] = header;
    Ok(named)
}

fn table(entries: &[(u32, u32, Vec<u8>)]) -> Result<Vec<u8>> {
    let capacity = entries
        .len()
        .checked_mul(2)
        .and_then(|n| n.max(2).checked_next_power_of_two())
        .context("PDB hash table is too large")?;
    let mut buckets = vec![None; capacity];
    for (index, (hash, _, _)) in entries.iter().enumerate() {
        let mut bucket = *hash as usize % capacity;
        while buckets[bucket].is_some() {
            bucket = (bucket + 1) % capacity;
        }
        buckets[bucket] = Some(index);
    }
    let mut out = Vec::new();
    push32(&mut out, u32::try_from(entries.len())?);
    push32(&mut out, u32::try_from(capacity)?);
    push32(&mut out, u32::try_from(capacity.div_ceil(32))?);
    for word in buckets.chunks(32) {
        push32(
            &mut out,
            word.iter()
                .enumerate()
                .fold(0, |bits, (i, b)| bits | (u32::from(b.is_some()) << i)),
        );
    }
    push32(&mut out, 0); // no deleted buckets
    for index in buckets.into_iter().flatten() {
        push32(&mut out, entries[index].1);
        out.extend_from_slice(&entries[index].2);
    }
    Ok(out)
}

fn named_map(named: &[(String, u32)]) -> Result<Vec<u8>> {
    let mut strings = Vec::new();
    let mut entries = Vec::new();
    for (name, stream) in named {
        let offset = u32::try_from(strings.len())?;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        // Microsoft's named-stream table truncates to 16 bits before probing.
        entries.push((
            u32::from(hash_string_v1(name.as_bytes()) as u16),
            offset,
            stream.to_le_bytes().to_vec(),
        ));
    }
    let mut out = Vec::new();
    push32(&mut out, u32::try_from(strings.len())?);
    out.extend_from_slice(&strings);
    out.extend_from_slice(&table(&entries)?);
    Ok(out)
}

pub fn info_stream(guid: [u8; 16], named: &[(String, u32)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    push32(&mut out, 20_000_404);
    push32(&mut out, 0);
    push32(&mut out, 1);
    out.extend_from_slice(&guid);
    out.extend_from_slice(&named_map(named)?);
    push32(&mut out, 20140508); // IPI stream present
    Ok(out)
}
