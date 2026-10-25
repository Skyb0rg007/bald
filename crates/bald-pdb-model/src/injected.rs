//! Named streams and injected source descriptors used by /NATVIS.
use super::{hash_string_v1, push32, put32};
use anyhow::{Context, Result, ensure};
use rustc_hash::FxHashSet;

pub fn virtual_name(name: &str) -> String {
    let mut name = name.replace('/', "\\");
    name.make_ascii_lowercase();
    name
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
        let mut entry = [0; 40];
        put32(&mut entry, 0, 40);
        put32(&mut entry, 4, 19980827);
        // PDB uses the reflected CRC polynomial with both init and xor-out 0.
        let crc = if content.is_empty() {
            0
        } else {
            source_crc(content)
        };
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

pub(crate) fn info_stream(guid: [u8; 16], named: &[(String, u32)]) -> Result<Vec<u8>> {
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
            stream.to_le_bytes(),
        ));
    }
    let strings_len = u32::try_from(strings.len())?;
    let table = if entries.len() >= 16384 {
        large_table(&entries)?
    } else {
        table(&entries)?
    };
    // Info header, name-byte count, names, hash table, and final IPI feature word.
    let capacity = strings
        .len()
        .checked_add(table.len())
        .and_then(|size| size.checked_add(36))
        .context("PDB info stream size overflows usize")?;
    let mut out = Vec::with_capacity(capacity);
    push32(&mut out, 20_000_404);
    push32(&mut out, 0);
    push32(&mut out, 1);
    out.extend_from_slice(&guid);
    push32(&mut out, strings_len);
    out.extend_from_slice(&strings);
    out.extend_from_slice(&table);
    push32(&mut out, 20140508); // IPI stream present

    Ok(out)
}

// Four header/count words, occupancy words and fixed-width key/value rows.
// Injected-source descriptors have fixed 40-byte values. Size their output
// without another entry pass; named-stream maps retain their existing writer.
fn table_buffer<const N: usize>(entries: usize, capacity: usize) -> Result<Vec<u8>> {
    let bytes = N
        .checked_add(4)
        .and_then(|record| entries.checked_mul(record))
        .and_then(|records| capacity.div_ceil(32).checked_mul(4)?.checked_add(records))
        .and_then(|bytes| bytes.checked_add(16))
        .context("PDB hash-table output size overflows usize")?;
    Ok(Vec::with_capacity(bytes))
}

fn table<const N: usize>(entries: &[(u32, u32, [u8; N])]) -> Result<Vec<u8>> {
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
    let mut out = if N == 40 {
        table_buffer::<N>(entries.len(), capacity)?
    } else {
        Vec::new()
    };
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

// The large table has a power-of-two capacity divisible by 32. Reuse its
// wire-format occupancy words to skip full probe runs without inspecting
// every occupied bucket. The selected slot is still the first free one.
#[inline(never)]
fn large_table<T: AsRef<[u8]>>(entries: &[(u32, u32, T)]) -> Result<Vec<u8>> {
    let capacity = entries
        .len()
        .checked_mul(2)
        .and_then(|n| n.max(2).checked_next_power_of_two())
        .context("PDB hash table is too large")?;
    debug_assert!(capacity.is_power_of_two() && capacity >= 32);
    let mut buckets = vec![usize::MAX; capacity];
    let mut present = vec![0u32; capacity / 32];
    let word_mask = present.len() - 1;
    for (index, (hash, _, _)) in entries.iter().enumerate() {
        let start = *hash as usize % capacity;
        if buckets[start] == usize::MAX {
            buckets[start] = index;
            present[start / 32] |= 1 << (start % 32);
            continue;
        }
        let mut word = start / 32;
        let mut free = !present[word] & (u32::MAX << (start % 32));
        while free == 0 {
            word = (word + 1) & word_mask;
            free = !present[word];
        }
        let bit = free.trailing_zeros() as usize;
        present[word] |= 1 << bit;
        buckets[word * 32 + bit] = index;
    }
    let mut out = Vec::new();
    push32(&mut out, u32::try_from(entries.len())?);
    push32(&mut out, u32::try_from(capacity)?);
    push32(&mut out, u32::try_from(present.len())?);
    for word in present {
        push32(&mut out, word);
    }
    push32(&mut out, 0);
    for index in buckets.into_iter().filter(|&index| index != usize::MAX) {
        push32(&mut out, entries[index].1);
        out.extend_from_slice(entries[index].2.as_ref());
    }
    Ok(out)
}

// Keep the CRC dispatch and hasher state out of the metadata construction path.
#[inline(never)]
pub(crate) fn source_crc(content: &[u8]) -> u32 {
    // crc32fast complements its initial/final states. Cancel both to preserve
    // PDB's zero-initialized, zero-xor-out reflected CRC.
    let mut hasher = crc32fast::Hasher::new_with_initial(u32::MAX);
    hasher.update(content);
    !hasher.finalize()
}
