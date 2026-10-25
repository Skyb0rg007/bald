//! Read LLVM temporal traces without decoding unrelated counter profiles.
mod name_hash;
mod raw;

use anyhow::{Context, Result, bail, ensure};
use bald_binary_read::{read_u16_le, read_u64_le};
use rustc_hash::{FxHashMap, FxHashSet};

const INDEXED_MAGIC: u64 = 0x8169666f72706cff;

pub fn read(bytes: &[u8]) -> Result<Vec<Vec<Vec<u8>>>> {
    if bytes.starts_with(&INDEXED_MAGIC.to_le_bytes()) {
        indexed(bytes)
    } else if raw::has_format(bytes) {
        raw::read(bytes)
    } else {
        text(bytes)
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<u64> {
    read_u64_le(bytes, offset).context("truncated LLVM profile")
}

fn position(value: u64, bytes: &[u8]) -> Result<usize> {
    let value = usize::try_from(value).context("LLVM profile offset exceeds address space")?;
    ensure!(value <= bytes.len(), "LLVM profile offset exceeds input");
    Ok(value)
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, count: usize) -> Result<&'a [u8]> {
    let end = at
        .checked_add(count)
        .context("LLVM profile range overflow")?;
    let value = bytes
        .get(*at..end)
        .context("truncated LLVM profile record")?;
    *at = end;
    Ok(value)
}

fn next(bytes: &[u8], at: &mut usize) -> Result<u64> {
    Ok(u64::from_le_bytes(take(bytes, at, 8)?.try_into().unwrap()))
}

fn indexed(bytes: &[u8]) -> Result<Vec<Vec<Vec<u8>>>> {
    let version = word(bytes, 8)?;
    // Version 13 changes the frontend counter hash, not the MD5 name index
    // or temporal trace layout. Counter records are opaque to this reader.
    ensure!(
        (10..=13).contains(&(version & 0xffff_ffff)),
        "unsupported LLVM indexed profile version {}",
        version & 0xffff_ffff
    );
    ensure!(
        version & (1 << 63) != 0,
        "LLVM profile contains no temporal traces"
    );
    ensure!(
        word(bytes, 24)? == 0,
        "unsupported LLVM profile hash algorithm"
    );
    let table = position(word(bytes, 32)?, bytes)?;
    let buckets = position(word(bytes, table)?, bytes)?;
    let entries = position(
        word(
            bytes,
            table.checked_add(8).context("profile table overflow")?,
        )?,
        bytes,
    )?;
    let mut cursor = table.checked_add(16).context("profile table overflow")?;
    let offsets = take(
        bytes,
        &mut cursor,
        buckets
            .checked_mul(8)
            .context("profile bucket count overflow")?,
    )?;
    let mut names = FxHashMap::default();
    let mut seen = FxHashSet::default();
    let mut count = 0usize;
    for chunk in offsets.as_chunks::<8>().0 {
        let offset = u64::from_le_bytes(*chunk);
        if offset == 0 {
            continue;
        }
        let mut at = position(offset, bytes)?;
        ensure!(
            at < table && seen.insert(at),
            "invalid or duplicate LLVM profile bucket"
        );
        let size = read_u16_le(bytes, at).context("truncated LLVM profile bucket")?;
        at += 2;
        for _ in 0..size {
            let hash = next(bytes, &mut at)?;
            let key_len = position(next(bytes, &mut at)?, bytes)?;
            let data_len = position(next(bytes, &mut at)?, bytes)?;
            let key = take(bytes, &mut at, key_len)?;
            take(bytes, &mut at, data_len)?;
            ensure!(at <= table, "LLVM profile bucket overlaps table");
            if let Some(previous) = names.insert(hash, key) {
                ensure!(previous == key, "ambiguous LLVM temporal name hash");
            }
            count += 1;
            ensure!(count <= entries, "LLVM profile entry count mismatch");
        }
    }
    ensure!(count == entries, "LLVM profile entry count mismatch");
    let mut at = position(word(bytes, 56)?, bytes)?;
    let count = next(bytes, &mut at)?;
    next(bytes, &mut at)?; // Reservoir stream size; trace order is independent of sampling weight.
    ensure!(
        count <= (bytes.len() - at) as u64 / 16,
        "truncated LLVM temporal traces"
    );
    let mut traces = Vec::new();
    for _ in 0..count {
        next(bytes, &mut at)?; // Sample weight, as in LLD's ordering input.
        let count = position(next(bytes, &mut at)?, bytes)?;
        let refs = take(
            bytes,
            &mut at,
            count
                .checked_mul(8)
                .context("temporal trace count overflow")?,
        )?;
        let mut trace = Vec::with_capacity(count);
        for name in refs.as_chunks::<8>().0 {
            let hash = u64::from_le_bytes(*name);
            // A merged profile can retain traces whose counter records were
            // filtered out. Those names cannot identify a linker symbol.
            if let Some(name) = names.get(&hash) {
                trace.push(name.to_vec());
            }
        }
        traces.push(trace);
    }
    Ok(traces)
}

fn trim(bytes: &[u8]) -> &[u8] {
    let whitespace = |b: &u8| matches!(*b, b' ' | b'\t'..=b'\r');
    let start = bytes
        .iter()
        .position(|b| !whitespace(b))
        .unwrap_or(bytes.len());
    let end = bytes[start..]
        .iter()
        .rposition(|b| !whitespace(b))
        .map_or(start, |n| start + n + 1);
    &bytes[start..end]
}

fn text_number(line: Option<&[u8]>, missing: &str) -> Result<u64> {
    Ok(std::str::from_utf8(line.with_context(|| missing.to_owned())?)?.parse()?)
}

fn text(bytes: &[u8]) -> Result<Vec<Vec<Vec<u8>>>> {
    let mut lines = bytes
        .split(|&b| b == b'\n')
        .map(trim)
        .filter(|l| !l.is_empty() && !l.starts_with(b"#"));
    while let Some(line) = lines.next() {
        if line.eq_ignore_ascii_case(b":temporal_prof_traces") {
            let count =
                usize::try_from(text_number(lines.next(), "missing temporal trace count")?)?;
            text_number(lines.next(), "missing temporal stream size")?;
            ensure!(count <= bytes.len(), "invalid temporal trace count");
            let mut result = Vec::new();
            for _ in 0..count {
                text_number(lines.next(), "missing temporal sample weight")?;
                let trace = lines.next().context("missing temporal trace")?;
                result.push(
                    trace
                        .split(|&b| b == b',')
                        .map(trim)
                        .filter(|n| !n.is_empty())
                        .map(<[u8]>::to_vec)
                        .collect(),
                );
            }
            return Ok(result);
        }
        if !line.starts_with(b":") {
            break;
        }
    }
    bail!("LLVM profile contains no temporal traces")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_traces_and_truncation() {
        let traces = read(b":ir\n:temporal_prof_traces\n1\n1\n1\nfoo, file.cc:bar\n").unwrap();
        assert_eq!(traces, vec![vec![b"foo".to_vec(), b"file.cc:bar".to_vec()]]);
        for input in [
            b":temporal_prof_traces\n".as_slice(),
            b":ir\n",
            &INDEXED_MAGIC.to_le_bytes(),
        ] {
            assert!(read(input).is_err());
        }
    }
}
