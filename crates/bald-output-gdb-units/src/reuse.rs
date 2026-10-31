//! Per-unit range results with a manifest of consumed external byte spans.
use super::{DebugSections, Unit, decoded_ranges};
use anyhow::Result;
use bald_binary_read::endian::Endian;
use bald_relink_reuse::{Key, Session};

const DEP: usize = 34;
fn sections<'a>(s: &DebugSections<'a>) -> [&'a [u8]; 4] {
    [s.abbrev, s.ranges, s.rnglists, s.addr]
}
fn digest(s: &DebugSections<'_>, kind: u8, at: usize, len: usize) -> Option<[u8; 16]> {
    let data = *sections(s).get(kind as usize)?;
    let bytes = data.get(at..at.checked_add(len)?)?;
    Some(twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes())
}
fn decode(bytes: &[u8], s: &DebugSections<'_>) -> Option<Vec<(u64, u64)>> {
    if bytes.get(..4)? != b"GCU1" {
        return None;
    }
    let count = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
    let ranges = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
    let end = 12usize.checked_add(count.checked_mul(DEP)?)?;
    if bytes.len() != end.checked_add(ranges.checked_mul(16)?)? {
        return None;
    }
    for dep in bytes.get(12..end)?.as_chunks::<DEP>().0 {
        let at = usize::try_from(u64::from_le_bytes(dep[1..9].try_into().ok()?)).ok()?;
        let len = usize::try_from(u64::from_le_bytes(dep[9..17].try_into().ok()?)).ok()?;
        if dep[0] >= 4 {
            return None;
        }
        let expected = match dep[17] {
            0 => None,
            1 => Some(dep[18..].try_into().ok()?),
            _ => return None,
        };
        if digest(s, dep[0], at, len) != expected {
            return None;
        }
    }
    bytes[end..]
        .as_chunks::<16>()
        .0
        .iter()
        .map(|entry| {
            let low = u64::from_le_bytes(entry[..8].try_into().ok()?);
            let high = u64::from_le_bytes(entry[8..].try_into().ok()?);
            (low < high).then_some((low, high))
        })
        .collect()
}
/// Drop empty ranges and discarded code's: a zero start (unless code is
/// mapped there) or an all-ones tombstone, -1 or -2 at the unit's address
/// width (a 32-bit field holds `-z dead-reloc-in-nonalloc`'s value narrowed).
fn coalesce(mut ranges: Vec<(u64, u64)>, zero: bool, addr_size: u8) -> Vec<(u64, u64)> {
    let ones = if addr_size == 4 {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    ranges
        .retain(|&(low, high)| (low != 0 || zero) && low != ones && low != ones - 1 && high > low);
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (low, high) in ranges {
        match merged.last_mut() {
            Some(last) if low <= last.1 => last.1 = last.1.max(high),
            _ => merged.push((low, high)),
        }
    }
    merged
}
/// Cached coordinates are CU-independent; the caller supplies its current CU
/// table index. Only tables actually read by this unit join the manifest.
pub fn ranges(
    s: &DebugSections<'_>,
    unit: &Unit,
    reuse: Option<&Session>,
) -> Result<Vec<(u64, u64)>> {
    let Some(session) = reuse else {
        return Ok(coalesce(
            super::unit_ranges(s, unit)?,
            s.zero_is_mapped,
            unit.addr_size,
        ));
    };
    let mut key = Key::default();
    key.bytes(b"gdb-cu-ranges-v4");
    key.word(u64::from(s.range_tombstone.is_some()));
    key.word(s.range_tombstone.unwrap_or(0));
    key.word(match s.endian {
        Endian::Little => 0,
        Endian::Big => 1,
    });
    key.word(u64::from(s.zero_is_mapped));
    key.bytes(&s.info[unit.offset as usize..unit.end_offset]);
    let key = key.finish();
    if let Some(bytes) = session.probe_plan("debug-cu-ranges", key)
        && let Some(ranges) = decode(&bytes, s)
    {
        session.accept_plan("debug-cu-ranges", key, bytes);
        return Ok(ranges);
    }
    let mut dependencies = Vec::<(u8, usize, usize, bool)>::new();
    let mut trace = |kind: u8, at: usize, len: usize, present: bool| {
        let spans = &mut dependencies;
        // Indexed addresses are usually consecutive. Coalesce them as they
        // are read, instead of allocating and sorting a span per function.
        if let Some(last) = spans.last_mut()
            && last.0 == kind
            && last.3
            && present
            && last.1 <= at
            && let (Some(end), Some(next_end)) = (last.1.checked_add(last.2), at.checked_add(len))
            && at <= end
        {
            last.2 = end.max(next_end) - last.1;
        } else {
            spans.push((kind, at, len, present));
        }
    };
    let ranges = coalesce(
        decoded_ranges(s, unit, &mut trace)?,
        s.zero_is_mapped,
        unit.addr_size,
    );
    if let Some(bytes) = encode(s, dependencies, &ranges) {
        session.record(key, &bytes);
    }
    Ok(ranges)
}
fn encode(
    s: &DebugSections<'_>,
    mut spans: Vec<(u8, usize, usize, bool)>,
    ranges: &[(u64, u64)],
) -> Option<Vec<u8>> {
    spans.sort_unstable();
    spans.dedup_by(|next, previous| {
        if next == previous {
            return true;
        }
        let Some(previous_end) = previous.1.checked_add(previous.2) else {
            return false;
        };
        let Some(next_end) = next.1.checked_add(next.2) else {
            return false;
        };
        if next.0 != previous.0 || next.1 > previous_end {
            return false;
        }
        // Never merge absent spans: a large absent range can conceal a
        // formerly missing individual lookup becoming readable after growth.
        if !next.3 || !previous.3 {
            return false;
        }
        previous.2 = previous_end.max(next_end) - previous.1;
        true
    });
    let count = u32::try_from(spans.len()).ok()?;
    let range_count = u32::try_from(ranges.len()).ok()?;
    let mut bytes = Vec::with_capacity(12 + spans.len() * DEP + ranges.len() * 16);
    bytes.extend_from_slice(b"GCU1");
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&range_count.to_le_bytes());
    for (kind, at, len, present) in spans {
        let digest = if present {
            Some(digest(s, kind, at, len)?)
        } else {
            None
        };
        bytes.push(kind);
        bytes.extend_from_slice(&(at as u64).to_le_bytes());
        bytes.extend_from_slice(&(len as u64).to_le_bytes());
        bytes.push(u8::from(digest.is_some()));
        bytes.extend_from_slice(&digest.unwrap_or_default());
    }
    for &(low, high) in ranges {
        bytes.extend_from_slice(&low.to_le_bytes());
        bytes.extend_from_slice(&high.to_le_bytes());
    }
    Some(bytes)
}
#[cfg(test)]
mod tests;
