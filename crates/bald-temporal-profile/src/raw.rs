//! Decode the temporal counters and names of LLVM raw instrumentation profiles.
use super::{name_hash, take};
use anyhow::{Context, Result, ensure};
use bald_binary_read::read_u16_be;
use bald_binary_read::read_u16_le;
use bald_binary_read::read_u32_be;
use bald_binary_read::read_u32_le;
use bald_binary_read::read_u64_be;
use bald_binary_read::read_u64_le;
use bald_binary_read::leb128::read_uleb128;
use rustc_hash::FxHashMap;

const CORRELATION_REQUIRED: &str = "raw temporal profile requires external correlation data; \
    run llvm-profdata merge --binary-file=<matching-instrumented-binary> <profile.profraw> -o <profile.profdata> \
    (or --debug-info=<matching-debug-file> for debug-info correlation), \
    then pass the resulting file to --irpgo-profile";

const MAGIC64: u64 = 0xff6c70726f667281;
const MAGIC32: u64 = 0xff6c70726f665281;

#[derive(Clone, Copy)]
struct Format {
    big: bool,
    pointer: usize,
}
impl Format {
    fn detect(bytes: &[u8]) -> Option<Self> {
        for big in [false, true] {
            let magic = if big {
                read_u64_be(bytes, 0)
            } else {
                read_u64_le(bytes, 0)
            }?;
            match magic {
                MAGIC64 => return Some(Self { big, pointer: 8 }),
                MAGIC32 => return Some(Self { big, pointer: 4 }),
                _ => {}
            }
        }
        None
    }
    fn u64(self, b: &[u8], at: usize) -> Result<u64> {
        (if self.big {
            read_u64_be(b, at)
        } else {
            read_u64_le(b, at)
        })
        .context("truncated raw profile word")
    }
    fn u32(self, b: &[u8], at: usize) -> Result<u32> {
        (if self.big {
            read_u32_be(b, at)
        } else {
            read_u32_le(b, at)
        })
        .context("truncated raw profile word")
    }
    fn u16(self, b: &[u8], at: usize) -> Result<u16> {
        (if self.big {
            read_u16_be(b, at)
        } else {
            read_u16_le(b, at)
        })
        .context("truncated raw profile word")
    }
}

pub fn has_format(bytes: &[u8]) -> bool {
    Format::detect(bytes).is_some()
}

fn size(value: u64) -> Result<usize> {
    usize::try_from(value).context("raw profile size exceeds address space")
}
fn product(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b).context("raw profile size overflow")
}
fn padded(n: usize) -> Result<usize> {
    Ok(n.checked_add(7).context("raw profile padding overflow")? & !7)
}

fn names(bytes: &[u8], names: &mut FxHashMap<u64, Vec<u8>>) -> Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        let mut leb = || {
            read_uleb128(bytes, &mut at)
                .map_err(|e| anyhow::anyhow!("raw profile name length: {e:?}"))
        };
        let plain = size(leb()?)?;
        let compressed = size(leb()?)?;
        let decoded;
        let strings = if compressed == 0 {
            take(bytes, &mut at, plain)?
        } else {
            decoded = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
                take(bytes, &mut at, compressed)?,
                plain,
            )
            .map_err(|e| anyhow::anyhow!("raw profile names: {e}"))?;
            ensure!(decoded.len() == plain, "raw profile name size mismatch");
            &decoded
        };
        for name in strings.split(|&b| b == 1) {
            let hash = name_hash::hash(name);
            if let Some(previous) = names.insert(hash, name.to_vec()) {
                ensure!(previous == name, "ambiguous raw profile name hash");
            }
        }
        while bytes.get(at) == Some(&0) {
            at += 1;
        }
    }
    Ok(())
}

pub fn read(bytes: &[u8]) -> Result<Vec<Vec<Vec<u8>>>> {
    let mut rest = bytes;
    let mut symbols = FxHashMap::default();
    let mut timestamps = Vec::new();
    while !rest.is_empty() {
        let f = Format::detect(rest).context("invalid raw profile magic")?;
        let version = f.u64(rest, 8)?;
        let version_number = version & 0xffff_ffff;
        ensure!(
            (8..=10).contains(&version_number),
            "unsupported LLVM raw profile version {version_number}"
        );
        ensure!(
            version & (1 << 63) != 0,
            "LLVM profile contains no temporal traces"
        );
        ensure!(version & (1 << 59) == 0, "{CORRELATION_REQUIRED}");
        let bitmap = version_number >= 9;
        let vtables = version_number >= 10;
        let header_words = if vtables {
            16
        } else if bitmap {
            14
        } else {
            11
        };
        let header = |i| f.u64(rest, i * 8);
        let value_kinds = size(header(header_words - 1)?)?
            .checked_add(1)
            .context("raw profile value-kind count overflow")?;
        ensure!(
            value_kinds == if vtables { 3 } else { 2 },
            "unsupported raw profile value kinds"
        );
        let records = size(header(3)?)?;
        let counter_count = size(header(5)?)?;
        let name_size = size(header(if bitmap { 9 } else { 7 })?)?;
        // Binary correlation can omit records/names without setting the debug
        // correlation bit. Never mistake those counters for an empty trace.
        ensure!(
            counter_count == 0 || (records != 0 && name_size != 0),
            "{CORRELATION_REQUIRED}"
        );
        let record_size = padded(
            16 + (if bitmap { 4 } else { 3 }) * f.pointer
                + 4
                + value_kinds * 2
                + if bitmap { 4 } else { 0 },
        )?;
        let mut at = header_words * 8;
        let binary_ids = size(header(2)?)?;
        ensure!(
            binary_ids.is_multiple_of(8),
            "unaligned raw profile binary IDs"
        );
        take(rest, &mut at, binary_ids)?;
        let data = take(rest, &mut at, product(records, record_size)?)?;
        take(rest, &mut at, size(header(4)?)?)?;
        let counter_width = if version & (1 << 60) != 0 { 1 } else { 8 };
        let counters = take(rest, &mut at, product(counter_count, counter_width)?)?;
        take(rest, &mut at, size(header(6)?)?)?;
        if bitmap {
            take(rest, &mut at, size(header(7)?)?)?;
            take(rest, &mut at, size(header(8)?)?)?;
        }
        names(take(rest, &mut at, name_size)?, &mut symbols)?;
        take(rest, &mut at, padded(name_size)? - name_size)?;
        if vtables {
            let table_size = product(size(header(13)?)?, if f.pointer == 8 { 24 } else { 16 })?;
            take(rest, &mut at, padded(table_size)?)?;
            take(rest, &mut at, padded(size(header(14)?)?)?)?;
        }
        let delta = header(if bitmap { 10 } else { 8 })?;
        let num_counters_offset = 16 + (if bitmap { 4 } else { 3 }) * f.pointer;
        for (i, record) in data.chunks_exact(record_size).enumerate() {
            let pointer = if f.pointer == 8 {
                f.u64(record, 16)?
            } else {
                u64::from(f.u32(record, 16)?)
            };
            let offset = pointer.wrapping_sub(delta.wrapping_sub((i * record_size) as u64));
            let offset = if f.pointer == 4 {
                offset & u64::from(u32::MAX)
            } else {
                offset
            };
            let count = f.u32(record, num_counters_offset)? as usize;
            let count_bytes = product(count, counter_width)?;
            ensure!(
                count_bytes >= 8,
                "raw temporal record has no timestamp counter"
            );
            let mut counter_at = size(offset)?;
            let record_counters = take(counters, &mut counter_at, count_bytes)?;
            let timestamp = f.u64(record_counters, 0)?;
            if timestamp != 0 && timestamp != u64::MAX {
                timestamps.push((timestamp, f.u64(record, 0)?));
            }
            let mut has_values = false;
            for kind in 0..value_kinds {
                has_values |= f.u16(record, num_counters_offset + 4 + kind * 2)? != 0;
            }
            if has_values {
                let len = f.u32(rest, at)? as usize;
                ensure!(
                    len >= 8 && len.is_multiple_of(8),
                    "invalid raw profile value-data size"
                );
                take(rest, &mut at, len)?;
            }
        }
        while rest.get(at) == Some(&0) {
            at += 1;
        }
        ensure!(
            at == rest.len() || at.is_multiple_of(8),
            "unaligned concatenated raw profile"
        );
        rest = &rest[at..];
    }
    if timestamps.is_empty() {
        return Ok(Vec::new());
    }
    // Timestamps from concatenated modules share the runtime clock. LLVM
    // combines them into one trace and uses the name hash to break ties.
    timestamps.sort_unstable();
    let trace = timestamps
        .into_iter()
        .map(|(_, hash)| {
            symbols
                .get(&hash)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("raw temporal reference has no name"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(vec![trace])
}
