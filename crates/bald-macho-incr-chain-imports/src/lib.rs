//! Stable import-record indices while a chained-fixup patch adds bindings.
use bald_binary_read::{read_u32_le, read_u64_le};
use bald_macho_chain_encoding::{
    DYLD_CHAINED_IMPORT, DYLD_CHAINED_IMPORT_ADDEND, DYLD_CHAINED_IMPORT_ADDEND64,
};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Identity<'a> {
    name: &'a [u8],
    ordinal: i64,
    weak: bool,
    addend: i64,
}
struct Record<'a> {
    identity: Identity<'a>,
    name_offset: u32,
}
pub struct Request<'a> {
    pub name: &'a [u8],
    pub ordinal: i64,
    pub weak: bool,
    pub record_addend: i64,
}

/// Update every record for a changed name, preserving indices and addends.
pub fn set_strengths(blob: &mut [u8], strengths: &FxHashMap<String, bool>) -> Result<(), String> {
    if strengths.is_empty() {
        return Ok(());
    }
    let read = |at| read_u32_le(blob, at).ok_or("bad chained imports");
    let imports = read(8)? as usize;
    let symbols = read(12)? as usize;
    let count = read(16)? as usize;
    let format = read(20)?;
    let (width, byte) = match format {
        DYLD_CHAINED_IMPORT => (4, 1),
        DYLD_CHAINED_IMPORT_ADDEND => (8, 1),
        DYLD_CHAINED_IMPORT_ADDEND64 => (16, 2),
        _ => return Err("unsupported chained-import format".into()),
    };
    let end = count
        .checked_mul(width)
        .and_then(|n| imports.checked_add(n))
        .ok_or("chained import size overflows")?;
    if imports < 28 || end > symbols || symbols > blob.len() {
        return Err("chained-import ranges overlap".into());
    }
    for index in 0..count {
        let at = imports + index * width;
        let name_offset = if format == DYLD_CHAINED_IMPORT_ADDEND64 {
            (read_u64_le(blob, at).ok_or("bad chained imports")? >> 32) as usize
        } else {
            (read_u32_le(blob, at).ok_or("bad chained imports")? >> 9) as usize
        };
        let start = symbols
            .checked_add(name_offset)
            .ok_or("chained import name overflows")?;
        let rest = blob.get(start..).ok_or("bad chained import name")?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or("unterminated chained import name")?;
        let name = std::str::from_utf8(&rest[..end]).map_err(|_| "invalid chained import name")?;
        if let Some(&weak) = strengths.get(name) {
            blob[at + byte] = (blob[at + byte] & !1) | u8::from(weak);
        }
    }
    Ok(())
}

/// Existing pointer ordinals remain valid when the import table grows or
/// changes encoding. Different out-of-line addends and binding strengths
/// have distinct records even when their symbol spelling is identical.
pub fn extend(blob: &mut Vec<u8>, requests: &[Request<'_>]) -> Result<Vec<u32>, String> {
    let read = |at| read_u32_le(blob, at).ok_or_else(|| "bad chained imports".to_string());
    if read(0)? != 0 || read(24)? != 0 {
        return Err("unsupported chained-fixup header".into());
    }
    let imports = read(8)? as usize;
    let symbols = read(12)? as usize;
    let count = read(16)? as usize;
    let old_format = read(20)?;
    let width = match old_format {
        DYLD_CHAINED_IMPORT => 4,
        DYLD_CHAINED_IMPORT_ADDEND => 8,
        DYLD_CHAINED_IMPORT_ADDEND64 => 16,
        _ => return Err("unsupported chained-import format".into()),
    };
    let end = count
        .checked_mul(width)
        .and_then(|n| imports.checked_add(n))
        .ok_or("chained import size overflows")?;
    if imports < 28 || end > symbols || symbols > blob.len() {
        return Err("chained-import ranges overlap".into());
    }
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let capacity = count
        .checked_add(requests.len())
        .ok_or("chained import capacity overflows")?;
    let mut records = Vec::with_capacity(capacity);
    let mut index = FxHashMap::default();
    let mut names = FxHashMap::default();
    for i in 0..count {
        let at = imports + i * width;
        let (ordinal, weak, name_offset, addend) = if old_format == DYLD_CHAINED_IMPORT_ADDEND64 {
            let field = read_u64_le(blob, at).ok_or("bad chained imports")?;
            let raw = field & 0xffff;
            let ordinal = if raw > 65520 {
                raw as i64 - 65536
            } else {
                raw as i64
            };
            (
                ordinal,
                field & (1 << 16) != 0,
                (field >> 32) as u32,
                read_u64_le(blob, at + 8).ok_or("bad chained import addend")? as i64,
            )
        } else {
            let field = read_u32_le(blob, at).ok_or("bad chained imports")?;
            let raw = field & 0xff;
            let ordinal = if raw > 240 {
                i64::from(raw) - 256
            } else {
                i64::from(raw)
            };
            let addend = if old_format == DYLD_CHAINED_IMPORT_ADDEND {
                i64::from(read_u32_le(blob, at + 4).ok_or("bad chained import addend")? as i32)
            } else {
                0
            };
            (ordinal, field & (1 << 8) != 0, field >> 9, addend)
        };
        let at = symbols
            .checked_add(name_offset as usize)
            .ok_or("chained import name overflows")?;
        let rest = blob.get(at..).ok_or("bad chained import name")?;
        let end = rest
            .iter()
            .position(|&v| v == 0)
            .ok_or("unterminated chained import name")?;
        let name = &rest[..end];
        names.entry(name).or_insert(name_offset);
        let identity = Identity {
            name,
            ordinal,
            weak,
            addend,
        };
        index.entry(identity).or_insert(i as u32);
        records.push(Record {
            identity,
            name_offset,
        });
    }
    let mut appended = Vec::new();
    let mut result = Vec::with_capacity(requests.len());
    for request in requests {
        if !(-15..=65520).contains(&request.ordinal) {
            return Err("chained-import ordinal exceeds 16 bits".into());
        }
        let identity = Identity {
            name: request.name,
            ordinal: request.ordinal,
            weak: request.weak,
            addend: request.record_addend,
        };
        let record = if let Some(&record) = index.get(&identity) {
            record
        } else {
            let name_offset = if let Some(&offset) = names.get(request.name) {
                offset
            } else {
                let offset = u32::try_from(
                    (blob.len() - symbols)
                        .checked_add(appended.len())
                        .ok_or("chained import names overflow")?,
                )
                .map_err(|_| "chained import names exceed 4 GiB")?;
                appended.extend_from_slice(request.name);
                appended.push(0);
                names.insert(request.name, offset);
                offset
            };
            let record = u32::try_from(records.len()).map_err(|_| "too many chained imports")?;
            index.insert(identity, record);
            records.push(Record {
                identity,
                name_offset,
            });
            record
        };
        result.push(record);
    }
    if records.len() == count {
        return Ok(result);
    }
    let compact = records.iter().all(|r| {
        (-15..=240).contains(&r.identity.ordinal)
            && r.name_offset <= 0x7f_ffff
            && i32::try_from(r.identity.addend).is_ok()
    });
    let format = if old_format == DYLD_CHAINED_IMPORT_ADDEND64 || !compact {
        DYLD_CHAINED_IMPORT_ADDEND64
    } else if old_format == DYLD_CHAINED_IMPORT_ADDEND
        || records.iter().any(|r| r.identity.addend != 0)
    {
        DYLD_CHAINED_IMPORT_ADDEND
    } else {
        DYLD_CHAINED_IMPORT
    };
    let mut bytes = Vec::new();
    for r in &records {
        if format == DYLD_CHAINED_IMPORT_ADDEND64 {
            let field = u64::from(r.identity.ordinal as u16)
                | (u64::from(r.identity.weak) << 16)
                | (u64::from(r.name_offset) << 32);
            bytes.extend_from_slice(&field.to_le_bytes());
            bytes.extend_from_slice(&r.identity.addend.to_le_bytes());
        } else {
            let field = u32::from(r.identity.ordinal as u8)
                | (u32::from(r.identity.weak) << 8)
                | (r.name_offset << 9);
            bytes.extend_from_slice(&field.to_le_bytes());
            if format == DYLD_CHAINED_IMPORT_ADDEND {
                bytes.extend_from_slice(&(r.identity.addend as i32).to_le_bytes());
            }
        }
    }
    let new_symbols = u32::try_from(
        imports
            .checked_add(bytes.len())
            .ok_or("chained imports overflow")?,
    )
    .map_err(|_| "chained imports exceed 4 GiB")?;
    let new_count = u32::try_from(records.len()).map_err(|_| "too many chained imports")?;
    drop(records);
    drop(index);
    drop(names);
    blob.splice(imports..symbols, bytes);
    blob.extend_from_slice(&appended);
    blob.resize(blob.len().next_multiple_of(8), 0);
    blob[12..16].copy_from_slice(&new_symbols.to_le_bytes());
    blob[16..20].copy_from_slice(&new_count.to_le_bytes());
    blob[20..24].copy_from_slice(&format.to_le_bytes());
    Ok(result)
}

#[cfg(test)]
mod tests;
