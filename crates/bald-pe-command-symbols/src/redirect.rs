//! `--wrap` for references LLVM LTO bound to a definition in its own output.
//!
//! The ordinary rewrite renames undefined references only, as GNU ld does.
//! Full LTO merges a wrapped function's callers into the module that defines
//! it, so a call that crossed objects before LTO comes back as a relocation
//! against a symbol its own object defines. lld-link redirects every
//! reference at the symbol table, so its output still calls `__wrap_`; this
//! points each such relocation at a new undefined `__wrap_` symbol and keeps
//! the definition's name. Debug sections and `.pdata` keep describing the
//! definition itself.
use super::{IMAGE_SYM_CLASS_EXTERNAL, u32_at};
use rustc_hash::FxHashMap;

const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;
const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;

/// The wrapped names of a `--wrap` list (`sym`, i386's `_sym`) mapped to
/// their `__wrap_` names.
pub fn wrapped_definitions(wrap: &[String], i386: bool) -> FxHashMap<Vec<u8>, Vec<u8>> {
    let prefix = if i386 { "_" } else { "" };
    wrap.iter()
        .map(|name| {
            (
                format!("{prefix}{name}").into_bytes(),
                format!("{prefix}__wrap_{name}").into_bytes(),
            )
        })
        .collect()
}

/// `data` (an LTO output object) with its references to the defined symbols
/// `wrapped` names pointed at their `__wrap_` names; `None` when there are
/// none, or when the object is laid out so a symbol cannot be appended.
pub fn redirect_definitions(data: &[u8], wrapped: &FxHashMap<Vec<u8>, Vec<u8>>) -> Option<Vec<u8>> {
    let bigobj = data.get(..4)? == [0, 0, 0xff, 0xff];
    let (sections, table, count, size, headers) = if bigobj {
        (
            u32_at(data, 44)?,
            u32_at(data, 48)?,
            u32_at(data, 52)?,
            20,
            56,
        )
    } else {
        let optional = usize::from(u16::from_le_bytes(data.get(16..18)?.try_into().ok()?));
        let sections = u32::from(u16::from_le_bytes(data.get(2..4)?.try_into().ok()?));
        (
            sections,
            u32_at(data, 8)?,
            u32_at(data, 12)?,
            18,
            20 + optional,
        )
    };
    let table = table as usize;
    let strings = table.checked_add((count as usize).checked_mul(size)?)?;
    let strings_size = u32_at(data, strings).map_or(0, |size| size as usize);
    if (1..4).contains(&strings_size) {
        return None;
    }
    let strings_end = strings.checked_add(strings_size.max(4))?;
    data.get(strings..strings_end)?;
    let mut targets: FxHashMap<u32, &[u8]> = FxHashMap::default();
    let mut index = 0;
    while index < count as usize {
        let record = data.get(table + index * size..table + (index + 1) * size)?;
        let section = if bigobj {
            u32_at(record, 12)? as i32
        } else {
            i32::from(i16::from_le_bytes([record[12], record[13]]))
        };
        // LTO turns a definition it must keep replaceable (as the wrapped
        // ones are) into a weak external, which names its definition.
        let class = record[size - 2];
        if (section > 0 && class == IMAGE_SYM_CLASS_EXTERNAL)
            || class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
        {
            let name = if record[..4] == [0; 4] {
                let rest = data.get(strings + u32_at(record, 4)? as usize..strings_end)?;
                &rest[..rest.iter().position(|&byte| byte == 0)?]
            } else {
                let end = record[..8].iter().position(|&byte| byte == 0).unwrap_or(8);
                &record[..end]
            };
            if let Some(new) = wrapped.get(name) {
                targets.insert(u32::try_from(index).ok()?, new);
            }
        }
        let next = index + 1 + usize::from(record[size - 1]);
        if next > count as usize {
            return None;
        }
        index = next;
    }
    if targets.is_empty() {
        return None;
    }
    // One new undefined symbol per `__wrap_` name.
    let mut added: Vec<&[u8]> = targets.values().copied().collect();
    added.sort_unstable();
    added.dedup();
    let new_index = |name: &[u8]| {
        // Linear search has less overhead for small wrapper sets. Large sets
        // avoid scanning every added name again for each redirected relocation.
        let rank = if added.len() < 64 {
            added.iter().position(|n| *n == name).unwrap()
        } else {
            added.binary_search(&name).unwrap()
        };
        count + rank as u32
    };
    let mut out = data[..strings].to_vec();
    let mut string_table = if strings_size == 0 {
        4u32.to_le_bytes().to_vec()
    } else {
        data[strings..strings_end].to_vec()
    };
    for name in &added {
        let mut record = vec![0u8; size];
        if name.len() <= 8 {
            record[..name.len()].copy_from_slice(name);
        } else {
            record[4..8].copy_from_slice(&u32::try_from(string_table.len()).ok()?.to_le_bytes());
            string_table.extend_from_slice(name);
            string_table.push(0);
        }
        record[size - 2] = IMAGE_SYM_CLASS_EXTERNAL;
        out.extend_from_slice(&record);
    }
    let total = u32::try_from(string_table.len()).ok()?;
    string_table[..4].copy_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&string_table);
    let new_count = count.checked_add(u32::try_from(added.len()).ok()?)?;
    let at = if bigobj { 52 } else { 12 };
    out[at..at + 4].copy_from_slice(&new_count.to_le_bytes());
    if strings_end < data.len() {
        // Keep original section/relocation offsets valid when raw payload follows
        // the tables. Only the replacement tables move, to the end of the file.
        let replacement = out.get(table..)?.to_vec();
        out = data.to_vec();
        let offset = u32::try_from(out.len()).ok()?;
        let header = if bigobj { 48 } else { 8 };
        out[header..header + 4].copy_from_slice(&offset.to_le_bytes());
        out[at..at + 4].copy_from_slice(&new_count.to_le_bytes());
        out.extend_from_slice(&replacement);
    }
    for section in 0..sections as usize {
        let header = data.get(headers + section * 40..headers + (section + 1) * 40)?;
        let characteristics = u32_at(header, 36)?;
        if characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0 || header[..8] == *b".pdata\0\0" {
            continue;
        }
        let start = u32_at(header, 24)? as usize;
        let mut relocations = 0..usize::from(u16::from_le_bytes([header[32], header[33]]));
        if characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0 {
            // The first record holds the count.
            relocations = 1..u32_at(data, start)? as usize;
        }
        for relocation in relocations {
            let at = start.checked_add(relocation * 10)? + 4;
            if at + 4 > table && (at < strings_end || at + 4 > data.len()) {
                return None;
            }
            if let Some(name) = targets.get(&u32_at(data, at)?) {
                out[at..at + 4].copy_from_slice(&new_index(name).to_le_bytes());
            }
        }
    }
    Some(out)
}
