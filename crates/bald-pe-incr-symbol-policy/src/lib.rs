//! Persisted options and linker-defined exceptions for COFF symbol updates.
use bald_cache_codec::{Cursor, write_blob};
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::Def;
use rayon::prelude::*;
use rustc_hash::FxHashSet;
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
/// Symbol-table options needed when replacing individual contributions.
/// No policy payload is needed when the output has no symbol table.
pub fn encode(opts: &bald_pe_write_plan::PeOptions) -> Vec<u8> {
    if !opts.coff_symbols && !opts.gnu_symbols {
        return Vec::new();
    }
    let mut out = vec![
        u8::from(opts.coff_symbols)
            | (u8::from(opts.discard_local_symbols) << 1)
            | (u8::from(opts.gnu_symbols) << 3)
            | (u8::from(!opts.gnu_symbols) << 4),
    ];
    out.extend_from_slice(&(opts.retain_symbols.as_ref().map_or(0, Vec::len) as u32).to_le_bytes());
    if let Some(retain) = &opts.retain_symbols {
        out[0] |= 4;
        for name in retain {
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name);
        }
    }
    out.extend_from_slice(&[0; 8]);
    out
}

/// Source definitions are the ordinary case. Record the small set of linker
/// definitions that must be treated differently, rather than every source name.
/// GNU bounds without a symbol table need just their possible input overrides.
pub fn record(
    initial: &[u8],
    definitions: &NameMap<'_, Def>,
    name_key: impl Fn(&[u8]) -> u128 + Sync,
    direct: impl IntoIterator<Item = u128>,
    source_absolute: impl IntoIterator<Item = u128>,
) -> Vec<u8> {
    if initial.is_empty() {
        return Vec::new();
    }
    let flags = initial[0];
    let mut out = initial[..initial.len() - 8].to_vec();
    let mut linker = Vec::new();
    let mut absolute = Vec::new();
    if flags & 1 != 0 {
        linker = definitions
            .par_iter()
            .filter(|(_, definition)| definition.source().is_none())
            .map(|(name, _)| name_key(name))
            .collect();
        linker.extend(direct);
        absolute.extend(source_absolute);
    } else if flags & 8 != 0 {
        for name in [
            b"__data_start__".as_slice(),
            b"__data_end__",
            b"__bss_start__",
            b"__bss_end__",
            b"___tls_start__",
            b"___tls_end__",
            b"__IAT_start__",
            b"__IAT_end__",
        ] {
            if definitions.get(name).is_some_and(|d| d.source().is_some()) {
                linker.push(name_key(name));
            }
        }
    }
    for keys in [&mut linker, &mut absolute] {
        keys.sort_unstable();
        keys.dedup();
        out.extend_from_slice(&(keys.len() as u32).to_le_bytes());
        for key in keys {
            out.extend_from_slice(&key.to_le_bytes());
        }
    }
    out
}
/// Only linker definitions and explicitly declared absolute symbols need
/// exceptions to ordinary source ownership and reference-based listing.
pub struct Policy<'a> {
    pub flags: u8,
    pub retain: FxHashSet<&'a [u8]>,
    pub linker: FxHashSet<u128>,
    pub absolute: FxHashSet<u128>,
}
fn keys(rest: &mut &[u8]) -> Result<FxHashSet<u128>, String> {
    let count = u32_at(rest, 0).ok_or("short COFF identity count")? as usize;
    let end = count.checked_mul(16).and_then(|n| n.checked_add(4)).ok_or("COFF identities overflow")?;
    let bytes = rest.get(4..end).ok_or("short COFF identities")?;
    let keys = bytes.as_chunks::<16>().0.iter().map(|key| u128::from_le_bytes(*key)).collect();
    *rest = &rest[end..];
    Ok(keys)
}
pub fn decode(bytes: &[u8]) -> Result<Policy<'_>, String> {
    let Some(&flags) = bytes.first() else {
        return Ok(Policy {
            flags: 0,
            retain: FxHashSet::default(),
            linker: FxHashSet::default(),
            absolute: FxHashSet::default(),
        });
    };
    if flags & !31 != 0 {
        return Err("unknown COFF symbol policy flags".into());
    }
    let count = u32_at(bytes, 1).ok_or("short COFF symbol policy")?;
    let mut rest = &bytes[5..];
    let mut retain = FxHashSet::default();
    for _ in 0..count {
        let n = u32_at(rest, 0).ok_or("short COFF retained name")? as usize;
        let end = 4usize.checked_add(n).ok_or("COFF policy overflow")?;
        retain.insert(rest.get(4..end).ok_or("short COFF retained name")?);
        rest = &rest[end..];
    }
    let linker = keys(&mut rest)?;
    let absolute = keys(&mut rest)?;
    if !rest.is_empty() {
        return Err("trailing COFF symbol policy bytes".into());
    }
    Ok(Policy { flags, retain, linker, absolute })
}

/// The source symbols which can appear in a COFF debugger overlay. Code and
/// relocation contents are deliberately absent; symbol coordinates and kinds
/// are paired with the patch's actual contribution-placement proof.
pub fn symbol_shape(object: &CoffObject<'_>) -> [u8; 16] {
    let mut bytes = Vec::new();
    let mut at = 0;
    while at < object.symbols.len() {
        let symbol = &object.symbols[at];
        at += 1 + usize::from(symbol.aux_count);
        if !matches!(symbol.storage_class, IMAGE_SYM_CLASS_EXTERNAL | bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL)
            && !(symbol.section_number > 0 && symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_STATIC)
        {
            continue;
        }
        let name = object.symbol_name(symbol);
        if name.is_empty()
            || (symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_STATIC
                && symbol.aux_count != 0
                && symbol.sym_type == 0)
        {
            continue;
        }
        write_blob(&mut bytes, name);
        bytes.extend_from_slice(&symbol.section_number.to_le_bytes());
        bytes.extend_from_slice(&symbol.value.to_le_bytes());
        bytes.extend_from_slice(&symbol.sym_type.to_le_bytes());
        bytes.push(symbol.storage_class);
    }
    twox_hash::XxHash3_128::oneshot(&bytes).to_le_bytes()
}

/// Ordinary images omit symbol-overlay facts entirely, including their count.
pub fn write_shapes(out: &mut Vec<u8>, policy: &[u8], shapes: &[[u8; 16]]) {
    if policy.first().is_some_and(|flags| flags & 1 != 0) {
        bald_cache_codec::write_usize(out, shapes.len());
        for shape in shapes {
            out.extend_from_slice(shape);
        }
    }
}
pub fn read_shapes(cursor: &mut Cursor<'_>, policy: &[u8], expected: usize) -> Option<Vec<[u8; 16]>> {
    if policy.first().is_some_and(|flags| flags & 1 != 0) {
        let count = cursor.count(16)?;
        if count != expected {
            return None;
        }
        (0..count).map(|_| cursor.array::<16>()).collect()
    } else {
        Some(Vec::new())
    }
}
