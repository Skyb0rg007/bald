//! Adapt linker-only section retention metadata without changing the module IR.
use crate::{bitstream, has_symbol_layout, range};
use anyhow::{Context, Result};

pub(crate) fn identifier(section: &[u8]) -> bool {
    section.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && section.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}
fn entries(symbols: &[u8]) -> Result<&[u8]> {
    range(symbols, 36, symbols, 24)
}
/// `None` requests reconstruction of unfamiliar or absent serialized metadata.
pub fn has_c_identifier(symbols: &[u8], strings: &[u8]) -> Result<Option<bool>> {
    if !has_symbol_layout(symbols) {
        return Ok(None);
    }
    for entry in entries(symbols)?.as_chunks::<24>().0.iter() {
        if identifier(range(entry, 16, strings, 1)?) {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}
pub fn has_unreferenced(symbols: &[u8], strings: &[u8], mut used: impl FnMut(&[u8]) -> bool) -> Result<bool> {
    if !has_symbol_layout(symbols) {
        return Ok(false);
    }
    for entry in entries(symbols)?.as_chunks::<24>().0.iter() {
        let section = range(entry, 16, strings, 1)?;
        if identifier(section) && !used(section) {
            return Ok(true);
        }
    }
    Ok(false)
}
fn offsets(data: &[u8], mut used: impl FnMut(&[u8]) -> bool) -> Result<Vec<usize>> {
    let tables = bitstream::extract(data)?;
    if !has_symbol_layout(tables.symbols) {
        return Ok(Vec::new());
    }
    let uncommon = entries(tables.symbols)?;
    let base =
        (uncommon.as_ptr() as usize).checked_sub(data.as_ptr() as usize).context("invalid section metadata span")?;
    let mut offsets = Vec::new();
    for (index, entry) in uncommon.as_chunks::<24>().0.iter().enumerate() {
        let section = range(entry, 16, tables.strings, 1)?;
        if identifier(section) && !used(section) {
            offsets.push(base + index * 24 + 20);
        }
    }
    Ok(offsets)
}
/// Clear only unused section-name metadata; actual IR section attributes stay intact.
pub fn mask_unreferenced(data: &[u8], used: impl FnMut(&[u8]) -> bool) -> Result<Option<Vec<u8>>> {
    let offsets = offsets(data, used)?;
    if offsets.is_empty() {
        return Ok(None);
    }
    let mut patched = data.to_vec();
    for at in offsets {
        patched[at..at + 4].fill(0);
    }
    Ok(Some(patched))
}
/// Mask metadata in a freshly rebuilt owned view, avoiding another module copy.
pub fn mask_owned(mut data: Vec<u8>, used: impl FnMut(&[u8]) -> bool) -> Result<Option<Vec<u8>>> {
    let offsets = offsets(&data, used)?;
    if offsets.is_empty() {
        return Ok(None);
    }
    for at in offsets {
        data[at..at + 4].fill(0);
    }
    Ok(Some(data))
}
