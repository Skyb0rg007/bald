//! Checked symbol indices and string offsets for partial output.
use anyhow::{Context, Result};
use bald_error::implementation::integer_context as integer;
pub fn add_u64(left: u64, right: u64, what: &str) -> Result<u64> {
    left.checked_add(right)
        .with_context(|| format!("{what} overflows u64"))
}
pub fn push_name(strtab: &mut Vec<u8>, name: &[u8]) -> Result<u32> {
    let offset = u32::try_from(strtab.len())
        .map_err(|e| integer(e, "relocatable string-table offset exceeds u32"))?;
    strtab.extend_from_slice(name);
    strtab.push(0);
    Ok(offset)
}
pub fn symbol_index(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|e| integer(e, "relocatable symbol-table index exceeds u32"))
}
