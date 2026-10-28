//! Range-checked prefixed PowerPC64 relocation fields.
use bald_elf_ppc64::{Abi, fits34, patch34};

pub trait RelocationError {
    fn relocation_error(&self, rtype: u32, symbol: usize, message: &str) -> anyhow::Error;
}

#[inline]
pub fn put34<A: Abi>(
    s: &impl RelocationError,
    dst: &mut [u8],
    off: usize,
    value: i64,
    rtype: u32,
    symbol: usize,
) -> anyhow::Result<()> {
    if !fits34(value) {
        return Err(s.relocation_error(rtype, symbol, &format!("is out of range: {value:#x}")));
    }
    patch34::<A>(&mut dst[off..off + 8], value as u64);
    Ok(())
}
