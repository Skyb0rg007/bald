//! RISC-V relocation byte formats.
use anyhow::Result;

/// Decode the ULEB128 at `o`, returning its value and encoded byte length.
#[inline]
pub fn read_uleb128(b: &[u8], o: usize) -> Result<(u64, usize)> {
    use bald_binary_read::leb128::Leb128Error;

    let mut end = o;
    let value = bald_binary_read::leb128::read_uleb128(b, &mut end).map_err(|error| {
        let reason = match error {
            Leb128Error::Truncated => "truncated value",
            Leb128Error::Overflow => "value overflows u64",
            Leb128Error::TooLong => "value is too long",
        };
        anyhow::anyhow!("RISC-V ULEB128 relocation at {o:#x}: {reason}")
    })?;
    Ok((value, end - o))
}
