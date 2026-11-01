//! Checked PE image dimensions.
use anyhow::{Context, Result, bail};
use bald_error::implementation::integer_context_message as int_context_message;
pub fn checked_align_up(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 {
        bail!("PE alignment must be nonzero");
    }
    bald_arithmetic::checked_align_up(value, alignment)
        .context("PE layout overflows 64 bits while aligning")
}
pub fn checked_pe_size(value: u64, field: &str) -> Result<()> {
    u32::try_from(value).map_err(|e| {
        int_context_message(
            e,
            format!("PE {field} {value:#x} exceeds the 32-bit image format"),
        )
    })?;
    Ok(())
}
