//! Import jumps shared by full and incremental PE links.
use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;

/// Write an ARM64 page-relative or AMD64 RIP-relative jump through an IAT slot.
/// Validate the whole thunk before writing; leave any trailing padding intact.
pub fn write_import_thunk(
    file: &mut [u8],
    arm64: bool,
    thunk_rva: u64,
    slot_rva: u64,
) -> Result<()> {
    if arm64 {
        if file.len() < 12 {
            anyhow::bail!("ARM64 PE import thunk is shorter than 12 bytes");
        }
        let slot_page =
            i64::try_from(slot_rva >> 12).map_err(|e| int_context(e, "PE IAT page exceeds i64"))?;
        let thunk_page = i64::try_from(thunk_rva >> 12)
            .map_err(|e| int_context(e, "PE thunk page exceeds i64"))?;
        let page = slot_page
            .checked_sub(thunk_page)
            .context("PE ARM64 import-thunk page delta overflows i64")?;
        if !(-(1 << 20)..(1 << 20)).contains(&page) {
            anyhow::bail!("PE ARM64 import thunk cannot reach its IAT page");
        }
        let adrp = bald_aarch64_encoding::patch_adr(0x9000_0010, page);
        let page_offset = slot_rva & 0xfff;
        if !page_offset.is_multiple_of(8) {
            anyhow::bail!("PE ARM64 IAT slot is not eight-byte aligned");
        }
        let ldr_offset = u32::try_from(page_offset >> 3).expect("page offset fits u32");
        let ldr = bald_aarch64_encoding::patch_field(0xf940_0210, 10, 12, ldr_offset);
        file[..4].copy_from_slice(&adrp.to_le_bytes());
        file[4..8].copy_from_slice(&ldr.to_le_bytes());
        file[8..12].copy_from_slice(&0xd61f_0200u32.to_le_bytes());
    } else {
        if file.len() < 6 {
            anyhow::bail!("AMD64 PE import thunk is shorter than six bytes");
        }
        let next_instruction = thunk_rva
            .checked_add(6)
            .context("PE AMD64 import-thunk RVA overflows u64")?;
        let displacement = i128::from(slot_rva) - i128::from(next_instruction);
        let displacement = i32::try_from(displacement).map_err(|error| {
            int_context(error, "PE AMD64 import thunk cannot reach its IAT slot")
        })?;
        file[0] = 0xff;
        file[1] = 0x25;
        file[2..6].copy_from_slice(&displacement.to_le_bytes());
    }
    Ok(())
}
