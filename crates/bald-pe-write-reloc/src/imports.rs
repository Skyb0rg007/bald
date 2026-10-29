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

/// Apply a bounded local RVA field without changing any bytes on fallback.
pub fn write_local_rva(file: &mut [u8], field: usize, target: u64) -> bool {
    let Some(end) = field.checked_add(4) else {
        return false;
    };
    let Some(bytes) = file.get_mut(field..end) else {
        return false;
    };
    let addend = i32::from_le_bytes(bytes.try_into().expect("checked four-byte field"));
    let value = i128::from(target) + i128::from(addend);
    let value = if value < 0 {
        value + (1i128 << 32)
    } else {
        value
    };
    let Ok(value) = u32::try_from(value) else {
        return false;
    };
    bytes.copy_from_slice(&value.to_le_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::write_local_rva;
    use crate::{RelocInput, apply_reloc};
    #[test]
    fn checked_rva_fields_match_general_relocations_at_boundaries() {
        for (machine, rtype) in [(0x8664, 3), (0x14c, 7)] {
            for target in [0, 1, 0x1000, u64::from(u32::MAX), u64::MAX] {
                for addend in [i32::MIN, -1, 0, 1, i32::MAX] {
                    for field in [0usize, 3, 9, usize::MAX] {
                        let mut input = [0x55; 12];
                        if let Some(bytes) = field
                            .checked_add(4)
                            .and_then(|end| input.get_mut(field..end))
                        {
                            bytes.copy_from_slice(&addend.to_le_bytes());
                        }
                        let mut fast = input;
                        let mut general = input;
                        let used = write_local_rva(&mut fast, field, target);
                        let result = apply_reloc(
                            &mut general,
                            RelocInput {
                                target_absolute: false,
                                machine,
                                field,
                                rtype,
                                target_rva: target,
                                target_section_offset: None,
                                target_section_number: None,
                                site_rva: 0,
                                image_base: 0x140000000,
                            },
                            &mut Vec::new(),
                        );
                        assert_eq!(
                            used,
                            result.is_ok(),
                            "{machine:x} {target:x} {addend} {field}"
                        );
                        assert_eq!(fast, general);
                        if !used {
                            assert_eq!(fast, input);
                        }
                    }
                }
            }
        }
    }
}
