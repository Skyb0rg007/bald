//! BFD's narrow COFF fields, which the Microsoft personalities reject.
use crate::RelocInput;
use anyhow::{Context, Result, bail};

/// Apply GNU x86 relocation types 0x0f--0x14. The PE driver has selected GNU.
pub fn apply(
    file: &mut [u8],
    input: RelocInput,
    bases: &mut Vec<(u64, u16)>,
    fixed: bool,
) -> Result<bool> {
    if !matches!(
        input.machine,
        bald_coff_types::IMAGE_FILE_MACHINE_I386 | bald_coff_types::IMAGE_FILE_MACHINE_AMD64
    ) || !(0x0f..=0x14).contains(&input.rtype)
    {
        return Ok(false);
    }
    // i386 already uses 0x14 for its ordinary REL32, including BFD's
    // 32-bit address wrap and sign-flip overflow rule. Keep that writer.
    if input.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 && input.rtype == 0x14 {
        return Ok(false);
    }
    let width = 1usize << ((input.rtype - 0x0f) % 3);
    let bits = width * 8;
    let field = file
        .get_mut(input.field..)
        .and_then(|s| s.get_mut(..width))
        .context("GNU COFF relocation field lies outside the image")?;
    let mut bytes = [0; 8];
    bytes[..width].copy_from_slice(field);
    let addend = ((u64::from_le_bytes(bytes) << (64 - bits)) as i64 >> (64 - bits)) as i128;
    let target = if input.target_absolute {
        input.target_rva as i64 as i128
    } else {
        i128::from(input.image_base) + i128::from(input.target_rva)
    };
    let pc = input.rtype >= 0x12;
    // Both COFF x86 backends bias all PC-relative howtos by four,
    // including their byte/word forms. Gas supplies the field-width addend.
    let delta = if pc {
        target - i128::from(input.image_base) - i128::from(input.site_rva) - 4
    } else {
        target
    };
    let value = delta + addend;
    let limit = 1i128 << if pc { bits - 1 } else { bits };
    if !(-limit..limit).contains(&value) || pc && !(-limit..limit).contains(&delta) {
        bail!(
            "GNU COFF relocation {:#x} truncated to fit {} bits",
            input.rtype,
            bits
        );
    }
    field.copy_from_slice(&(value as u64).to_le_bytes()[..width]);
    if !input.target_absolute && !pc {
        match width {
            2 => bases.push((input.site_rva, 2)),
            4 => bases.push((input.site_rva, 3)),
            1 if fixed => {}
            _ => bail!("8-bit reloc in relocatable PE image"),
        }
    }
    Ok(true)
}
