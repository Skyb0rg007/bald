//! Apply authenticated GOT/TLSDESC instruction fields without unsigned relaxation.
use anyhow::{Result, bail, ensure};
use bald_aarch64_encoding::{patch_adr, patch_field};
use bald_aarch64_pauth_relocs::{
    R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_ADR_GOT_PAGE, R_AARCH64_AUTH_GOT_ADD_LO12_NC,
    R_AARCH64_AUTH_GOT_ADR_PREL_LO21, R_AARCH64_AUTH_GOT_LD_PREL19,
    R_AARCH64_AUTH_LD64_GOT_LO12_NC, R_AARCH64_AUTH_LD64_GOTOFF_LO15,
    R_AARCH64_AUTH_LD64_GOTPAGE_LO15, R_AARCH64_AUTH_MOVW_GOTOFF_G0, R_AARCH64_AUTH_MOVW_GOTOFF_G3,
    R_AARCH64_AUTH_TLSDESC_ADD_LO12, R_AARCH64_AUTH_TLSDESC_ADR_PAGE21,
    R_AARCH64_AUTH_TLSDESC_CALL, R_AARCH64_AUTH_TLSDESC_LD64_LO12,
};

pub fn apply(
    dst: &mut [u8],
    offset: usize,
    rtype: u32,
    place: u64,
    slot: u64,
    got: u64,
) -> Result<()> {
    if rtype == R_AARCH64_AUTH_ABS64 {
        ensure!(
            offset.checked_add(8).is_some_and(|end| end <= dst.len()),
            "authenticated pointer has out-of-bounds offset"
        );
        // The input word is the signing schema, not an unsigned address.
        return Ok(());
    }
    let word = dst
        .get_mut(offset..offset.wrapping_add(4))
        .ok_or_else(|| anyhow::anyhow!("authenticated relocation has out-of-bounds offset"))?;
    let insn = u32::from_le_bytes(word.try_into().unwrap());
    let result = match rtype {
        R_AARCH64_AUTH_ADR_GOT_PAGE | R_AARCH64_AUTH_TLSDESC_ADR_PAGE21 => {
            let delta = ((slot & !4095).wrapping_sub(place & !4095)) as i64;
            ensure!(
                (-(1i64 << 32)..(1i64 << 32)).contains(&delta),
                "authenticated GOT page out of ±4GB range"
            );
            patch_adr(insn, delta >> 12)
        }
        R_AARCH64_AUTH_GOT_ADR_PREL_LO21 => {
            let delta = slot.wrapping_sub(place) as i64;
            ensure!(
                (-(1i64 << 20)..(1i64 << 20)).contains(&delta),
                "authenticated GOT ADR out of ±1MB range"
            );
            patch_adr(insn, delta)
        }
        R_AARCH64_AUTH_GOT_LD_PREL19 => {
            let delta = slot.wrapping_sub(place) as i64;
            ensure!(
                delta & 3 == 0 && (-(1i64 << 20)..(1i64 << 20)).contains(&delta),
                "authenticated GOT literal load out of range or unaligned"
            );
            patch_field(insn, 5, 19, (delta >> 2) as u32)
        }
        R_AARCH64_AUTH_LD64_GOT_LO12_NC | R_AARCH64_AUTH_TLSDESC_LD64_LO12 => {
            ensure!(
                slot & 7 == 0,
                "authenticated GOT load is not 8-byte aligned"
            );
            patch_field(insn, 10, 12, ((slot & 4095) >> 3) as u32)
        }
        R_AARCH64_AUTH_GOT_ADD_LO12_NC | R_AARCH64_AUTH_TLSDESC_ADD_LO12 => {
            patch_field(insn, 10, 12, (slot & 4095) as u32)
        }
        R_AARCH64_AUTH_LD64_GOTPAGE_LO15 | R_AARCH64_AUTH_LD64_GOTOFF_LO15 => {
            let base = if rtype == R_AARCH64_AUTH_LD64_GOTPAGE_LO15 {
                got & !4095
            } else {
                got
            };
            let delta = slot.wrapping_sub(base);
            ensure!(
                delta < (1 << 15) && delta & 7 == 0,
                "authenticated GOT offset out of 15-bit range or unaligned"
            );
            patch_field(insn, 10, 12, (delta >> 3) as u32)
        }
        R_AARCH64_AUTH_MOVW_GOTOFF_G0..=R_AARCH64_AUTH_MOVW_GOTOFF_G3 => {
            let kind = rtype - R_AARCH64_AUTH_MOVW_GOTOFF_G0;
            let shift = if kind == 6 { 48 } else { (kind / 2) * 16 };
            let delta = slot.wrapping_sub(got) as i64;
            let checked = kind.is_multiple_of(2);
            if checked && kind != 6 {
                ensure!(
                    (-(1i64 << (shift + 16))..(1i64 << (shift + 16))).contains(&delta),
                    "authenticated GOT MOVW offset out of signed range"
                );
            }
            let value = if checked && delta < 0 { !delta } else { delta };
            let mut result = patch_field(insn, 5, 16, (value >> shift) as u32);
            if checked {
                result = (result & !(1 << 30)) | if delta < 0 { 0 } else { 1 << 30 };
            }
            result
        }
        R_AARCH64_AUTH_TLSDESC_CALL => insn,
        _ => bail!("unknown authenticated AArch64 relocation {rtype}"),
    };
    word.copy_from_slice(&result.to_le_bytes());
    Ok(())
}
