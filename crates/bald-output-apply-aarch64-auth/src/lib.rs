//! AUTH GOT and descriptor address calculations never use unsigned slots.
use anyhow::{Error, Result};
use bald_aarch64_pauth::{
    R_AARCH64_AUTH_ADR_GOT_PAGE, R_AARCH64_AUTH_GOT_ADD_LO12_NC, R_AARCH64_AUTH_GOT_ADR_PREL_LO21,
    R_AARCH64_AUTH_GOT_LD_PREL19, R_AARCH64_AUTH_LD64_GOT_LO12_NC, R_AARCH64_AUTH_LD64_GOTOFF_LO15,
    R_AARCH64_AUTH_LD64_GOTPAGE_LO15, R_AARCH64_AUTH_MOVW_GOTOFF_G0, R_AARCH64_AUTH_MOVW_GOTOFF_G3,
    R_AARCH64_AUTH_TLSDESC_ADD_LO12, R_AARCH64_AUTH_TLSDESC_ADR_PAGE21,
    R_AARCH64_AUTH_TLSDESC_CALL, R_AARCH64_AUTH_TLSDESC_LD64_LO12,
};
use bald_got_types::GotEntry;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_aarch64::{ApplyInput, apply as ordinary_apply};
use bald_output_apply_types::site::Site;

#[cold]
#[inline(never)]
pub fn apply_site<const BE: bool>(
    dst: &mut [u8],
    site: &Site<'_, '_>,
    err: &dyn Fn(&str) -> Error,
) -> Result<bool> {
    let rtype = site.rela.rtype();
    let off = usize::try_from(site.rela.r_offset).map_err(|_| err("has out-of-bounds offset"))?;
    let word = dst
        .get_mut(
            off..off
                .checked_add(4)
                .ok_or_else(|| err("has out-of-bounds offset"))?,
        )
        .ok_or_else(|| err("has out-of-bounds offset"))?;
    let target = InputSymbolId::new(site.job.section.file(), SymbolId::from_u32(site.rela.sym()));
    let tls = rtype >= R_AARCH64_AUTH_TLSDESC_ADR_PAGE21;
    if tls
        && !site
            .layout
            .tls_loader_bound(site.obj, site.resolution, target)
        && bald_output_apply_routing::undefined_weak(
            site.obj,
            site.resolution,
            site.job,
            site.rela.sym() as usize,
        )
        .is_some()
    {
        let insn: u32 = match rtype {
            R_AARCH64_AUTH_TLSDESC_ADR_PAGE21 => 0xd53b_d040, // mrs x0,tpidr_el0
            R_AARCH64_AUTH_TLSDESC_LD64_LO12 => 0xcb00_03e0,  // neg x0,x0
            R_AARCH64_AUTH_TLSDESC_ADD_LO12 | R_AARCH64_AUTH_TLSDESC_CALL => 0xd503_201f,
            _ => unreachable!(),
        };
        word.copy_from_slice(&insn.to_le_bytes());
        return Ok(false);
    }
    if rtype == R_AARCH64_AUTH_TLSDESC_CALL {
        return Ok(false);
    }
    let kind = if tls {
        GotEntry::AuthTlsDesc
    } else {
        GotEntry::AuthAddr
    };
    let slot = site
        .layout
        .got_slot(site.obj, site.resolution, target, kind)?;
    apply::<BE>(
        dst,
        ApplyInput {
            offset: off,
            rtype,
            symbol: site.symbol,
            addend: site.addend,
            place: site.job.addr.wrapping_add(site.rela.r_offset) as i64,
            thread_pointer: site.layout.tp_addr as i64,
            shared: true,
            got_slot: Some(slot),
            got_addr: site.layout.got_addr,
        },
        err,
    )?;
    Ok(false)
}

/// Field encoding is independent of symbol binding and GOT interning.
pub fn apply<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput,
    err: &dyn Fn(&str) -> Error,
) -> Result<()> {
    let (off, rtype) = (input.offset, input.rtype);
    let word = dst
        .get_mut(
            off..off
                .checked_add(4)
                .ok_or_else(|| err("has out-of-bounds offset"))?,
        )
        .ok_or_else(|| err("has out-of-bounds offset"))?;
    if rtype == R_AARCH64_AUTH_TLSDESC_CALL {
        return Ok(());
    }
    let slot = input
        .got_slot
        .ok_or_else(|| err("authenticated relocation has no GOT slot"))?;
    let address = slot.wrapping_add_signed(input.addend);
    if (R_AARCH64_AUTH_MOVW_GOTOFF_G0..=R_AARCH64_AUTH_MOVW_GOTOFF_G3).contains(&rtype) {
        let value = address.wrapping_sub(input.got_addr) as i64;
        let index = rtype - R_AARCH64_AUTH_MOVW_GOTOFF_G0;
        let shift = (index / 2) * 16;
        let checked = index.is_multiple_of(2) && shift < 48;
        if checked && !(-(1i64 << (shift + 16))..(1i64 << (shift + 16))).contains(&value) {
            return Err(err("authenticated GOT offset out of range for MOVW"));
        }
        let mut insn = u32::from_le_bytes(word.try_into().unwrap());
        let immediate = if checked || index == 6 {
            insn = (insn & !(3 << 29)) | if value < 0 { 0 } else { 2 << 29 };
            if value < 0 { !value } else { value }
        } else {
            value
        };
        insn = bald_aarch64_encoding::patch_field(insn, 5, 16, (immediate >> shift) as u32);
        word.copy_from_slice(&insn.to_le_bytes());
        return Ok(());
    }
    let (plain, symbol) = match rtype {
        R_AARCH64_AUTH_GOT_LD_PREL19 => (bald_elf_types::R_AARCH64_GOT_LD_PREL19, input.symbol),
        R_AARCH64_AUTH_ADR_GOT_PAGE => (bald_elf_types::R_AARCH64_ADR_GOT_PAGE, input.symbol),
        R_AARCH64_AUTH_LD64_GOT_LO12_NC => {
            (bald_elf_types::R_AARCH64_LD64_GOT_LO12_NC, input.symbol)
        }
        R_AARCH64_AUTH_LD64_GOTPAGE_LO15 => {
            (bald_elf_types::R_AARCH64_LD64_GOTPAGE_LO15, input.symbol)
        }
        R_AARCH64_AUTH_GOT_ADD_LO12_NC => (bald_elf_types::R_AARCH64_ADD_ABS_LO12_NC, slot as i64),
        R_AARCH64_AUTH_GOT_ADR_PREL_LO21 => (bald_elf_types::R_AARCH64_ADR_PREL_LO21, slot as i64),
        R_AARCH64_AUTH_LD64_GOTOFF_LO15 => (
            bald_output_apply_aarch64_rare::R_AARCH64_LD64_GOTOFF_LO15,
            input.symbol,
        ),
        R_AARCH64_AUTH_TLSDESC_ADR_PAGE21 => {
            (bald_elf_types::R_AARCH64_TLSDESC_ADR_PAGE21, input.symbol)
        }
        R_AARCH64_AUTH_TLSDESC_LD64_LO12 => {
            (bald_elf_types::R_AARCH64_TLSDESC_LD64_LO12, input.symbol)
        }
        R_AARCH64_AUTH_TLSDESC_ADD_LO12 => {
            (bald_elf_types::R_AARCH64_TLSDESC_ADD_LO12, input.symbol)
        }
        _ => unreachable!("non-auth GOT relocation in cold auth dispatch"),
    };
    let input = ApplyInput {
        rtype: plain,
        symbol,
        shared: true,
        ..input
    };
    if rtype == R_AARCH64_AUTH_LD64_GOTOFF_LO15 {
        bald_output_apply_aarch64_rare::apply(dst, input, err)?;
    } else {
        ordinary_apply::<BE>(dst, input, err)?;
    }
    Ok(())
}
