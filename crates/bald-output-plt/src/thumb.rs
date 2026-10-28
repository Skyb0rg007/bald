//! Thumb-only PLT and IPLT entries for inputs without ARM ISA use.
use crate::{PltSymbols, put_reloc};
use bald_binary_write::write_u32_le;
use bald_elf_types::Arch;
use bald_layout_merge_types::OutputSection;

/// The 16-byte Thumb stub keeps the GOT address in ip for lazy binding.
pub fn write_entry(out: &mut [u8], offset: usize, address: u64, slot: u64) {
    let delta = slot.wrapping_sub(address + 12) as u32;
    for (at, opcode, value) in [
        (0, 0x0c00_f240, delta & 0xffff),
        (4, 0x0c00_f2c0, delta >> 16),
    ] {
        let word = bald_elf_arm::encode::write(bald_elf_arm::Field::ThumbMov, opcode, value);
        write_u32_le(out, offset + at, word);
    }
    out[offset + 8..offset + 16].copy_from_slice(&[0xfc, 0x44, 0xdc, 0xf8, 0x00, 0xf0, 0xfc, 0xe7]);
}

pub fn write(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    [plt, gp, rp]: [&OutputSection; 3],
    big: bool,
) -> anyhow::Result<()> {
    let start = plt.offset.get() as usize;
    out[start..start + 32].fill(0xd4);
    out[start..start + 12].copy_from_slice(&[
        0x00, 0xb5, 0xdf, 0xf8, 0x08, 0xe0, 0xfe, 0x44, 0x5e, 0xf8, 0x08, 0xff,
    ]);
    // ADD at +6 reads PC at +10; LR must end at GOTPLT before LDR +8.
    let delta = gp.addr.wrapping_sub(plt.addr + 10);
    bald_elf_byteorder::write(out, start + 12, 4, big, delta & 0xffff_ffff);
    let arch = if big { Arch::ArmBe } else { Arch::Arm };
    for (index, &global) in symbols.symbols.iter().enumerate() {
        let at = 32 + index as u64 * 16;
        let slot = gp.addr + (3 + index as u64) * 4;
        write_entry(out, start + at as usize, plt.addr + at, slot);
        bald_elf_byteorder::write(
            out,
            (gp.offset + (3 + index as u64) * 4).get() as usize,
            4,
            big,
            plt.addr | 1,
        );
        let mut at = (rp.offset + index as u64 * 8).get() as usize;
        put_reloc(
            out,
            arch,
            None,
            &mut at,
            symbols.jump_slot(arch, global, slot, 0),
        )?;
    }
    Ok(())
}
