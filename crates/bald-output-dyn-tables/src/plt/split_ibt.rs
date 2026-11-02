//! BFD-recognisable x86 IBT PLTs: bound stubs and lazy resolvers are separate.
use super::PltLayout;
use anyhow::Result;
use bald_binary_write::write_u32_le as write32;
use bald_elf_types::Arch;
use bald_layout_merge_types::OutputSection;
use bald_output_plt::{PltSymbols, put_reloc, write_word};

pub(super) fn write(
    out: &mut [u8],
    arch: Arch,
    [bound, lazy, got, rel]: [&OutputSection; 4],
    pic: bool,
    layout: PltLayout<'_>,
    dynamic_addr: u64,
) -> Result<()> {
    let wide = arch == Arch::X86_64;
    let word = arch.word_size();
    let endbr = [0xf3, 0x0f, 0x1e, if wide { 0xfa } else { 0xfb }];
    let symbols = PltSymbols { symbols: layout.symbols, dynsym_map: layout.dynsym_map };
    if !got.is_nobits() {
        write_word(out, arch, got.offset.get() as usize, dynamic_addr);
    }
    if !lazy.is_nobits() {
        let at = lazy.offset.get() as usize;
        out[at..at + 16].fill(0x90);
        out[at..at + 2].copy_from_slice(&[0xff, if wide || !pic { 0x35 } else { 0xb3 }]);
        out[at + 6..at + 8].copy_from_slice(&[0xff, if wide || !pic { 0x25 } else { 0xa3 }]);
        for (offset, slot, next) in [(2, 1, 6), (8, 2, 12)] {
            let address = got.addr + slot * word;
            let operand = if wide {
                address.wrapping_sub(lazy.addr + next)
            } else if pic {
                slot * word
            } else {
                address
            };
            write32(out, at + offset, operand as u32);
        }
    }
    let mut reloc = rel.offset.get() as usize;
    for (index, &global) in layout.symbols.iter().enumerate() {
        let index = index as u64;
        let resolver = lazy.addr + 16 + index * 16;
        let entry = bound.addr + index * 16;
        let slot = got.addr + (3 + index) * word;
        if !bound.is_nobits() {
            let at = (bound.offset + index * 16).get() as usize;
            out[at..at + 4].copy_from_slice(&endbr);
            out[at + 4..at + 6].copy_from_slice(&[0xff, if wide || !pic { 0x25 } else { 0xa3 }]);
            let operand = if wide {
                slot.wrapping_sub(entry + 10)
            } else if pic {
                (3 + index) * word
            } else {
                slot
            };
            write32(out, at + 6, operand as u32);
            out[at + 10..at + 16].copy_from_slice(&[0x66, 0x0f, 0x1f, 0x44, 0, 0]);
        }
        if !lazy.is_nobits() {
            let at = (lazy.offset + 16 + index * 16).get() as usize;
            out[at..at + 4].copy_from_slice(&endbr);
            out[at + 4] = 0x68;
            write32(out, at + 5, (index * if wide { 1 } else { 8 }) as u32);
            out[at + 9] = 0xe9;
            write32(out, at + 10, lazy.addr.wrapping_sub(resolver + 14) as u32);
            out[at + 14..at + 16].copy_from_slice(&[0x66, 0x90]);
        }
        if !got.is_nobits() {
            write_word(out, arch, (got.offset + (3 + index) * word).get() as usize, resolver);
        }
        if !rel.is_nobits() {
            let addend = if wide && layout.mark_plt { entry as i64 + 4 } else { 0 };
            put_reloc(out, arch, None, &mut reloc, symbols.jump_slot(arch, global, slot, addend))?;
        }
    }
    Ok(())
}
