use anyhow::Result;
use bald_elf::Arch;
use bald_elf_abi::Rela;
use bald_input_types::GlobalId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{DynsymMap, PltSections};
use bald_output_apply_util::{write32, write64};
use bald_output_plt::{
    PltSymbols, write_plt_aarch64, write_plt_arm, write_plt_i386, write_plt_loongarch,
    write_plt_m68k, write_plt_ppc32, write_plt_riscv64, write_plt_s390x, write_plt_sh4,
    write_plt_sparc64, write_word,
};

#[derive(Clone, Copy)]
pub struct PltLayout<'a> {
    pub sections: Option<PltSections>,
    pub dynamic_sec: OutputSectionId,
    pub symbols: &'a [GlobalId],
    pub dynsym_map: &'a DynsymMap,
    /// `.got`'s address: what SH-4's PIC stubs are relative to, and what
    /// ppc64's reach `.got.plt` from (the TOC pointer, `.got` + 0x8000).
    pub got_addr: u64,
}

pub fn write(
    out: &mut [u8],
    arch: Arch,
    outsecs: &[OutputSection],
    pic: bool,
    layout: PltLayout<'_>,
) -> Result<()> {
    let Some(sections) = layout.sections else {
        return Ok(());
    };
    let plt = &outsecs[sections.code.index()];
    let got_plt = &outsecs[sections.got.index()];
    let rela_plt = &outsecs[sections.relocations.index()];
    let symbols = PltSymbols {
        symbols: layout.symbols,
        dynsym_map: layout.dynsym_map,
    };
    match arch {
        Arch::Ppc64 => bald_output_plt_ppc64::write_plt(
            out,
            layout.symbols,
            layout.dynsym_map,
            bald_output_plt_ppc64::PltSections {
                plt,
                got_plt,
                rela_plt,
                header_size: sections.header_size,
                got_addr: layout.got_addr,
            },
        ),
        Arch::Ppc64V1 => bald_output_plt_ppc64::v1::write_plt(
            out,
            layout.symbols,
            layout.dynsym_map,
            bald_output_plt_ppc64::PltSections {
                plt,
                got_plt,
                rela_plt,
                header_size: sections.header_size,
                got_addr: layout.got_addr,
            },
        ),
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => {
            // riscv .got.plt[0]/[1] are loader-filled (resolver, link_map),
            // left zero here; entry slots begin at [2].
            write_plt_riscv64(out, arch, symbols, plt, got_plt, rela_plt)?;
        }
        Arch::LoongArch64 | Arch::LoongArch32 => {
            write_plt_loongarch(out, arch, symbols, plt, got_plt, rela_plt)?;
        }
        Arch::Aarch64 | Arch::Aarch64Be => {
            // .got.plt[0] = &.dynamic (loader convention); [1], [2] filled.
            write64(
                out,
                got_plt.offset as usize,
                outsecs[layout.dynamic_sec.index()].addr,
            );
            write_plt_aarch64(out, symbols, plt, got_plt, rela_plt);
        }
        Arch::X86 => {
            // .got.plt[0] = &.dynamic, as on x86-64; [1] and [2] are the
            // loader's.
            write_word(
                out,
                Arch::X86,
                got_plt.offset as usize,
                outsecs[layout.dynamic_sec.index()].addr,
            );
            write_plt_i386(
                out,
                symbols,
                plt,
                got_plt,
                rela_plt,
                outsecs,
                pic,
                sections.ibt,
            )?;
        }
        Arch::Ppc32 => write_plt_ppc32(
            out,
            symbols,
            plt,
            got_plt,
            rela_plt,
            outsecs[layout.dynamic_sec.index()].addr,
        )?,
        Arch::S390x => {
            // .got.plt[0] = &.dynamic, as mold and GNU ld write it.
            write64(
                out,
                got_plt.offset as usize,
                outsecs[layout.dynamic_sec.index()].addr,
            );
            write_plt_s390x(out, symbols, plt, got_plt, rela_plt);
        }
        // No `.got.plt`: `got_plt` is `.plt` itself.
        Arch::Sparc64 => write_plt_sparc64(out, symbols, plt, rela_plt),
        Arch::Sh4 | Arch::Sh4Be => {
            write_word(
                out,
                arch,
                got_plt.offset as usize,
                outsecs[layout.dynamic_sec.index()].addr,
            );
            let sections = [plt, got_plt, rela_plt];
            let big = arch.big_endian();
            write_plt_sh4(out, symbols, sections, layout.got_addr, pic, big)?;
        }
        Arch::M68k => {
            // .got.plt[0] = &.dynamic, as mold and GNU ld write it.
            write_word(
                out,
                Arch::M68k,
                got_plt.offset as usize,
                outsecs[layout.dynamic_sec.index()].addr,
            );
            write_plt_m68k(out, symbols, plt, got_plt, rela_plt)?;
        }
        Arch::Arm | Arch::ArmBe => {
            write_word(
                out,
                arch,
                got_plt.offset as usize,
                outsecs[layout.dynamic_sec.index()].addr,
            );
            let big = arch.big_endian();
            write_plt_arm(out, symbols, plt, got_plt, rela_plt, outsecs, big)?;
        }
        _ if sections.ibt => write_x86_64_ibt(
            out,
            symbols,
            plt,
            got_plt,
            rela_plt,
            outsecs[layout.dynamic_sec.index()].addr,
        ),
        _ => write_x86_64(
            out,
            symbols,
            plt,
            got_plt,
            rela_plt,
            outsecs[layout.dynamic_sec.index()].addr,
        ),
    }
    Ok(())
}

fn write_x86_64(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    got_plt: &OutputSection,
    rela_plt: &OutputSection,
    dynamic_addr: u64,
) {
    write64(out, got_plt.offset as usize, dynamic_addr);
    // PLT0: push .got.plt[1]; jmp *.got.plt[2]; pad
    let plt0 = plt.offset as usize;
    out[plt0] = 0xff;
    out[plt0 + 1] = 0x35;
    write32(
        out,
        plt0 + 2,
        (got_plt.addr as i64 + 8 - (plt.addr as i64 + 6)) as u32,
    );
    out[plt0 + 6] = 0xff;
    out[plt0 + 7] = 0x25;
    write32(
        out,
        plt0 + 8,
        (got_plt.addr as i64 + 16 - (plt.addr as i64 + 12)) as u32,
    );
    out[plt0 + 12..plt0 + 16].fill(0x90);
    for (index, &global_index) in symbols.symbols.iter().enumerate() {
        let entry_addr = plt.addr + (1 + index as u64) * 16;
        let slot_addr = got_plt.addr + (3 + index as u64) * 8;
        let entry_offset = (plt.offset + (1 + index as u64) * 16) as usize;
        // jmp *slot(%rip); push $i; jmp PLT0
        out[entry_offset] = 0xff;
        out[entry_offset + 1] = 0x25;
        write32(
            out,
            entry_offset + 2,
            (slot_addr as i64 - (entry_addr as i64 + 6)) as u32,
        );
        out[entry_offset + 6] = 0x68;
        write32(out, entry_offset + 7, index as u32);
        out[entry_offset + 11] = 0xe9;
        write32(
            out,
            entry_offset + 12,
            (plt.addr as i64 - (entry_addr as i64 + 16)) as u32,
        );
        // Lazy slot: points at the push, so first call resolves.
        write64(
            out,
            (got_plt.offset + (3 + index as u64) * 8) as usize,
            entry_addr + 6,
        );
        let relocation = Rela {
            r_offset: slot_addr,
            r_info: ((symbols.dynsym_map.index(global_index).get() as u64) << 32)
                | Arch::X86_64.r_jump_slot() as u64,
            r_addend: 0,
        };
        let offset = (rela_plt.offset + index as u64 * 24) as usize;
        out[offset..offset + 24].copy_from_slice(bytemuck::bytes_of(&relocation));
    }
}

/// The IBT PLT mold writes: every entry starts with `endbr64`, loads its
/// relocation index into %r11 and jumps through its slot, and a lazy slot
/// points at PLT0, which pushes %r11 and then the link map for the resolver.
/// Entries stay 16 bytes; PLT0 grows to 32.
fn write_x86_64_ibt(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    got_plt: &OutputSection,
    rela_plt: &OutputSection,
    dynamic_addr: u64,
) {
    const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
    write64(out, got_plt.offset as usize, dynamic_addr);
    let plt0 = plt.offset as usize;
    out[plt0..plt0 + 4].copy_from_slice(&ENDBR64);
    // push %r11; push .got.plt[1](%rip); jmp *.got.plt[2](%rip)
    out[plt0 + 4..plt0 + 8].copy_from_slice(&[0x41, 0x53, 0xff, 0x35]);
    write32(
        out,
        plt0 + 8,
        (got_plt.addr as i64 + 8 - (plt.addr as i64 + 12)) as u32,
    );
    out[plt0 + 12..plt0 + 14].copy_from_slice(&[0xff, 0x25]);
    write32(
        out,
        plt0 + 14,
        (got_plt.addr as i64 + 16 - (plt.addr as i64 + 18)) as u32,
    );
    out[plt0 + 18..plt0 + 32].fill(0xcc);
    for (index, &global_index) in symbols.symbols.iter().enumerate() {
        let entry_addr = plt.addr + 32 + index as u64 * 16;
        let slot_addr = got_plt.addr + (3 + index as u64) * 8;
        let entry = (plt.offset + 32 + index as u64 * 16) as usize;
        // endbr64; mov $index, %r11d; jmp *slot(%rip)
        out[entry..entry + 4].copy_from_slice(&ENDBR64);
        out[entry + 4..entry + 6].copy_from_slice(&[0x41, 0xbb]);
        write32(out, entry + 6, index as u32);
        out[entry + 10..entry + 12].copy_from_slice(&[0xff, 0x25]);
        write32(
            out,
            entry + 12,
            (slot_addr as i64 - (entry_addr as i64 + 16)) as u32,
        );
        write64(
            out,
            (got_plt.offset + (3 + index as u64) * 8) as usize,
            plt.addr,
        );
        let relocation = Rela {
            r_offset: slot_addr,
            r_info: ((symbols.dynsym_map.index(global_index).get() as u64) << 32)
                | Arch::X86_64.r_jump_slot() as u64,
            r_addend: 0,
        };
        let offset = (rela_plt.offset + index as u64 * 24) as usize;
        out[offset..offset + 24].copy_from_slice(bytemuck::bytes_of(&relocation));
    }
}
