//! Architecture-specific PLT and dynamic relocation emission.

use bald_binary_write::{write_u32_le as write32, write_u64_le as write64};
use bald_elf_abi::{Elf32RangeError, Rel32, Rela};
use bald_elf_arch_dynamic::{plt_entry_size, plt0_size, r_jump_slot};
use bald_elf_types::{Arch, R_386_PC32, R_386_TLS_DESC, SHF_ALLOC};
use bald_input_types::GlobalId;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::DynsymMap;

#[derive(Clone, Copy)]
pub struct PltSymbols<'a> {
    pub symbols: &'a [GlobalId],
    pub dynsym_map: &'a DynsymMap,
}

impl PltSymbols<'_> {
    /// The `JUMP_SLOT` record binding `global` at `r_offset`.
    pub fn jump_slot(&self, arch: Arch, global: GlobalId, r_offset: u64, r_addend: i64) -> Rela {
        Rela {
            r_offset,
            r_info: ((self.dynsym_map.index(global).get() as u64) << 32) | r_jump_slot(arch) as u64,
            r_addend,
        }
    }
}

/// Write the i386 PLT.
///
/// Two forms, because 32-bit x86 has no PC-relative addressing: an
/// executable's stubs name the GOT slot absolutely, while a shared library's
/// reach it through %ebx, which every PIC caller has already loaded with the
/// GOT base. Getting that wrong produces a library that jumps through a
/// pointer read from a fixed address that is not there at run time.
///
/// PLT0 pushes the loader's bookkeeping word and jumps to the resolver;
/// each entry jumps through its own slot, and — until the loader has filled
/// that slot — lands back in its own second instruction, which pushes the
/// relocation index and falls into PLT0.
pub fn write_plt_i386(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
    pic: bool,
    ibt: bool,
) -> Result<(), Elf32RangeError> {
    if ibt {
        write_plt_i386_ibt(out, symbols, plt, gp, pic);
    } else {
        write_plt_i386_classic(out, symbols, plt, gp, pic);
    }
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let slot_addr = gp.addr + (3 + i as u64) * 4;
        let r = symbols.jump_slot(Arch::X86, gidx, slot_addr, 0);
        let mut at = (rp.offset + i as u64 * 8).get() as usize;
        put_reloc(out, Arch::X86, None, &mut at, r)?;
    }
    Ok(())
}

fn write_plt_i386_classic(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    pic: bool,
) {
    let p0 = plt.offset.get() as usize;
    if pic {
        // ff b3 04 00 00 00   push 4(%ebx)
        // ff a3 08 00 00 00   jmp  *8(%ebx)
        out[p0..p0 + 2].copy_from_slice(&[0xff, 0xb3]);
        write32(out, p0 + 2, 4);
        out[p0 + 6..p0 + 8].copy_from_slice(&[0xff, 0xa3]);
        write32(out, p0 + 8, 8);
    } else {
        // ff 35 <got+4>       push .got.plt[1]
        // ff 25 <got+8>       jmp  *.got.plt[2]
        out[p0..p0 + 2].copy_from_slice(&[0xff, 0x35]);
        write32(out, p0 + 2, (gp.addr + 4) as u32);
        out[p0 + 6..p0 + 8].copy_from_slice(&[0xff, 0x25]);
        write32(out, p0 + 8, (gp.addr + 8) as u32);
    }
    out[p0 + 12..p0 + 16].fill(0x90);
    for i in 0..symbols.symbols.len() {
        let entry_addr = plt.addr + (1 + i as u64) * 16;
        let slot_off = (3 + i as u64) * 4;
        let slot_addr = gp.addr + slot_off;
        let e = (plt.offset + (1 + i as u64) * 16).get() as usize;
        if pic {
            // ff a3 <slot-GOT>    jmp *slot(%ebx)
            out[e..e + 2].copy_from_slice(&[0xff, 0xa3]);
            write32(out, e + 2, slot_off as u32);
        } else {
            // ff 25 <slot>        jmp *slot
            out[e..e + 2].copy_from_slice(&[0xff, 0x25]);
            write32(out, e + 2, slot_addr as u32);
        }
        // 68 <index>            push $reloc_index
        out[e + 6] = 0x68;
        // The index is a BYTE OFFSET into .rel.plt on i386, not an entry
        // number: the loader reads the relocation at that offset.
        write32(out, e + 7, (i as u64 * 8) as u32);
        // e9 <rel>              jmp PLT0
        out[e + 11] = 0xe9;
        write32(
            out,
            e + 12,
            (plt.addr as i64 - (entry_addr as i64 + 16)) as u32,
        );
        // The lazy slot points at the push, so the first call resolves.
        write_word(
            out,
            Arch::X86,
            (gp.offset + slot_off).get() as usize,
            entry_addr + 6,
        );
    }
}

/// IBT form: each 16-byte entry starts with `endbr32`, puts its .rel.plt
/// byte offset in %ecx and jumps through its slot; a lazy slot points at
/// PLT0, which pushes %ecx and the link map before entering the resolver.
fn write_plt_i386_ibt(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    pic: bool,
) {
    const ENDBR32: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfb];
    let p0 = plt.offset.get() as usize;
    out[p0..p0 + 4].copy_from_slice(&ENDBR32);
    out[p0 + 4] = 0x51; // push %ecx
    if pic {
        // 8d 8b 04 00 00 00   lea 4(%ebx), %ecx
        out[p0 + 5..p0 + 7].copy_from_slice(&[0x8d, 0x8b]);
        write32(out, p0 + 7, 4);
        // ff 31               push (%ecx)
        // ff 61 04            jmp *4(%ecx)
        out[p0 + 11..p0 + 16].copy_from_slice(&[0xff, 0x31, 0xff, 0x61, 0x04]);
    } else {
        // b9 <got+4>          mov $.got.plt+4, %ecx
        out[p0 + 5] = 0xb9;
        write32(out, p0 + 6, (gp.addr + 4) as u32);
        out[p0 + 10..p0 + 15].copy_from_slice(&[0xff, 0x31, 0xff, 0x61, 0x04]);
        out[p0 + 15] = 0xcc;
    }
    for i in 0..symbols.symbols.len() {
        let slot_off = (3 + i as u64) * 4;
        let slot_addr = gp.addr + slot_off;
        let e = (plt.offset + (1 + i as u64) * 16).get() as usize;
        out[e..e + 4].copy_from_slice(&ENDBR32);
        // b9 <reloc offset>    mov $reloc_offset, %ecx
        out[e + 4] = 0xb9;
        write32(out, e + 5, (i as u64 * 8) as u32);
        if pic {
            out[e + 9..e + 11].copy_from_slice(&[0xff, 0xa3]);
            write32(out, e + 11, slot_off as u32);
        } else {
            out[e + 9..e + 11].copy_from_slice(&[0xff, 0x25]);
            write32(out, e + 11, slot_addr as u32);
        }
        out[e + 15] = 0xcc;
        write_word(
            out,
            Arch::X86,
            (gp.offset + slot_off).get() as usize,
            plt.addr,
        );
    }
}

/// Write the aarch64 PLT: a 32-byte PLT0 resolver trampoline plus a 16-byte
/// stub per import, each loading its function's address from a .got.plt slot
/// and branching. The slots get JUMP_SLOT relocations; in lazy mode they
/// start pointing at PLT0 so the first call resolves through the loader.
///
/// A BTI image (`pads`) starts PLT0 and every entry with `bti c`: entries
/// `br x17` into PLT0, and an entry is an import's canonical address or a
/// veneer's target. `-z pac-plt` (`pac`) authenticates the loaded address
/// with `autia1716` before the branch. Either makes entries 24 bytes, laid
/// out as GNU ld and lld do.
pub fn write_plt_aarch64(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    [plt, gp, rp]: [&OutputSection; 3],
    pads: bool,
    pac: bool,
) {
    use bald_aarch64_encoding::{AUTIA1716, BTI_C, NOP};
    // ADRP immediate: page delta >>12, split immlo(30:29)/immhi(23:5).
    let adrp = |rd: u32, from: u64, to: u64| -> u32 {
        let v = ((to as i64 & !0xfff) - (from as i64 & !0xfff)) >> 12;
        bald_aarch64_encoding::patch_adr(0x9000_0000 | rd, v)
    };
    // LDR (unsigned imm, 64-bit): imm scaled by 8 at bits 21:10.
    let ldr = |rt: u32, rn: u32, off: u64| -> u32 {
        0xf940_0000 | rt | (rn << 5) | ((((off & 0xfff) >> 3) as u32) << 10)
    };
    // ADD (imm): 12-bit immediate at bits 21:10.
    let add = |rd: u32, rn: u32, off: u64| -> u32 {
        0x9100_0000 | rd | (rn << 5) | (((off & 0xfff) as u32) << 10)
    };

    fn put(out: &mut [u8], at: usize, words: &[u32]) {
        for (k, &word) in words.iter().enumerate() {
            write32(out, at + k * 4, word);
        }
    }
    // `bti c` leads PLT0 and each entry; what follows shifts by its slot.
    let lead = usize::from(pads);

    // PLT0 targets .got.plt[2] (the loader-filled resolver).
    let got2 = gp.addr + 2 * 8;
    let mut plt0 = [BTI_C, NOP, NOP, NOP, NOP, NOP, NOP, NOP];
    let stp_addr = plt.addr + 4 * lead as u64;
    plt0[lead..lead + 5].copy_from_slice(&[
        0xa9bf_7bf0, // stp x16, x30, [sp, #-16]!
        adrp(16, stp_addr + 4, got2),
        ldr(17, 16, got2),
        add(16, 16, got2),
        0xd61f_0220, // br x17
    ]);
    put(out, plt.offset.get() as usize, &plt0);

    let entry_size = if pads || pac { 24 } else { 16 };
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let entry_addr = plt.addr + 32 + i as u64 * entry_size;
        let slot_addr = gp.addr + (3 + i as u64) * 8;
        let e = (plt.offset + 32 + i as u64 * entry_size).get() as usize;
        let mut entry = [BTI_C, NOP, NOP, NOP, NOP, NOP];
        entry[lead..lead + 3].copy_from_slice(&[
            adrp(16, entry_addr + 4 * lead as u64, slot_addr),
            ldr(17, 16, slot_addr),
            add(16, 16, slot_addr),
        ]);
        let branch = lead + 3 + usize::from(pac);
        entry[lead + 3] = AUTIA1716; // replaced by the branch without PAC
        entry[branch] = 0xd61f_0220; // br x17
        put(out, e, &entry[..entry_size as usize / 4]);
        // Lazy slot: initially points at PLT0 so the first call resolves.
        write64(
            out,
            (gp.offset + (3 + i as u64) * 8).get() as usize,
            plt.addr,
        );
        let r = symbols.jump_slot(Arch::Aarch64, gidx, slot_addr, 0);
        let off = (rp.offset + i as u64 * 24).get() as usize;
        out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
    }
}

/// Write the RISC-V PLT: a 32-byte PLT0 resolver trampoline plus 16-byte
/// entries, matching ld.lld. Each entry loads its .got.plt slot (via an
/// auipc/ld pair, `lw` on RV32) and jumps; the slot starts pointing at PLT0
/// so the first call resolves lazily. .got.plt reserves two loader-filled
/// words ([0] resolver, [1] link_map); entry slots begin at [2].
pub fn write_plt_riscv64(
    out: &mut [u8],
    arch: Arch,
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
) -> Result<(), Elf32RangeError> {
    use bald_riscv_encoding::{patch_hi20 as hi20, patch_lo12_i as lo12};

    // The XLEN-dependent pieces, as in mold: the loads, and PLT0's scaling of
    // the entry offset (16 bytes per entry) down to a .got.plt byte offset.
    let rv32 = arch.is_32bit();
    let (ld_t3_t2, srli, ld_t0, ld_t3_t3) = if rv32 {
        (0x0003_ae03, 0x0023_5313, 0x0042_a283, 0x000e_2e03)
    } else {
        (0x0003_be03, 0x0013_5313, 0x0082_b283, 0x000e_3e03)
    };
    // PLT0: derive &.got.plt PC-relatively from the first instruction.
    let p0 = plt.offset.get() as usize;
    let v = gp.addr as i64 - plt.addr as i64;
    write32(out, p0, hi20(0x0000_0397, v)); // auipc t2, %pcrel_hi(.got.plt)
    write32(out, p0 + 4, 0x41c3_0333); // sub t1, t1, t3
    write32(out, p0 + 8, lo12(ld_t3_t2, v)); // ld t3, %pcrel_lo(.got.plt)(t2)
    write32(out, p0 + 12, 0xfd43_0313); // addi t1, t1, -44
    write32(out, p0 + 16, lo12(0x0003_8293, v)); // addi t0, t2, %pcrel_lo(.got.plt)
    write32(out, p0 + 20, srli); // srli t1, t1, 1 (2 on RV32)
    write32(out, p0 + 24, ld_t0); // ld t0, 8(t0) (lw t0, 4(t0) on RV32)
    write32(out, p0 + 28, 0x000e_0067); // jr t3

    write_lazy_entries(
        out,
        arch,
        symbols,
        [plt, gp, rp],
        |entry, entry_addr, slot_addr| {
            let v = slot_addr as i64 - entry_addr as i64;
            write32(entry, 0, hi20(0x0000_0e17, v)); // auipc t3, %pcrel_hi(slot)
            write32(entry, 4, lo12(ld_t3_t3, v)); // ld t3, %pcrel_lo(slot)(t3)
            write32(entry, 8, 0x000e_0367); // jalr t1, t3
            write32(entry, 12, 0x0000_0013); // nop
        },
    )
}

/// Write the SH-4 PLT, mold's (and GNU ld's) two forms. A 16-bit instruction
/// cannot hold an address, so each stub loads its operands from literal words
/// after its code. PLT0 loads `.got.plt`, then [2] (the resolver) and [1]
/// (the link map) from it; an entry loads its slot and jumps, with `r1`
/// holding its `.rela.plt` byte offset for the resolver. A PIC image names
/// `.got.plt` and each slot relative to its own literal pool, so a canonical
/// entry works with another module's `r12`, and its PLT0 takes 20 bytes
/// (`header_size`) to an executable's 16; an executable names them
/// absolutely. A lazy slot points at PLT0, and `.got.plt[0]` is `&_DYNAMIC`.
/// The code and its literals are in the target's order (`big`: sh4eb); the
/// slots and records are the table writers'.
pub fn write_plt_sh4(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    sections: [&OutputSection; 3],
    header_size: u64,
    pic: bool,
    big: bool,
) -> Result<(), Elf32RangeError> {
    let [plt, gp, rp] = sections;
    let insns = |out: &mut [u8], at: usize, code: &[u16]| {
        for (i, &insn) in code.iter().enumerate() {
            bald_elf_byteorder::write(out, at + i * 2, 2, big, insn.into());
        }
    };
    let write32 = |out: &mut [u8], at: usize, value: u32| {
        bald_elf_byteorder::write(out, at, 4, big, value.into());
    };
    let p0 = plt.offset.get() as usize;
    if pic {
        // mova 1f,r0; mov.l 1f,r2; add r0,r2; mov.l @(8,r2),r0;
        // mov.l @(4,r2),r2; jmp @r0; mov #0,r0; nop
        insns(
            out,
            p0,
            &[
                0xc703, 0xd203, 0x320c, 0x5022, 0x5221, 0x402b, 0xe000, 0x0009,
            ],
        );
        write32(out, p0 + 16, gp.addr.wrapping_sub(plt.addr + 16) as u32);
    } else {
        // mov.l 1f,r2; mov.l @(8,r2),r0; mov.l @(4,r2),r2; jmp @r0;
        // mov #0,r0; (illegal)
        insns(out, p0, &[0xd202, 0x5022, 0x5221, 0x402b, 0xe000, 0xfffd]);
        write32(out, p0 + 12, gp.addr as u32);
    }
    let entry = plt_entry_size(Arch::Sh4);
    let mut at = rp.offset.get() as usize;
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let slot_off = (3 + i as u64) * 4;
        let e = (plt.offset + header_size + i as u64 * entry).get() as usize;
        let base = if pic {
            // mova 1f,r0; mov.l 1f,r1; mov.l @(r0,r1),r0;
            // jmp @r0; mov.l 2f,r1 (delay slot); nop
            insns(out, e, &[0xc702, 0xd102, 0x001e, 0x402b, 0xd101, 0x0009]);
            plt.addr + header_size + i as u64 * entry + 12
        } else {
            insns(out, e, &[0xd002, 0x6002, 0xd102, 0x402b, 0x0009, 0x0009]);
            0
        };
        write32(out, e + 12, (gp.addr + slot_off).wrapping_sub(base) as u32);
        write32(
            out,
            e + 16,
            (i as u64 * Arch::Sh4.reloc_entry_size()) as u32,
        );
        write_word(
            out,
            Arch::Sh4,
            (gp.offset + slot_off).get() as usize,
            plt.addr,
        );
        let r = symbols.jump_slot(Arch::Sh4, gidx, gp.addr + slot_off, 0);
        at += bald_elf_abi::put_reloc32(&mut out[at..], &r, true)?;
    }
    Ok(())
}

/// Write the LoongArch PLT, the shape mold and GNU ld use: a 32-byte PLT0
/// and 16-byte `pcalau12i`/`ld`/`jirl`/`break` entries, loading words with
/// `ld.d` on LA64 and `ld.w` on LA32. Like riscv, .got.plt reserves two
/// loader-filled words ([0] `_dl_runtime_resolve`, [1] link map) and each
/// entry's slot starts out pointing at PLT0.
pub fn write_plt_loongarch(
    out: &mut [u8],
    arch: Arch,
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
) -> Result<(), Elf32RangeError> {
    use bald_elf_loongarch::{plt_entry, plt0};
    let la32 = arch.is_32bit();
    let p0 = plt.offset.get() as usize;
    for (k, word) in plt0(gp.addr, plt.addr, la32).iter().enumerate() {
        write32(out, p0 + k * 4, *word);
    }
    write_lazy_entries(
        out,
        arch,
        symbols,
        [plt, gp, rp],
        |entry, entry_addr, slot_addr| {
            for (k, w) in plt_entry(slot_addr, entry_addr, la32).iter().enumerate() {
                write32(entry, k * 4, *w);
            }
        },
    )
}

/// Write the ARM PLT: GNU ld's 20-byte PLT0 and 16-byte entries, each a
/// Thumb `bx pc; nop` stub in front of three ARM instructions that load the
/// entry's `.got.plt` slot into `pc`. The ARM code is the entry's address
/// (and an import's canonical one); Thumb code that has to branch rather
/// than `blx` — a `b.w` tail call — enters at the stub, 4 bytes earlier,
/// so no PLT call ever needs an interworking thunk. The ARM code leaves the
/// slot's address in `ip`, where the lazy resolver PLT0 enters looks for it.
/// `big`: armeb, whose BE8 code is little-endian all the same. `long`:
/// `--long-plt`'s entries, four ARM instructions that reach any slot.
#[allow(
    clippy::too_many_arguments,
    reason = "the PLT's sections, byte order and entry form are independent"
)]
pub fn write_plt_arm(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
    big: bool,
    long: bool,
) -> anyhow::Result<()> {
    let arch = if big { Arch::ArmBe } else { Arch::Arm };
    let stride = if long { 20 } else { 16 };
    let p0 = plt.offset.get() as usize;
    write32(out, p0, 0xe52d_e004); // push {lr}
    write32(out, p0 + 4, 0xe59f_e004); // ldr lr, [pc, #4]
    write32(out, p0 + 8, 0xe08f_e00e); // add lr, pc, lr
    write32(out, p0 + 12, 0xe5be_f008); // ldr pc, [lr, #8]!
    // PLT0's literal is data: big-endian in a BE8 image, whose code is not.
    let literal = gp.addr.wrapping_sub(plt.addr + 16);
    bald_elf_byteorder::write(out, p0 + 16, 4, big, literal & 0xffff_ffff);
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let e = p0 + 20 + i * stride as usize;
        let arm = plt.addr + 24 + i as u64 * stride;
        let slot = gp.addr + (3 + i as u64) * 4;
        // `pc` reads 8 ahead in ARM state; the three immediates split the
        // distance 8:8:12 bits, so the slot must lie within 256 MiB after
        // unless a fourth adds the top 4 bits (`--long-plt`).
        let off = slot.wrapping_sub(arm + 8) & 0xffff_ffff;
        let off = off as u32;
        write32(out, e, 0x46c0_4778); // bx pc; nop
        let mut at = e + 4;
        if long {
            write32(out, at, 0xe28f_c200 | (off >> 28)); // add ip, pc, #top
            write32(out, at + 4, 0xe28c_c600 | ((off >> 20) & 0xff)); // add ip, ip, #hi
            write32(out, at + 8, 0xe28c_ca00 | ((off >> 12) & 0xff)); // add ip, ip, #mid
            write32(out, at + 12, 0xe5bc_f000 | (off & 0xfff)); // ldr pc, [ip, #lo]!
        } else {
            let words = if off < 1 << 28 {
                [
                    0xe28f_c600 | (off >> 20),          // add ip, pc, #hi
                    0xe28c_ca00 | ((off >> 12) & 0xff), // add ip, ip, #mid
                    0xe5bc_f000 | (off & 0xfff),        // ldr pc, [ip, #lo]!
                ]
            } else if let Some(words) = arm_plt_split(off) {
                // Past the 8:8:12 split's reach another three-instruction
                // split may still reach the slot, as LLD's entries do.
                words
            } else {
                anyhow::bail!(
                    ".got.plt slot {slot:#x} is out of reach of the ARM PLT entry at {arm:#x} \
                     (link with --long-plt)"
                );
            };
            for word in words {
                write32(out, at, word);
                at += 4;
            }
        }
        // Lazy slot: PLT0 until the loader binds it.
        write32(
            out,
            (gp.offset + (3 + i as u64) * 4).get() as usize,
            plt.addr as u32,
        );
        let r = symbols.jump_slot(Arch::Arm, gidx, slot, 0);
        let mut at = (rp.offset + i as u64 * 8).get() as usize;
        put_reloc(out, arch, None, &mut at, r)?;
    }
    Ok(())
}

/// `add|sub ip, pc, #A; add|sub ip, ip, #B; ldr pc, [ip, #±L]!` reaching
/// `off` (modulo 2^32) when the fixed 8:8:12 split cannot. `A` and `B` are
/// ARM modified immediates (an 8-bit value shifted by an even amount) and
/// `L` fits 12 bits, so `ip` still ends at the slot, as PLT0 expects.
/// Only entries the short form cannot reach take this search.
#[cold]
fn arm_plt_split(off: u32) -> Option<[u32; 3]> {
    // (encoding bits of `#imm8 << shift`, value) for one shift.
    let imm = |value: u32, shift: u32| (((32 - shift) / 2 % 16) << 8 | value >> shift, value);
    for shift_a in (0..=24).step_by(2) {
        for byte in 0..256u32 {
            let (enc_a, a) = imm(byte << shift_a, shift_a);
            for (op_a, rest) in [
                (0xe28f_c000, off.wrapping_sub(a)),
                (0xe24f_c000, off.wrapping_add(a)),
            ] {
                for shift_b in (0..=24).step_by(2) {
                    for (op_b, target) in [(0xe28c_c000, rest), (0xe24c_c000, rest.wrapping_neg())]
                    {
                        let mask = 0xff << shift_b;
                        for b in [
                            target & mask,
                            (target & mask).wrapping_add(1 << shift_b) & mask,
                        ] {
                            let (enc_b, b) = imm(b, shift_b);
                            let signed_b = if op_b == 0xe28c_c000 {
                                b
                            } else {
                                b.wrapping_neg()
                            };
                            let l = rest.wrapping_sub(signed_b) as i32;
                            if l.unsigned_abs() <= 0xfff {
                                let ldr = if l >= 0 { 0xe5bc_f000 } else { 0xe53c_f000 };
                                return Some([op_a | enc_a, op_b | enc_b, ldr | l.unsigned_abs()]);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Write the s390x PLT: mold's 48-byte PLT0 and 16-byte entries. An entry
/// loads its `.got.plt` slot and branches with `basr %r0`, so a lazy slot
/// (PLT0, until the loader binds it) arrives there with the entry's address
/// in %r0 and PLT0's own in %r1: PLT0 turns their distance into the byte
/// offset of the entry's `.rela.plt` record (entries are 16 bytes, records
/// 24), and hands it and `.got.plt[1]` to the resolver in `.got.plt[2]`
/// through the stack slots glibc's `_dl_runtime_resolve` reads. The code is
/// written big-endian; the slots and records are the table swap's.
pub fn write_plt_s390x(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
) {
    // PC-relative `larl` immediates count halfwords.
    let halfwords = |from: u64, to: u64| (to.wrapping_sub(from) as i64 >> 1) as u32;
    const PLT0: [u8; 48] = [
        0xb9, 0x09, 0x00, 0x01, // sgr   %r0, %r1
        0xa7, 0x0b, 0xff, 0xc2, // aghi  %r0, -62
        0xeb, 0x10, 0x00, 0x01, 0x00, 0x0c, // srlg  %r1, %r0, 1
        0xb9, 0x08, 0x00, 0x01, // agr   %r0, %r1
        0xe3, 0x00, 0xf0, 0x38, 0x00, 0x24, // stg   %r0, 56(%r15)
        0xc0, 0x10, 0, 0, 0, 0, // larl  %r1, .got.plt
        0xd2, 0x07, 0xf0, 0x30, 0x10, 0x08, // mvc   48(8,%r15), 8(%r1)
        0xe3, 0x10, 0x10, 0x10, 0x00, 0x04, // lg    %r1, 16(%r1)
        0x07, 0xf1, // br    %r1
        0x00, 0x00, 0x00, 0x00,
    ];
    let p0 = plt.offset.get() as usize;
    out[p0..p0 + 48].copy_from_slice(&PLT0);
    out[p0 + 26..p0 + 30].copy_from_slice(&halfwords(plt.addr + 24, gp.addr).to_be_bytes());
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let entry_addr = plt.addr + 48 + i as u64 * 16;
        let slot_addr = gp.addr + (3 + i as u64) * 8;
        let e = (plt.offset + 48 + i as u64 * 16).get() as usize;
        out[e..e + 16].copy_from_slice(&[
            0xc0, 0x10, 0, 0, 0, 0, // larl  %r1, slot
            0xe3, 0x10, 0x10, 0x00, 0x00, 0x04, // lg    %r1, 0(%r1)
            0x0d, 0x01, // basr  %r0, %r1
            0x00, 0x00,
        ]);
        out[e + 2..e + 6].copy_from_slice(&halfwords(entry_addr, slot_addr).to_be_bytes());
        // Lazy slot: PLT0 until the loader binds it.
        write64(
            out,
            (gp.offset + (3 + i as u64) * 8).get() as usize,
            plt.addr,
        );
        let r = symbols.jump_slot(Arch::S390x, gidx, slot_addr, 0);
        let off = (rp.offset + i as u64 * 24).get() as usize;
        out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
    }
}

/// Write the SPARC PLT, as mold does.
///
/// The header is the loader's: it writes its lazy resolver into the first
/// four entries (`.PLT0`..`.PLT3`) at start-up, so the file leaves them zero.
/// There is no `.got.plt`: a small entry's `JMP_SLOT` names the entry
/// itself, and binding rewrites the entry's `nop`s into a jump. Past the
/// small entries' 1 MiB reach, a large entry jumps through a data word its
/// `JMP_SLOT` names instead, with minus its `call`'s address as the addend,
/// so the loader stores the target's distance from that `call`.
pub fn write_plt_sparc64(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    rp: &OutputSection,
) {
    use bald_elf_sparc64 as sparc;
    use bald_elf_sparc64_plt as sparc_plt;
    let count = symbols.symbols.len() as u64;
    let words = |out: &mut [u8], at: u64, words: &[u32]| {
        let at = (plt.offset + at).get() as usize;
        for (i, word) in words.iter().enumerate() {
            out[at + i * 4..at + i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
    };
    out[plt.offset.get() as usize..(plt.offset + sparc_plt::PLT_HEADER_SIZE).get() as usize]
        .fill(0);
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let index = i as u64;
        let entry = plt.addr + sparc_plt::plt_entry_offset(index);
        let (r_offset, r_addend) = if index < sparc_plt::NUM_SMALL_PLT {
            words(
                out,
                entry - plt.addr,
                &sparc::small_plt_entry(plt.addr, entry),
            );
            (entry, 0)
        } else {
            let data = sparc_plt::plt_data_offset(index, count);
            words(
                out,
                entry - plt.addr,
                &sparc::large_plt_entry(entry, plt.addr + data),
            );
            // Until the loader binds it, the word leads to `.PLT0`.
            let call = entry + 4;
            let at = (plt.offset + data).get() as usize;
            out[at..at + 8].copy_from_slice(&plt.addr.wrapping_sub(call).to_be_bytes());
            (plt.addr + data, call.wrapping_neg() as i64)
        };
        let r = symbols.jump_slot(Arch::Sparc64, gidx, r_offset, r_addend);
        let off = (rp.offset + index * 24).get() as usize;
        out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
    }
}

/// Write the m68k PLT: mold's 18-byte PLT0 and 14-byte entries, which reach
/// `.got.plt` PC-relatively (memory-indirect `jmp ([d32,%pc])`), so one form
/// serves executables and shared libraries. An entry puts its `.rela.plt`
/// byte offset in `%d0` and jumps through its slot; a lazy slot points at
/// PLT0, which pushes `%d0` and `.got.plt[1]` (the link map) for the
/// resolver in `.got.plt[2]`, the stack glibc's `_dl_runtime_resolve`
/// reads. The code is written big-endian; the slots and records are the
/// table swap's.
pub fn write_plt_m68k(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
) -> Result<(), Elf32RangeError> {
    let be32 = |out: &mut [u8], at: usize, v: u64| {
        out[at..at + 4].copy_from_slice(&(v as u32).to_be_bytes());
    };
    let p0 = plt.offset.get() as usize;
    out[p0..p0 + 18].copy_from_slice(&[
        0x2f, 0x00, // move.l %d0, -(%sp)
        0x2f, 0x3b, 0x01, 0x70, 0, 0, 0, 0, // move.l (.got.plt+4, %pc), -(%sp)
        0x4e, 0xfb, 0x01, 0x71, 0, 0, 0, 0, // jmp ([.got.plt+8, %pc])
    ]);
    // A `%pc` displacement counts from its instruction's extension word.
    be32(out, p0 + 6, gp.addr.wrapping_sub(plt.addr));
    be32(out, p0 + 14, gp.addr.wrapping_sub(plt.addr + 4));
    let entry = plt_entry_size(Arch::M68k);
    let mut at = rp.offset.get() as usize;
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let slot_off = (3 + i as u64) * 4;
        let entry_off = plt0_size(Arch::M68k) + i as u64 * entry;
        let e = (plt.offset + entry_off).get() as usize;
        out[e..e + 14].copy_from_slice(&[
            0x20, 0x3c, 0, 0, 0, 0, // move.l #reloc_offset, %d0
            0x4e, 0xfb, 0x01, 0x71, 0, 0, 0, 0, // jmp ([slot, %pc])
        ]);
        be32(out, e + 2, i as u64 * Arch::M68k.reloc_entry_size());
        be32(
            out,
            e + 10,
            (gp.addr + slot_off).wrapping_sub(plt.addr + entry_off + 8),
        );
        // Lazy slot: PLT0 until the loader binds it.
        write_word(
            out,
            Arch::M68k,
            (gp.offset + slot_off).get() as usize,
            plt.addr,
        );
        let r = symbols.jump_slot(Arch::M68k, gidx, gp.addr + slot_off, 0);
        at += bald_elf_abi::put_reloc32(&mut out[at..], &r, true)?;
    }
    Ok(())
}

/// Write the ppc32 PLT (mold's secure-PLT form): executable stubs that load
/// their `.got.plt` slot, and slots that lead to the header until bound.
/// `.got.plt` opens with `_DYNAMIC` and the loader's two words; `DT_PPC_GOT`
/// names it, and `DT_PLTGOT` names the first slot, for glibc to rebase.
pub fn write_plt_ppc32(
    out: &mut [u8],
    symbols: PltSymbols<'_>,
    plt: &OutputSection,
    gp: &OutputSection,
    rp: &OutputSection,
    dynamic_addr: u64,
) -> Result<(), Elf32RangeError> {
    use bald_elf_ppc32::{PLT_HEADER_SIZE, load_stub, plt_header};
    let p0 = plt.offset.get() as usize;
    out[p0..p0 + PLT_HEADER_SIZE as usize].copy_from_slice(&plt_header(plt.addr, gp.addr));
    write_word(out, Arch::Ppc32, gp.offset.get() as usize, dynamic_addr);
    write_lazy_entries(
        out,
        Arch::Ppc32,
        symbols,
        [plt, gp, rp],
        |entry, addr, slot| {
            entry.copy_from_slice(&load_stub(addr, slot));
        },
    )
}

/// Emit stubs whose GOT slots initially lead to PLT0, followed by their
/// JUMP_SLOT records. Only the instruction encoding differs by architecture.
fn write_lazy_entries(
    out: &mut [u8],
    arch: Arch,
    symbols: PltSymbols<'_>,
    sections: [&OutputSection; 3],
    mut encode: impl FnMut(&mut [u8], u64, u64),
) -> Result<(), Elf32RangeError> {
    let [plt, gp, rp] = sections;
    let reserved = arch.got_plt_reserved();
    let word = arch.word_size();
    let stride = plt_entry_size(arch);
    let mut at = rp.offset.get() as usize;
    for (i, &gidx) in symbols.symbols.iter().enumerate() {
        let entry = plt0_size(arch) + i as u64 * stride;
        let slot = (reserved + i as u64) * word;
        let e = (plt.offset + entry).get() as usize;
        encode(
            &mut out[e..e + stride as usize],
            plt.addr + entry,
            gp.addr + slot,
        );
        write_word(out, arch, (gp.offset + slot).get() as usize, plt.addr);
        let r = symbols.jump_slot(arch, gidx, gp.addr + slot, 0);
        put_reloc(out, arch, None, &mut at, r)?;
    }
    Ok(())
}

/// The file offset an allocated address lands at, for the one thing a REL
/// relocation cannot say: its addend.
///
/// i386's dynamic relocations have no addend field, so what a RELA would
/// have carried has to be in the bytes the loader will add to. Every such
/// target is an allocated, file-backed slot — a GOT entry, a pointer in
/// `.data` — so the address maps back to a place in the image.
fn addr_to_offset(outsecs: &[OutputSection], addr: u64) -> Option<usize> {
    outsecs
        .iter()
        .find(|o| {
            o.flags & SHF_ALLOC != 0 && !o.is_nobits() && addr >= o.addr && addr < o.addr + o.size
        })
        .map(|o| (o.offset + (addr - o.addr)).get() as usize)
}

/// i386's and ARM's REL addends, which go in the places themselves. Those
/// places are copied data or GOT slots that other writers fill at the same
/// time, so the addends are stored after them (`apply`), not beside them.
#[derive(Default)]
pub struct RelAddends(std::sync::Mutex<Vec<(usize, u32)>>);

impl RelAddends {
    /// Store the addends; run after every writer of section contents.
    pub fn apply(self, out: &mut [u8], arch: Arch) {
        let addends = self
            .0
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (at, addend) in addends {
            if at + 4 <= out.len() {
                bald_elf_byteorder::write(out, at, 4, arch.big_endian(), addend.into());
            }
        }
    }
}

/// Write one dynamic relocation at the target's width, and — for a REL
/// target — record the addend for its place in `addends`.
pub fn put_reloc(
    out: &mut [u8],
    arch: Arch,
    addends: Option<(&[OutputSection], &RelAddends)>,
    off: &mut usize,
    r: Rela,
) -> Result<(), Elf32RangeError> {
    if !arch.is_32bit() {
        out[*off..*off + 24].copy_from_slice(bytemuck::bytes_of(&r));
        *off += 24;
    } else if arch.uses_rela() {
        *off += bald_elf_abi::put_reloc32(&mut out[*off..], &r, true)?;
    } else {
        let rel = Rel32::try_from(&r)?;
        out[*off..*off + 8].copy_from_slice(bytemuck::bytes_of(&rel));
        *off += 8;
        // An i386 R_386_PC32 record's place holds its addend even when 0:
        // the loader adds S - P to it, and the apply wrote S + A - P.
        if (r.r_addend != 0 || arch == Arch::X86 && r.rtype() == R_386_PC32)
            && let Some((outsecs, addends)) = addends
            && let Some(at) = addr_to_offset(outsecs, r.r_offset)
        {
            // An i386 TLS descriptor's argument is its second word.
            let at = at + 4 * usize::from(arch == Arch::X86 && r.rtype() == R_386_TLS_DESC);
            addends
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((at, r.r_addend as u32));
        }
    }
    Ok(())
}

/// A pointer-sized store: what a GOT slot or a `.got.plt` reserved entry
/// holds.
pub fn write_word(out: &mut [u8], arch: Arch, off: usize, v: u64) {
    let w = arch.word_size() as usize;
    out[off..off + w].copy_from_slice(&v.to_le_bytes()[..w]);
}

#[cfg(test)]
mod tests {
    use super::arm_plt_split;

    /// The offset `add|sub ip, pc; add|sub ip, ip; ldr pc, [ip, #±L]!` adds.
    fn reach(words: [u32; 3]) -> u32 {
        let imm = |w: u32| (w & 0xff).rotate_right(2 * ((w >> 8) & 0xf));
        let signed = |w: u32, add: u32| {
            if w & 0xfff0_0000 == add {
                imm(w)
            } else {
                imm(w).wrapping_neg()
            }
        };
        // add and sub differ only in the opcode bits 22 and 23.
        assert_eq!(words[0] & 0xff3f_f000, 0xe20f_c000);
        assert_eq!(words[1] & 0xff3f_f000, 0xe20c_c000);
        assert_eq!(words[2] & 0xff7f_f000, 0xe53c_f000);
        let l = words[2] & 0xfff;
        let l = if words[2] & (1 << 23) != 0 {
            l
        } else {
            l.wrapping_neg()
        };
        signed(words[0], 0xe280_0000)
            .wrapping_add(signed(words[1], 0xe280_0000))
            .wrapping_add(l)
    }

    #[test]
    fn far_slots_get_an_exact_split() {
        // arm-plt-reloc.s: the PLT entry at 0x2018, its slot at 0x1111110c.
        for off in [
            0x1110_f0ec,
            0x1000_0000,
            0x8000_0004,
            0xffff_fff0,
            0x4100_0f00,
        ] {
            let words = arm_plt_split(off).unwrap_or_else(|| panic!("no split for {off:#x}"));
            assert_eq!(reach(words), off, "{off:#x}: {words:08x?}");
        }
    }

    #[test]
    fn offsets_three_immediates_cannot_hold_are_refused() {
        // Set bits spread over the whole word leave no 8:8:12-wide cover.
        assert_eq!(arm_plt_split(0x5555_5555), None);
    }
}
