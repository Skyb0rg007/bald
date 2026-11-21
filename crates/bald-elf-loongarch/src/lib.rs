//! LoongArch ELF definitions: relocation numbers, header flags, and the
//! instruction fields the relocation, relaxation and PLT writers patch.
//!
//! Every LoongArch instruction is four bytes, little-endian, with its
//! immediates in a handful of fixed positions, so a relocation is "compute a
//! value, then drop some of its bits into one of five field shapes". The
//! shapes are named here after the psABI's operand encodings (`k12`, `j20`
//! ...), and the arithmetic that splits a PC-relative address across a
//! `pcalau12i` and its low part lives beside them.
//! <https://github.com/loongson/la-abi-specs/blob/release/laelf.adoc>
#![no_std]
#![forbid(unsafe_code)]

// ELF header flags: the base ABI (float-register use) in the low three bits
// and the object-file ABI version above them.
pub const EF_LOONGARCH_ABI_MODIFIER_MASK: u32 = 0x7;
pub const EF_LOONGARCH_OBJABI_V1: u32 = 0x40;
pub const EF_LOONGARCH_OBJABI_MASK: u32 = 0xc0;

pub const R_LARCH_NONE: u32 = 0;
pub const R_LARCH_32: u32 = 1;
pub const R_LARCH_64: u32 = 2;
pub const R_LARCH_RELATIVE: u32 = 3;
pub const R_LARCH_COPY: u32 = 4;
pub const R_LARCH_JUMP_SLOT: u32 = 5;
pub(crate) const R_LARCH_TLS_DTPMOD32: u32 = 6;
pub(crate) const R_LARCH_TLS_DTPMOD64: u32 = 7;
pub const R_LARCH_TLS_DTPREL32: u32 = 8;
pub const R_LARCH_TLS_DTPREL64: u32 = 9;
pub(crate) const R_LARCH_TLS_TPREL32: u32 = 10;
pub(crate) const R_LARCH_TLS_TPREL64: u32 = 11;
pub const R_LARCH_IRELATIVE: u32 = 12;
pub(crate) const R_LARCH_TLS_DESC32: u32 = 13;
pub(crate) const R_LARCH_TLS_DESC64: u32 = 14;
pub const R_LARCH_MARK_LA: u32 = 20;
pub const R_LARCH_MARK_PCREL: u32 = 21;
/// First and last of the old stack-machine relocations (`R_LARCH_SOP_*`),
/// which binutils stopped emitting in 2.40. Mold does not accept them.
pub const R_LARCH_SOP_PUSH_PCREL: u32 = 22;
pub const R_LARCH_SOP_POP_32_U: u32 = 46;
pub const R_LARCH_ADD8: u32 = 47;
pub const R_LARCH_ADD16: u32 = 48;
pub(crate) const R_LARCH_ADD24: u32 = 49;
pub const R_LARCH_ADD32: u32 = 50;
pub const R_LARCH_ADD64: u32 = 51;
pub const R_LARCH_SUB8: u32 = 52;
pub const R_LARCH_SUB16: u32 = 53;
pub(crate) const R_LARCH_SUB24: u32 = 54;
pub const R_LARCH_SUB32: u32 = 55;
pub const R_LARCH_SUB64: u32 = 56;
pub(crate) const R_LARCH_GNU_VTINHERIT: u32 = 57;
pub(crate) const R_LARCH_GNU_VTENTRY: u32 = 58;
pub const R_LARCH_B16: u32 = 64;
pub const R_LARCH_B21: u32 = 65;
pub const R_LARCH_B26: u32 = 66;
pub const R_LARCH_ABS_HI20: u32 = 67;
pub const R_LARCH_ABS_LO12: u32 = 68;
pub const R_LARCH_ABS64_LO20: u32 = 69;
pub const R_LARCH_ABS64_HI12: u32 = 70;
pub const R_LARCH_PCALA_HI20: u32 = 71;
pub const R_LARCH_PCALA_LO12: u32 = 72;
pub const R_LARCH_PCALA64_LO20: u32 = 73;
pub const R_LARCH_PCALA64_HI12: u32 = 74;
pub const R_LARCH_GOT_PC_HI20: u32 = 75;
pub const R_LARCH_GOT_PC_LO12: u32 = 76;
pub const R_LARCH_GOT64_PC_LO20: u32 = 77;
pub const R_LARCH_GOT64_PC_HI12: u32 = 78;
pub const R_LARCH_GOT_HI20: u32 = 79;
pub const R_LARCH_GOT_LO12: u32 = 80;
pub const R_LARCH_GOT64_LO20: u32 = 81;
pub const R_LARCH_GOT64_HI12: u32 = 82;
pub const R_LARCH_TLS_LE_HI20: u32 = 83;
pub const R_LARCH_TLS_LE_LO12: u32 = 84;
pub const R_LARCH_TLS_LE64_LO20: u32 = 85;
pub const R_LARCH_TLS_LE64_HI12: u32 = 86;
pub const R_LARCH_TLS_IE_PC_HI20: u32 = 87;
pub const R_LARCH_TLS_IE_PC_LO12: u32 = 88;
pub const R_LARCH_TLS_IE64_PC_LO20: u32 = 89;
pub const R_LARCH_TLS_IE64_PC_HI12: u32 = 90;
pub const R_LARCH_TLS_IE_HI20: u32 = 91;
pub const R_LARCH_TLS_IE_LO12: u32 = 92;
pub const R_LARCH_TLS_IE64_LO20: u32 = 93;
pub const R_LARCH_TLS_IE64_HI12: u32 = 94;
pub const R_LARCH_TLS_LD_PC_HI20: u32 = 95;
pub const R_LARCH_TLS_LD_HI20: u32 = 96;
pub const R_LARCH_TLS_GD_PC_HI20: u32 = 97;
pub const R_LARCH_TLS_GD_HI20: u32 = 98;
pub const R_LARCH_32_PCREL: u32 = 99;
pub const R_LARCH_RELAX: u32 = 100;
pub(crate) const R_LARCH_DELETE: u32 = 101;
pub const R_LARCH_ALIGN: u32 = 102;
pub const R_LARCH_PCREL20_S2: u32 = 103;
pub(crate) const R_LARCH_CFA: u32 = 104;
pub const R_LARCH_ADD6: u32 = 105;
pub const R_LARCH_SUB6: u32 = 106;
pub const R_LARCH_ADD_ULEB128: u32 = 107;
pub const R_LARCH_SUB_ULEB128: u32 = 108;
pub const R_LARCH_64_PCREL: u32 = 109;
pub const R_LARCH_CALL36: u32 = 110;
pub const R_LARCH_TLS_DESC_PC_HI20: u32 = 111;
pub const R_LARCH_TLS_DESC_PC_LO12: u32 = 112;
pub const R_LARCH_TLS_DESC64_PC_LO20: u32 = 113;
pub const R_LARCH_TLS_DESC64_PC_HI12: u32 = 114;
pub(crate) const R_LARCH_TLS_DESC_HI20: u32 = 115;
pub(crate) const R_LARCH_TLS_DESC_LO12: u32 = 116;
pub(crate) const R_LARCH_TLS_DESC64_LO20: u32 = 117;
pub(crate) const R_LARCH_TLS_DESC64_HI12: u32 = 118;
pub const R_LARCH_TLS_DESC_LD: u32 = 119;
pub const R_LARCH_TLS_DESC_CALL: u32 = 120;
pub const R_LARCH_TLS_LE_HI20_R: u32 = 121;
pub const R_LARCH_TLS_LE_ADD_R: u32 = 122;
pub const R_LARCH_TLS_LE_LO12_R: u32 = 123;
pub const R_LARCH_TLS_LD_PCREL20_S2: u32 = 124;
pub const R_LARCH_TLS_GD_PCREL20_S2: u32 = 125;
pub const R_LARCH_TLS_DESC_PCREL20_S2: u32 = 126;

pub const R_LARCH_CALL30: u32 = 127;
pub const R_LARCH_PCADD_HI20: u32 = 128;
pub const R_LARCH_PCADD_LO12: u32 = 129;
pub const R_LARCH_GOT_PCADD_HI20: u32 = 130;
pub const R_LARCH_GOT_PCADD_LO12: u32 = 131;
pub const R_LARCH_TLS_IE_PCADD_HI20: u32 = 132;
pub const R_LARCH_TLS_IE_PCADD_LO12: u32 = 133;
pub const R_LARCH_TLS_LD_PCADD_HI20: u32 = 134;
pub const R_LARCH_TLS_LD_PCADD_LO12: u32 = 135;
pub const R_LARCH_TLS_GD_PCADD_HI20: u32 = 136;
pub const R_LARCH_TLS_GD_PCADD_LO12: u32 = 137;
pub const R_LARCH_TLS_DESC_PCADD_HI20: u32 = 138;
pub const R_LARCH_TLS_DESC_PCADD_LO12: u32 = 139;

// The dynamic relocations whose number depends on the ELF class.
pub const fn r_word(elf32: bool) -> u32 {
    if elf32 { R_LARCH_32 } else { R_LARCH_64 }
}
pub const fn r_tpoff(elf32: bool) -> u32 {
    if elf32 { R_LARCH_TLS_TPREL32 } else { R_LARCH_TLS_TPREL64 }
}
pub const fn r_tlsdesc(elf32: bool) -> u32 {
    if elf32 { R_LARCH_TLS_DESC32 } else { R_LARCH_TLS_DESC64 }
}
pub const fn r_dtpmod(elf32: bool) -> u32 {
    if elf32 { R_LARCH_TLS_DTPMOD32 } else { R_LARCH_TLS_DTPMOD64 }
}
pub const fn r_dtpoff(elf32: bool) -> u32 {
    if elf32 { R_LARCH_TLS_DTPREL32 } else { R_LARCH_TLS_DTPREL64 }
}

/// A LoongArch relocation's psABI name, for diagnostics.
pub fn rtype_name(rtype: u32) -> &'static str {
    match rtype {
        R_LARCH_NONE => "R_LARCH_NONE",
        R_LARCH_32 => "R_LARCH_32",
        R_LARCH_64 => "R_LARCH_64",
        R_LARCH_RELATIVE => "R_LARCH_RELATIVE",
        R_LARCH_COPY => "R_LARCH_COPY",
        R_LARCH_JUMP_SLOT => "R_LARCH_JUMP_SLOT",
        R_LARCH_TLS_DTPMOD32 => "R_LARCH_TLS_DTPMOD32",
        R_LARCH_TLS_DTPMOD64 => "R_LARCH_TLS_DTPMOD64",
        R_LARCH_TLS_DTPREL32 => "R_LARCH_TLS_DTPREL32",
        R_LARCH_TLS_DTPREL64 => "R_LARCH_TLS_DTPREL64",
        R_LARCH_TLS_TPREL32 => "R_LARCH_TLS_TPREL32",
        R_LARCH_TLS_TPREL64 => "R_LARCH_TLS_TPREL64",
        R_LARCH_IRELATIVE => "R_LARCH_IRELATIVE",
        R_LARCH_TLS_DESC32 => "R_LARCH_TLS_DESC32",
        R_LARCH_TLS_DESC64 => "R_LARCH_TLS_DESC64",
        R_LARCH_MARK_LA => "R_LARCH_MARK_LA",
        R_LARCH_MARK_PCREL => "R_LARCH_MARK_PCREL",
        R_LARCH_SOP_PUSH_PCREL..=R_LARCH_SOP_POP_32_U => "R_LARCH_SOP_* (stack-based)",
        R_LARCH_ADD8 => "R_LARCH_ADD8",
        R_LARCH_ADD16 => "R_LARCH_ADD16",
        R_LARCH_ADD24 => "R_LARCH_ADD24",
        R_LARCH_ADD32 => "R_LARCH_ADD32",
        R_LARCH_ADD64 => "R_LARCH_ADD64",
        R_LARCH_SUB8 => "R_LARCH_SUB8",
        R_LARCH_SUB16 => "R_LARCH_SUB16",
        R_LARCH_SUB24 => "R_LARCH_SUB24",
        R_LARCH_SUB32 => "R_LARCH_SUB32",
        R_LARCH_SUB64 => "R_LARCH_SUB64",
        R_LARCH_GNU_VTINHERIT => "R_LARCH_GNU_VTINHERIT",
        R_LARCH_GNU_VTENTRY => "R_LARCH_GNU_VTENTRY",
        R_LARCH_B16 => "R_LARCH_B16",
        R_LARCH_B21 => "R_LARCH_B21",
        R_LARCH_B26 => "R_LARCH_B26",
        R_LARCH_ABS_HI20 => "R_LARCH_ABS_HI20",
        R_LARCH_ABS_LO12 => "R_LARCH_ABS_LO12",
        R_LARCH_ABS64_LO20 => "R_LARCH_ABS64_LO20",
        R_LARCH_ABS64_HI12 => "R_LARCH_ABS64_HI12",
        R_LARCH_PCALA_HI20 => "R_LARCH_PCALA_HI20",
        R_LARCH_PCALA_LO12 => "R_LARCH_PCALA_LO12",
        R_LARCH_PCALA64_LO20 => "R_LARCH_PCALA64_LO20",
        R_LARCH_PCALA64_HI12 => "R_LARCH_PCALA64_HI12",
        R_LARCH_GOT_PC_HI20 => "R_LARCH_GOT_PC_HI20",
        R_LARCH_GOT_PC_LO12 => "R_LARCH_GOT_PC_LO12",
        R_LARCH_GOT64_PC_LO20 => "R_LARCH_GOT64_PC_LO20",
        R_LARCH_GOT64_PC_HI12 => "R_LARCH_GOT64_PC_HI12",
        R_LARCH_GOT_HI20 => "R_LARCH_GOT_HI20",
        R_LARCH_GOT_LO12 => "R_LARCH_GOT_LO12",
        R_LARCH_GOT64_LO20 => "R_LARCH_GOT64_LO20",
        R_LARCH_GOT64_HI12 => "R_LARCH_GOT64_HI12",
        R_LARCH_TLS_LE_HI20 => "R_LARCH_TLS_LE_HI20",
        R_LARCH_TLS_LE_LO12 => "R_LARCH_TLS_LE_LO12",
        R_LARCH_TLS_LE64_LO20 => "R_LARCH_TLS_LE64_LO20",
        R_LARCH_TLS_LE64_HI12 => "R_LARCH_TLS_LE64_HI12",
        R_LARCH_TLS_IE_PC_HI20 => "R_LARCH_TLS_IE_PC_HI20",
        R_LARCH_TLS_IE_PC_LO12 => "R_LARCH_TLS_IE_PC_LO12",
        R_LARCH_TLS_IE64_PC_LO20 => "R_LARCH_TLS_IE64_PC_LO20",
        R_LARCH_TLS_IE64_PC_HI12 => "R_LARCH_TLS_IE64_PC_HI12",
        R_LARCH_TLS_IE_HI20 => "R_LARCH_TLS_IE_HI20",
        R_LARCH_TLS_IE_LO12 => "R_LARCH_TLS_IE_LO12",
        R_LARCH_TLS_IE64_LO20 => "R_LARCH_TLS_IE64_LO20",
        R_LARCH_TLS_IE64_HI12 => "R_LARCH_TLS_IE64_HI12",
        R_LARCH_TLS_LD_PC_HI20 => "R_LARCH_TLS_LD_PC_HI20",
        R_LARCH_TLS_LD_HI20 => "R_LARCH_TLS_LD_HI20",
        R_LARCH_TLS_GD_PC_HI20 => "R_LARCH_TLS_GD_PC_HI20",
        R_LARCH_TLS_GD_HI20 => "R_LARCH_TLS_GD_HI20",
        R_LARCH_32_PCREL => "R_LARCH_32_PCREL",
        R_LARCH_RELAX => "R_LARCH_RELAX",
        R_LARCH_DELETE => "R_LARCH_DELETE",
        R_LARCH_ALIGN => "R_LARCH_ALIGN",
        R_LARCH_PCREL20_S2 => "R_LARCH_PCREL20_S2",
        R_LARCH_CFA => "R_LARCH_CFA",
        R_LARCH_ADD6 => "R_LARCH_ADD6",
        R_LARCH_SUB6 => "R_LARCH_SUB6",
        R_LARCH_ADD_ULEB128 => "R_LARCH_ADD_ULEB128",
        R_LARCH_SUB_ULEB128 => "R_LARCH_SUB_ULEB128",
        R_LARCH_64_PCREL => "R_LARCH_64_PCREL",
        R_LARCH_CALL30 => "R_LARCH_CALL30",
        R_LARCH_CALL36 => "R_LARCH_CALL36",
        R_LARCH_TLS_DESC_PC_HI20 => "R_LARCH_TLS_DESC_PC_HI20",
        R_LARCH_TLS_DESC_PC_LO12 => "R_LARCH_TLS_DESC_PC_LO12",
        R_LARCH_TLS_DESC64_PC_LO20 => "R_LARCH_TLS_DESC64_PC_LO20",
        R_LARCH_TLS_DESC64_PC_HI12 => "R_LARCH_TLS_DESC64_PC_HI12",
        R_LARCH_TLS_DESC_HI20 => "R_LARCH_TLS_DESC_HI20",
        R_LARCH_TLS_DESC_LO12 => "R_LARCH_TLS_DESC_LO12",
        R_LARCH_TLS_DESC64_LO20 => "R_LARCH_TLS_DESC64_LO20",
        R_LARCH_TLS_DESC64_HI12 => "R_LARCH_TLS_DESC64_HI12",
        R_LARCH_TLS_DESC_LD => "R_LARCH_TLS_DESC_LD",
        R_LARCH_TLS_DESC_CALL => "R_LARCH_TLS_DESC_CALL",
        R_LARCH_TLS_LE_HI20_R => "R_LARCH_TLS_LE_HI20_R",
        R_LARCH_TLS_LE_ADD_R => "R_LARCH_TLS_LE_ADD_R",
        R_LARCH_TLS_LE_LO12_R => "R_LARCH_TLS_LE_LO12_R",
        R_LARCH_TLS_LD_PCREL20_S2 => "R_LARCH_TLS_LD_PCREL20_S2",
        R_LARCH_TLS_GD_PCREL20_S2 => "R_LARCH_TLS_GD_PCREL20_S2",
        R_LARCH_TLS_DESC_PCREL20_S2 => "R_LARCH_TLS_DESC_PCREL20_S2",
        R_LARCH_PCADD_HI20 => "R_LARCH_PCADD_HI20",
        R_LARCH_PCADD_LO12 => "R_LARCH_PCADD_LO12",
        R_LARCH_GOT_PCADD_HI20 => "R_LARCH_GOT_PCADD_HI20",
        R_LARCH_GOT_PCADD_LO12 => "R_LARCH_GOT_PCADD_LO12",
        R_LARCH_TLS_IE_PCADD_HI20 => "R_LARCH_TLS_IE_PCADD_HI20",
        R_LARCH_TLS_IE_PCADD_LO12 => "R_LARCH_TLS_IE_PCADD_LO12",
        R_LARCH_TLS_LD_PCADD_HI20 => "R_LARCH_TLS_LD_PCADD_HI20",
        R_LARCH_TLS_LD_PCADD_LO12 => "R_LARCH_TLS_LD_PCADD_LO12",
        R_LARCH_TLS_GD_PCADD_HI20 => "R_LARCH_TLS_GD_PCADD_HI20",
        R_LARCH_TLS_GD_PCADD_LO12 => "R_LARCH_TLS_GD_PCADD_LO12",
        R_LARCH_TLS_DESC_PCADD_HI20 => "R_LARCH_TLS_DESC_PCADD_HI20",
        R_LARCH_TLS_DESC_PCADD_LO12 => "R_LARCH_TLS_DESC_PCADD_LO12",
        _ => "an unknown LoongArch relocation",
    }
}

/// Merge the inputs' header flags the way GNU ld does: every object must use
/// the same base ABI (soft, single or double float — mixing them passes
/// floating-point arguments in different registers), and the output claims
/// the newest object-file ABI version any input uses. An input with no base
/// ABI recorded (a data-only object from some tools) constrains nothing.
pub fn merge_eflags(flags: impl IntoIterator<Item = u32>) -> Result<u32, &'static str> {
    let mut abi = 0;
    let mut objabi = 0;
    for f in flags {
        let this = f & EF_LOONGARCH_ABI_MODIFIER_MASK;
        if this != 0 {
            if abi != 0 && abi != this {
                return Err("cannot link LoongArch objects with different floating-point ABIs");
            }
            abi = this;
        }
        if f & !(EF_LOONGARCH_ABI_MODIFIER_MASK | EF_LOONGARCH_OBJABI_MASK) != 0 {
            return Err("unknown LoongArch ELF header flags");
        }
        objabi = objabi.max(f & EF_LOONGARCH_OBJABI_MASK);
    }
    if objabi > EF_LOONGARCH_OBJABI_V1 {
        return Err("unsupported LoongArch object-file ABI version");
    }
    Ok(abi | objabi)
}

/// The 4 KiB page an address lies in: what `pcalau12i` materializes.
#[inline(always)]
pub(crate) const fn page(value: u64) -> u64 {
    value & !0xfff
}

/// `%pc_hi20`: the page delta a `pcalau12i` at `pc` must add so that a
/// sign-extended low 12 bits added afterwards lands on `value`. Unlike RISC-V's
/// `auipc`, `pcalau12i` clears bits 11:0, so the carry is taken on the target
/// page rather than on the displacement.
#[inline(always)]
pub const fn hi20(value: u64, pc: u64) -> u32 {
    ((page(value.wrapping_add(0x800)).wrapping_sub(page(pc)) >> 12) & 0xf_ffff) as u32
}

/// The full 64-bit page delta the large-code-model sequence
/// (`pcalau12i`, `addi.d`, `lu32i.d`, `lu52i.d`) builds, per the psABI.
/// `pc` is the address of that sequence's `pcalau12i`, compensating the
/// sign extensions of the low 12 and 32 bits.
#[inline(always)]
pub(crate) const fn higher(value: u64, pc: u64) -> u64 {
    let adjust = if value & 0x800 != 0 { 0x1000u64.wrapping_sub(0x1_0000_0000) } else { 0 };
    page(value.wrapping_add(0x8000_0000).wrapping_add(adjust)).wrapping_sub(page(pc))
}

/// Bits 51:32 of `higher`, for `lu32i.d`.
#[inline(always)]
pub const fn higher20(value: u64, pc: u64) -> u32 {
    ((higher(value, pc) >> 32) & 0xf_ffff) as u32
}

/// Bits 63:52 of `higher`, for `lu52i.d`.
#[inline(always)]
pub const fn highest12(value: u64, pc: u64) -> u32 {
    (higher(value, pc) >> 52) as u32
}

/// Destination register (bits 4:0).
#[inline(always)]
pub const fn rd(insn: u32) -> u32 {
    insn & 0x1f
}

/// First source register (bits 9:5).
#[inline(always)]
pub const fn rj(insn: u32) -> u32 {
    (insn >> 5) & 0x1f
}

/// Replace the first source register.
#[inline(always)]
pub const fn with_rj(insn: u32, reg: u32) -> u32 {
    (insn & !(0x1f << 5)) | ((reg & 0x1f) << 5)
}

/// 12-bit immediate in bits 21:10 (`addi`, `ld`, `ori`, `lu52i.d`).
#[inline(always)]
pub const fn k12(insn: u32, value: u64) -> u32 {
    (insn & 0xffc0_03ff) | (((value & 0xfff) as u32) << 10)
}

/// 16-bit immediate in bits 25:10 (`jirl`, `beq` family).
#[inline(always)]
pub const fn k16(insn: u32, value: u64) -> u32 {
    (insn & 0xfc00_03ff) | (((value & 0xffff) as u32) << 10)
}

/// 20-bit immediate in bits 24:5 (`lu12i.w`, `lu32i.d`, `pcalau12i`,
/// `pcaddi`, `pcaddu18i`).
#[inline(always)]
pub const fn j20(insn: u32, value: u64) -> u32 {
    (insn & 0xfe00_001f) | (((value & 0xf_ffff) as u32) << 5)
}

/// 21-bit offset split as bits 15:0 in 25:10 and 20:16 in 4:0 (`beqz`,
/// `bnez`).
#[inline(always)]
pub const fn d5k16(insn: u32, value: u64) -> u32 {
    (insn & 0xfc00_03e0) | (((value & 0xffff) as u32) << 10) | (((value >> 16) & 0x1f) as u32)
}

/// 26-bit offset split as bits 15:0 in 25:10 and 25:16 in 9:0 (`b`, `bl`).
#[inline(always)]
pub const fn d10k16(insn: u32, value: u64) -> u32 {
    (insn & 0xfc00_0000) | (((value & 0xffff) as u32) << 10) | (((value >> 16) & 0x3ff) as u32)
}

pub const NOP: u32 = 0x0340_0000; // andi $zero, $zero, 0
pub const BREAK: u32 = 0x002a_0000;
/// `pcaddi rd, 0`: rd = pc + (si20 << 2).
pub const PCADDI: u32 = 0x1800_0000;
/// `addi.d rd, rj, 0`.
pub const ADDI_D: u32 = 0x02c0_0000;
/// `b` and `bl` with a zero offset.
pub const B: u32 = 0x5000_0000;
pub const BL: u32 = 0x5400_0000;

/// Is this `addi.d`?
#[inline(always)]
pub const fn is_addi_d(insn: u32) -> bool {
    insn & 0xffc0_0000 == ADDI_D
}

/// Is this `ld.d`?
#[inline(always)]
pub const fn is_ld_d(insn: u32) -> bool {
    insn & 0xffc0_0000 == 0x28c0_0000
}

/// Is this `jirl`?
#[inline(always)]
pub const fn is_jirl(insn: u32) -> bool {
    insn & 0xfc00_0000 == 0x4c00_0000
}

/// PLT0, the lazy-binding trampoline. An entry's `jirl` leaves its own
/// address + 12 in $t1 and the lazy slot's contents — this very PLT0 — in
/// $t3, so the difference identifies the entry; the resolver wants it as an
/// index scaled by the word size, with $t0 holding the link map.
pub(crate) const PLT0: [u32; 8] = [
    0x1a00_000e, // pcalau12i $t2, %pc_hi20(.got.plt)
    0x0011_bdad, // sub.d     $t1, $t1, $t3
    0x28c0_01cf, // ld.d      $t3, $t2, %lo12(.got.plt)   # _dl_runtime_resolve
    0x02ff_51ad, // addi.d    $t1, $t1, -44               # .plt entry
    0x02c0_01cc, // addi.d    $t0, $t2, %lo12(.got.plt)   # &.got.plt
    0x0045_05ad, // srli.d    $t1, $t1, 1                 # .plt entry offset
    0x28c0_218c, // ld.d      $t0, $t0, 8                 # link map
    0x4c00_01e0, // jr        $t3
];

/// LA32's PLT0: word-sized loads, and the offset scaled down by 4.
pub(crate) const PLT0_32: [u32; 8] = [
    0x1a00_000e, // pcalau12i $t2, %pc_hi20(.got.plt)
    0x0011_3dad, // sub.w     $t1, $t1, $t3
    0x2880_01cf, // ld.w      $t3, $t2, %lo12(.got.plt)   # _dl_runtime_resolve
    0x02bf_51ad, // addi.w    $t1, $t1, -44               # .plt entry
    0x0280_01cc, // addi.w    $t0, $t2, %lo12(.got.plt)   # &.got.plt
    0x0044_89ad, // srli.w    $t1, $t1, 2                 # .plt entry offset
    0x2880_118c, // ld.w      $t0, $t0, 4                 # link map
    0x4c00_01e0, // jr        $t3
];

/// A PLT (or IPLT) entry: load the slot and jump, leaving the return address
/// PLT0 reads in $t1.
pub(crate) const PLT_ENTRY: [u32; 4] = [
    0x1a00_000f, // pcalau12i $t3, %pc_hi20(slot)
    0x28c0_01ef, // ld.d      $t3, $t3, %lo12(slot)
    0x4c00_01ed, // jirl      $t1, $t3, 0
    BREAK,
];

/// `ld.w $t3, $t3, %lo12(slot)`, LA32's entry load.
pub(crate) const PLT_ENTRY_LD_W: u32 = 0x2880_01ef;

/// The words of a PLT entry at `pc` that loads `slot`.
pub const fn plt_entry(slot: u64, pc: u64, la32: bool) -> [u32; 4] {
    let ld = if la32 { PLT_ENTRY_LD_W } else { PLT_ENTRY[1] };
    [j20(PLT_ENTRY[0], hi20(slot, pc) as u64), k12(ld, slot), PLT_ENTRY[2], PLT_ENTRY[3]]
}

/// PLT0 at `pc` for a `.got.plt` at `got_plt`.
pub const fn plt0(got_plt: u64, pc: u64, la32: bool) -> [u32; 8] {
    let mut words = if la32 { PLT0_32 } else { PLT0 };
    words[0] = j20(words[0], hi20(got_plt, pc) as u64);
    words[2] = k12(words[2], got_plt);
    words[4] = k12(words[4], got_plt);
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pc_relative_pairs_rebuild_the_target() {
        // pcalau12i + addi.d reach ±2 GiB:
        // page(pc) + (hi20 << 12) + sext(lo12) == value.
        for pc in [0x1_2000_0000u64, 0x1_2000_0ffc, 0x7fff_f000] {
            for value in
                [pc, pc + 0x7ff, pc + 0x800, pc - 0x801, page(pc) + 0x7fff_f7ff, page(pc).wrapping_sub(0x8000_0000)]
            {
                let hi = hi20(value, pc) as u64;
                let hi = ((hi << 44) as i64 >> 32) as u64;
                let lo = ((value << 52) as i64 >> 52) as u64;
                assert_eq!(page(pc).wrapping_add(hi).wrapping_add(lo), value);
            }
        }
    }

    #[test]
    fn large_model_sequence_rebuilds_any_target() {
        for pc in [0x1_2000_0000u64, 0x1_2345_6ffc] {
            for value in [0u64, 0x800, 0xffff_ffff_ffff_f800, 0x1234_5678_9abc_def0, pc + 8] {
                // pcalau12i t0; addi.d t1, zero, lo12; lu32i.d t1, lo20;
                // lu52i.d t1, t1, hi12; add.d t0, t0, t1.
                let hi = ((u64::from(hi20(value, pc)) << 44) as i64 >> 32) as u64;
                let t0 = page(pc).wrapping_add(hi);
                let mut t1 = ((value << 52) as i64 >> 52) as u64;
                t1 = (t1 & 0xffff_ffff) | ((u64::from(higher20(value, pc)) << 44) as i64 >> 12) as u64;
                t1 = (t1 & 0x000f_ffff_ffff_ffff) | (u64::from(highest12(value, pc)) << 52);
                assert_eq!(t0.wrapping_add(t1), value, "pc={pc:#x} value={value:#x}");
            }
        }
    }

    #[test]
    fn field_writers_touch_only_their_bits() {
        assert_eq!(k12(0xffff_ffff, 0), 0xffc0_03ff);
        assert_eq!(k16(0xffff_ffff, 0), 0xfc00_03ff);
        assert_eq!(j20(0xffff_ffff, 0), 0xfe00_001f);
        assert_eq!(d5k16(0xffff_ffff, 0), 0xfc00_03e0);
        assert_eq!(d10k16(0xffff_ffff, 0), 0xfc00_0000);
        assert_eq!(d10k16(BL, u64::MAX), 0x57ff_ffff);
    }

    #[test]
    fn header_flags_merge_by_abi() {
        assert_eq!(merge_eflags([0x43, 0x43]), Ok(0x43));
        assert_eq!(merge_eflags([0x03, 0x43]), Ok(0x43));
        assert_eq!(merge_eflags([0, 0x43]), Ok(0x43));
        assert!(merge_eflags([0x43, 0x41]).is_err());
    }
}
