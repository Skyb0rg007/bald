//! Relocation fields for ICF. Preserve opcodes, registers and input addends;
//! only bits replaced by relocation application may be ignored.
use bald_elf_types::{
    Arch, R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC,
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21,
    R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26, R_AARCH64_CONDBR19, R_AARCH64_GOT_LD_PREL19,
    R_AARCH64_JUMP26, R_AARCH64_LD_PREL_LO19, R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_LDST8_ABS_LO12_NC, R_AARCH64_LDST16_ABS_LO12_NC,
    R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_LDST128_ABS_LO12_NC,
    R_AARCH64_MOVW_PREL_G0, R_AARCH64_MOVW_PREL_G0_NC, R_AARCH64_MOVW_PREL_G1_NC,
    R_AARCH64_MOVW_PREL_G2_NC, R_AARCH64_MOVW_PREL_G3, R_AARCH64_MOVW_SABS_G0,
    R_AARCH64_MOVW_SABS_G2, R_AARCH64_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC,
    R_AARCH64_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC, R_AARCH64_MOVW_UABS_G2,
    R_AARCH64_MOVW_UABS_G2_NC, R_AARCH64_MOVW_UABS_G3, R_AARCH64_PREL16, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21,
    R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PAGE21,
    R_AARCH64_TLSGD_ADR_PREL21, R_AARCH64_TLSGD_MOVW_G0_NC, R_AARCH64_TLSGD_MOVW_G1,
    R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD_GOTTPREL_PREL19,
    R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC,
    R_AARCH64_TLSIE_MOVW_GOTTPREL_G1, R_AARCH64_TLSLD_ADD_DTPREL_HI12, R_AARCH64_TLSLD_ADD_LO12_NC,
    R_AARCH64_TLSLD_ADR_PAGE21, R_AARCH64_TLSLD_ADR_PREL21, R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC,
    R_AARCH64_TLSLD_LDST128_DTPREL_LO12, R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC,
    R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC, R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC,
    R_AARCH64_TLSLD_MOVW_DTPREL_G2, R_AARCH64_TLSLE_ADD_TPREL_HI12, R_AARCH64_TLSLE_ADD_TPREL_LO12,
    R_AARCH64_TLSLE_ADD_TPREL_LO12_NC, R_AARCH64_TLSLE_LDST8_TPREL_LO12,
    R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC, R_AARCH64_TLSLE_LDST128_TPREL_LO12,
    R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC, R_AARCH64_TLSLE_MOVW_TPREL_G0_NC,
    R_AARCH64_TLSLE_MOVW_TPREL_G1_NC, R_AARCH64_TLSLE_MOVW_TPREL_G2, R_AARCH64_TSTBR14, R_RISCV_32,
    R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_PCREL_HI20,
    R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RVC_BRANCH, R_RISCV_RVC_JUMP, R_RISCV_SET6,
    R_RISCV_SET8, R_RISCV_SET16, R_RISCV_SET32, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20,
    R_RISCV_TLSDESC_ADD_LO12, R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_HI20,
    R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, R_X86_64_64, R_X86_64_NONE, R_X86_64_PC64,
    R_X86_64_TLSDESC, R_X86_64_TLSDESC_CALL,
};

/// Relocations whose value is the symbol's size rather than its address.
/// SPARC resolves these statically, unlike x86's loader-bound SIZE sites.
#[inline(always)]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn size_value(arch: Arch, kind: u32) -> bool {
    match arch {
        Arch::X86_64 => matches!(
            kind,
            bald_elf_types::R_X86_64_SIZE32 | bald_elf_types::R_X86_64_SIZE64
        ),
        Arch::X86 => kind == bald_elf_types::R_386_SIZE32,
        Arch::Sparc64 => matches!(
            kind,
            bald_elf_sparc64::R_SPARC_SIZE32 | bald_elf_sparc64::R_SPARC_SIZE64
        ),
        _ => false,
    }
}

/// Field size and the mask of input bits that survive relocation application.
pub fn field(arch: Arch, kind: u32) -> (usize, u64) {
    match arch {
        Arch::X86 => (bald_elf_i386::i386_rel_addend_width(kind).unwrap_or(0), 0),
        Arch::X86_64 => (
            match kind {
                R_X86_64_64 | R_X86_64_PC64 | 6 | 7 | 8 | 16 | 17 | 18 | 25 | 27 | 28 | 29 | 30
                | 31 | 33 | 37 | 38 => 8,
                12 | 13 => 2,
                14 | 15 => 1,
                R_X86_64_NONE | R_X86_64_TLSDESC_CALL => 0,
                R_X86_64_TLSDESC => 16,
                2
                | 3
                | 4
                | 9
                | 10
                | 11
                | 19
                | 20
                | 21
                | 22
                | 23
                | 26
                | 32
                | 34
                | 41
                | 42
                | 43..=51 => 4,
                _ => 0,
            },
            0,
        ),
        Arch::Aarch64 | Arch::Aarch64Be => aarch64(kind),
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => riscv64(kind),
        // Every SH relocation bald applies rewrites a whole word, which held
        // only the addend (already compared through the relocation).
        Arch::Sh4 | Arch::Sh4Be => (
            if bald_elf_sh4::addend_in_place(kind) {
                4
            } else {
                0
            },
            0,
        ),
        Arch::Arm | Arch::ArmBe => bald_elf_arm::icf_field(kind),
        Arch::S390x => bald_elf_s390x::icf_field(kind),
        Arch::Sparc64 => bald_elf_sparc64::icf_field(kind),
        Arch::M68k => bald_elf_m68k::icf_field(kind),
        Arch::LoongArch64 | Arch::LoongArch32 => loongarch64(kind),
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => ppc64(kind, arch.big_endian()),
        Arch::Ppc32 => bald_elf_ppc32::icf_field(kind),
    }
}

fn loongarch64(kind: u32) -> (usize, u64) {
    use bald_elf_loongarch::{
        R_LARCH_32, R_LARCH_32_PCREL, R_LARCH_64, R_LARCH_64_PCREL, R_LARCH_ABS_HI20,
        R_LARCH_ABS_LO12, R_LARCH_ABS64_HI12, R_LARCH_ABS64_LO20, R_LARCH_B16, R_LARCH_B21,
        R_LARCH_B26, R_LARCH_CALL36, R_LARCH_GOT_HI20, R_LARCH_GOT_LO12, R_LARCH_GOT_PC_HI20,
        R_LARCH_GOT_PC_LO12, R_LARCH_GOT64_HI12, R_LARCH_GOT64_LO20, R_LARCH_GOT64_PC_HI12,
        R_LARCH_GOT64_PC_LO20, R_LARCH_PCALA_HI20, R_LARCH_PCALA_LO12, R_LARCH_PCALA64_HI12,
        R_LARCH_PCALA64_LO20, R_LARCH_PCREL20_S2, R_LARCH_TLS_DESC_PC_HI20,
        R_LARCH_TLS_DESC_PC_LO12, R_LARCH_TLS_GD_HI20, R_LARCH_TLS_GD_PC_HI20,
        R_LARCH_TLS_GD_PCREL20_S2, R_LARCH_TLS_IE_HI20, R_LARCH_TLS_IE_LO12,
        R_LARCH_TLS_IE_PC_HI20, R_LARCH_TLS_IE_PC_LO12, R_LARCH_TLS_IE64_HI12,
        R_LARCH_TLS_IE64_LO20, R_LARCH_TLS_IE64_PC_HI12, R_LARCH_TLS_IE64_PC_LO20,
        R_LARCH_TLS_LD_HI20, R_LARCH_TLS_LD_PC_HI20, R_LARCH_TLS_LD_PCREL20_S2,
        R_LARCH_TLS_LE_HI20, R_LARCH_TLS_LE_HI20_R, R_LARCH_TLS_LE_LO12, R_LARCH_TLS_LE_LO12_R,
        R_LARCH_TLS_LE64_HI12, R_LARCH_TLS_LE64_LO20, d5k16, d10k16, j20, k12, k16,
    };
    let mask = match kind {
        R_LARCH_32 | R_LARCH_32_PCREL => return (4, 0),
        R_LARCH_64 | R_LARCH_64_PCREL => return (8, 0),
        R_LARCH_CALL36 => {
            return (
                8,
                u64::from(j20(u32::MAX, 0)) | (u64::from(k16(u32::MAX, 0)) << 32),
            );
        }
        R_LARCH_ABS_HI20
        | R_LARCH_ABS64_LO20
        | R_LARCH_PCALA_HI20
        | R_LARCH_PCALA64_LO20
        | R_LARCH_GOT_PC_HI20
        | R_LARCH_GOT64_PC_LO20
        | R_LARCH_GOT_HI20
        | R_LARCH_GOT64_LO20
        | R_LARCH_TLS_LE_HI20
        | R_LARCH_TLS_LE64_LO20
        | R_LARCH_TLS_IE_PC_HI20
        | R_LARCH_TLS_IE64_PC_LO20
        | R_LARCH_TLS_IE_HI20
        | R_LARCH_TLS_IE64_LO20
        | R_LARCH_TLS_LD_PC_HI20
        | R_LARCH_TLS_LD_HI20
        | R_LARCH_TLS_GD_PC_HI20
        | R_LARCH_TLS_GD_HI20
        | R_LARCH_TLS_DESC_PC_HI20
        | R_LARCH_TLS_LE_HI20_R
        | R_LARCH_PCREL20_S2
        | R_LARCH_TLS_LD_PCREL20_S2
        | R_LARCH_TLS_GD_PCREL20_S2 => j20(u32::MAX, 0),
        R_LARCH_ABS_LO12
        | R_LARCH_ABS64_HI12
        | R_LARCH_PCALA_LO12
        | R_LARCH_PCALA64_HI12
        | R_LARCH_GOT_PC_LO12
        | R_LARCH_GOT64_PC_HI12
        | R_LARCH_GOT_LO12
        | R_LARCH_GOT64_HI12
        | R_LARCH_TLS_LE_LO12
        | R_LARCH_TLS_LE64_HI12
        | R_LARCH_TLS_IE_PC_LO12
        | R_LARCH_TLS_IE64_PC_HI12
        | R_LARCH_TLS_IE_LO12
        | R_LARCH_TLS_IE64_HI12
        | R_LARCH_TLS_DESC_PC_LO12
        | R_LARCH_TLS_LE_LO12_R => k12(u32::MAX, 0),
        R_LARCH_B16 => k16(u32::MAX, 0),
        R_LARCH_B21 => d5k16(u32::MAX, 0),
        R_LARCH_B26 => d10k16(u32::MAX, 0),
        // ADD/SUB consume existing contents; markers change no bits.
        _ => return (0, 0),
    };
    (4, u64::from(mask))
}

fn aarch64(kind: u32) -> (usize, u64) {
    use bald_aarch64_encoding::{patch_adr, patch_field};
    let mask = match kind {
        R_AARCH64_ABS64 | R_AARCH64_PREL64 => return (8, 0),
        R_AARCH64_ABS32 | R_AARCH64_PREL32 => return (4, 0),
        R_AARCH64_ABS16 | R_AARCH64_PREL16 => return (2, 0),
        R_AARCH64_ADR_PREL_LO21
        | R_AARCH64_ADR_PREL_PG_HI21
        | R_AARCH64_ADR_PREL_PG_HI21_NC
        | R_AARCH64_ADR_GOT_PAGE
        | R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21
        | R_AARCH64_TLSDESC_ADR_PAGE21
        | R_AARCH64_TLSGD_ADR_PREL21
        | R_AARCH64_TLSGD_ADR_PAGE21
        | R_AARCH64_TLSLD_ADR_PREL21
        | R_AARCH64_TLSLD_ADR_PAGE21 => patch_adr(u32::MAX, 0),
        R_AARCH64_ADD_ABS_LO12_NC
        | R_AARCH64_LDST8_ABS_LO12_NC
        | R_AARCH64_LDST16_ABS_LO12_NC
        | R_AARCH64_LDST32_ABS_LO12_NC
        | R_AARCH64_LDST64_ABS_LO12_NC
        | R_AARCH64_LDST128_ABS_LO12_NC
        | R_AARCH64_LD64_GOT_LO12_NC
        | R_AARCH64_LD64_GOTPAGE_LO15
        | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC
        | R_AARCH64_TLSLE_ADD_TPREL_HI12
        | R_AARCH64_TLSLE_ADD_TPREL_LO12
        | R_AARCH64_TLSLE_ADD_TPREL_LO12_NC
        | R_AARCH64_TLSDESC_LD64_LO12
        | R_AARCH64_TLSDESC_ADD_LO12
        | R_AARCH64_TLSGD_ADD_LO12_NC
        | R_AARCH64_TLSLD_ADD_LO12_NC => patch_field(u32::MAX, 10, 12, 0),
        R_AARCH64_MOVW_UABS_G0
        | R_AARCH64_MOVW_UABS_G0_NC
        | R_AARCH64_MOVW_UABS_G1
        | R_AARCH64_MOVW_UABS_G1_NC
        | R_AARCH64_MOVW_UABS_G2
        | R_AARCH64_MOVW_UABS_G2_NC
        | R_AARCH64_MOVW_UABS_G3
        | R_AARCH64_TLSGD_MOVW_G1
        | R_AARCH64_TLSGD_MOVW_G0_NC
        | R_AARCH64_TLSLE_MOVW_TPREL_G0_NC
        | R_AARCH64_TLSLE_MOVW_TPREL_G1_NC
        | R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC
        | R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC
        | R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC
        | R_AARCH64_MOVW_PREL_G0_NC
        | R_AARCH64_MOVW_PREL_G1_NC
        | R_AARCH64_MOVW_PREL_G2_NC => patch_field(u32::MAX, 5, 16, 0),
        // A checked signed MOVW may also flip MOVZ to MOVN (bit 30).
        R_AARCH64_TLSLE_MOVW_TPREL_G2..=R_AARCH64_TLSLE_MOVW_TPREL_G0_NC
        | R_AARCH64_TLSLD_MOVW_DTPREL_G2..=R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC
        | R_AARCH64_TLSIE_MOVW_GOTTPREL_G1
        | R_AARCH64_MOVW_SABS_G0..=R_AARCH64_MOVW_SABS_G2
        | R_AARCH64_MOVW_PREL_G0..=R_AARCH64_MOVW_PREL_G3 => {
            patch_field(u32::MAX, 5, 16, 0) & !(1 << 30)
        }
        R_AARCH64_TLSLE_LDST8_TPREL_LO12..=R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC
        | R_AARCH64_TLSLE_LDST128_TPREL_LO12
        | R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC
        | R_AARCH64_TLSLD_ADD_DTPREL_HI12..=R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC
        | R_AARCH64_TLSLD_LDST128_DTPREL_LO12
        | R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC => patch_field(u32::MAX, 10, 12, 0),
        R_AARCH64_LD_PREL_LO19 | R_AARCH64_GOT_LD_PREL19 | R_AARCH64_TLSIE_LD_GOTTPREL_PREL19 => {
            patch_field(u32::MAX, 5, 19, 0)
        }
        R_AARCH64_TSTBR14 => patch_field(u32::MAX, 5, 14, 0),
        R_AARCH64_CONDBR19 => patch_field(u32::MAX, 5, 19, 0),
        R_AARCH64_JUMP26 | R_AARCH64_CALL26 => patch_field(u32::MAX, 0, 26, 0),
        _ => return (0, 0),
    };
    (4, u64::from(mask))
}

fn riscv64(kind: u32) -> (usize, u64) {
    use bald_riscv_encoding::{patch_hi20, patch_lo12_i};
    match kind {
        R_RISCV_32 | R_RISCV_32_PCREL | R_RISCV_SET32 => (4, 0),
        R_RISCV_64 => (8, 0),
        R_RISCV_SET8 => (1, 0),
        R_RISCV_SET16 => (2, 0),
        R_RISCV_SET6 => (1, 0xc0),
        R_RISCV_CALL | R_RISCV_CALL_PLT => (
            8,
            u64::from(patch_hi20(u32::MAX, 0)) | (u64::from(patch_lo12_i(u32::MAX, 0)) << 32),
        ),
        R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20 | R_RISCV_TLS_GD_HI20 | R_RISCV_PCREL_HI20
        | R_RISCV_HI20 | R_RISCV_TPREL_HI20 => (4, u64::from(patch_hi20(u32::MAX, 0))),
        R_RISCV_PCREL_LO12_I | R_RISCV_LO12_I | R_RISCV_TPREL_LO12_I => {
            (4, u64::from(patch_lo12_i(u32::MAX, 0)))
        }
        R_RISCV_PCREL_LO12_S | R_RISCV_LO12_S | R_RISCV_TPREL_LO12_S | R_RISCV_BRANCH => {
            (4, 0x01ff_f07f)
        }
        R_RISCV_JAL => (4, 0x0000_0fff),
        // The descriptor sequence keeps its registers in a shared library;
        // comparing them is conservative where an executable rewrites them.
        R_RISCV_TLSDESC_HI20 => (4, u64::from(patch_hi20(u32::MAX, 0))),
        R_RISCV_TLSDESC_LOAD_LO12 | R_RISCV_TLSDESC_ADD_LO12 => {
            (4, u64::from(patch_lo12_i(u32::MAX, 0)))
        }
        R_RISCV_RVC_BRANCH => (2, 0xe383),
        R_RISCV_RVC_JUMP => (2, 0xe003),
        // ADD/SUB operations consume existing contents; markers change no bits.
        // Unknown fields stay in the byte stream rather than being erased.
        _ => (0, 0),
    }
}

fn ppc64(kind: u32, big: bool) -> (usize, u64) {
    use bald_elf_ppc64::{
        R_PPC64_ADDR14, R_PPC64_ADDR14_BRNTAKEN, R_PPC64_ADDR14_BRTAKEN, R_PPC64_ADDR16,
        R_PPC64_ADDR16_DS, R_PPC64_ADDR16_HA, R_PPC64_ADDR16_HIGH, R_PPC64_ADDR16_HIGHER,
        R_PPC64_ADDR16_HIGHESTA, R_PPC64_ADDR16_LO_DS, R_PPC64_ADDR24, R_PPC64_ADDR32,
        R_PPC64_DTPREL16, R_PPC64_DTPREL16_DS, R_PPC64_DTPREL16_HA, R_PPC64_DTPREL16_HIGHA,
        R_PPC64_DTPREL16_HIGHER, R_PPC64_DTPREL16_HIGHESTA, R_PPC64_DTPREL16_LO_DS,
        R_PPC64_DTPREL34, R_PPC64_DTPREL64, R_PPC64_GOT_DTPREL16_DS, R_PPC64_GOT_DTPREL16_HA,
        R_PPC64_GOT_DTPREL16_HI, R_PPC64_GOT_DTPREL16_LO_DS, R_PPC64_GOT_PCREL34,
        R_PPC64_GOT_TLSGD_PCREL34, R_PPC64_GOT_TLSGD16, R_PPC64_GOT_TLSLD_PCREL34,
        R_PPC64_GOT_TLSLD16_HA, R_PPC64_GOT_TPREL_PCREL34, R_PPC64_GOT_TPREL16_DS,
        R_PPC64_GOT_TPREL16_HA, R_PPC64_GOT_TPREL16_HI, R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_GOT16,
        R_PPC64_GOT16_DS, R_PPC64_GOT16_HA, R_PPC64_GOT16_LO_DS, R_PPC64_PCREL34,
        R_PPC64_PLT_PCREL34, R_PPC64_PLT_PCREL34_NOTOC, R_PPC64_PLT16_HA, R_PPC64_PLT16_LO,
        R_PPC64_PLT16_LO_DS, R_PPC64_REL14, R_PPC64_REL14_BRNTAKEN, R_PPC64_REL14_BRTAKEN,
        R_PPC64_REL16, R_PPC64_REL16_HA, R_PPC64_REL24, R_PPC64_REL24_NOTOC, R_PPC64_REL32,
        R_PPC64_REL64, R_PPC64_TOC16, R_PPC64_TOC16_DS, R_PPC64_TOC16_HA, R_PPC64_TOC16_LO_DS,
        R_PPC64_TPREL16, R_PPC64_TPREL16_DS, R_PPC64_TPREL16_HA, R_PPC64_TPREL16_HIGHER,
        R_PPC64_TPREL16_HIGHESTA, R_PPC64_TPREL16_LO_DS, R_PPC64_TPREL34, R_PPC64_TPREL64,
    };
    use bald_elf_ppc64_abi::{R_PPC64_ADDR64, R_PPC64_TOC};
    match kind {
        R_PPC64_ADDR64 | R_PPC64_REL64 | R_PPC64_DTPREL64 | R_PPC64_TPREL64 | R_PPC64_TOC => (8, 0),
        R_PPC64_ADDR32 | R_PPC64_REL32 => (4, 0),
        // Branches keep their opcode and AA/LK bits.
        R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_ADDR24 => (4, 0xfc00_0003),
        R_PPC64_REL14
        | R_PPC64_REL14_BRTAKEN
        | R_PPC64_REL14_BRNTAKEN
        | R_PPC64_ADDR14
        | R_PPC64_ADDR14_BRTAKEN
        | R_PPC64_ADDR14_BRNTAKEN => (4, 0xffff_0003),
        // DS-form displacements keep the two low bits that select the
        // instruction variant.
        R_PPC64_ADDR16_DS
        | R_PPC64_ADDR16_LO_DS
        | R_PPC64_GOT16_DS
        | R_PPC64_GOT16_LO_DS
        | R_PPC64_PLT16_LO_DS
        | R_PPC64_TOC16_DS
        | R_PPC64_TOC16_LO_DS
        | R_PPC64_TPREL16_DS
        | R_PPC64_TPREL16_LO_DS
        | R_PPC64_DTPREL16_DS
        | R_PPC64_DTPREL16_LO_DS
        | R_PPC64_GOT_TPREL16_DS
        | R_PPC64_GOT_TPREL16_LO_DS
        | R_PPC64_GOT_DTPREL16_DS
        | R_PPC64_GOT_DTPREL16_LO_DS => (2, 0x3),
        // Prefixed instructions: 18 bits of the prefix, 16 of the suffix.
        R_PPC64_PCREL34
        | R_PPC64_GOT_PCREL34
        | R_PPC64_PLT_PCREL34
        | R_PPC64_PLT_PCREL34_NOTOC
        | R_PPC64_TPREL34
        | R_PPC64_DTPREL34
        | R_PPC64_GOT_TLSGD_PCREL34
        | R_PPC64_GOT_TLSLD_PCREL34
        | R_PPC64_GOT_TPREL_PCREL34 => {
            // A big-endian eight-byte load puts the prefix in the high word.
            let mask: u64 = !(0x3_ffff | (0xffff << 32));
            (8, if big { mask.rotate_left(32) } else { mask })
        }
        // Every remaining 16-bit form owns its whole halfword.
        R_PPC64_ADDR16..=R_PPC64_ADDR16_HA
        | R_PPC64_GOT16..=R_PPC64_GOT16_HA
        | R_PPC64_PLT16_LO..=R_PPC64_PLT16_HA
        | R_PPC64_ADDR16_HIGHER..=R_PPC64_ADDR16_HIGHESTA
        | R_PPC64_TOC16..=R_PPC64_TOC16_HA
        | R_PPC64_TPREL16..=R_PPC64_TPREL16_HA
        | R_PPC64_DTPREL16..=R_PPC64_DTPREL16_HA
        | R_PPC64_GOT_TLSGD16..=R_PPC64_GOT_TLSLD16_HA
        | R_PPC64_GOT_TPREL16_HI
        | R_PPC64_GOT_TPREL16_HA
        | R_PPC64_GOT_DTPREL16_HI
        | R_PPC64_GOT_DTPREL16_HA
        | R_PPC64_TPREL16_HIGHER..=R_PPC64_TPREL16_HIGHESTA
        | R_PPC64_DTPREL16_HIGHER..=R_PPC64_DTPREL16_HIGHESTA
        | R_PPC64_ADDR16_HIGH..=R_PPC64_DTPREL16_HIGHA
        | R_PPC64_REL16..=R_PPC64_REL16_HA => (2, 0),
        // TLS and call-sequence markers carry no field; the instructions
        // they rewrite are compared as input bytes.
        _ => (0, 0),
    }
}

#[inline]
pub fn preserved(arch: Arch, kind: u32, bytes: &[u8], offset: usize) -> u64 {
    // x86 relocations replace their whole field, so no input bits survive.
    if matches!(arch, Arch::X86 | Arch::X86_64) {
        return 0;
    }
    let (width, mask) = field(arch, kind);
    if mask == 0 {
        return 0;
    }
    // An armeb object's Thumb-2 instructions are halfword pairs; the masks
    // are stated as `load` reads them.
    if arch == Arch::ArmBe
        && let Some(field) = bald_elf_arm::field(kind)
    {
        let end = offset.saturating_add(width);
        return bytes.get(offset..end).map_or(0, |b| {
            u64::from(bald_elf_arm::load::<true>(b, field)) & mask
        });
    }
    // Instructions are little-endian on aarch64 and RISC-V in either byte
    // order, and only instruction fields have masks there.
    let big = arch.big_endian() && !arch.is_aarch64() && !arch.is_riscv();
    let mut value = 0;
    for (i, &byte) in bytes
        .get(offset..offset.saturating_add(width))
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        // The mask is stated as the field value, in the target's order.
        let shift = if big { width - 1 - i } else { i };
        value |= u64::from(byte) << (8 * shift);
    }
    value & mask
}
