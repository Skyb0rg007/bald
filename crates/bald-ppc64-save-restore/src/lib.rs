//! The ppc64 register save and restore routines GCC calls at `-Os`.
//!
//! A function that saves many callee-saved registers may call
//! `_savegpr0_N` in its prologue and branch to `_restgpr0_N` in its
//! epilogue instead of spelling out a `std`/`ld` per register. These
//! routines are in no library: the psABI makes the linker provide them. bald
//! provides them the way a library would, as an archive member appended to
//! every ppc64 link and extracted only if some object names one of them —
//! so a link that does not use them carries neither their code nor their
//! symbols. The instructions are mold's (and GCC's `crtsavres`). ELFv1
//! calls them the same way, straight to their code: a big-endian link gets
//! the same member with big-endian instructions, already in the transcoded
//! form every big-endian input takes.

use anyhow::Result;
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{
    EI_TRANSCODED_MSB, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, ET_REL, EV_CURRENT, SHF_ALLOC, SHF_EXECINSTR,
    SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STT_FUNC,
};
use bald_input_storage::LinkStorage;
use bald_input_types::{MemberUnit, RawInput};

/// Each routine's entry label (empty for an instruction inside one) and the
/// instruction at that position; a routine runs to the next `blr`.
// Integer ranges keep unused PPC helper names out of the process relocation table.
const NAMES: &str = concat!(
    "_savegpr0_14",
    "_savegpr0_15",
    "_savegpr0_16",
    "_savegpr0_17",
    "_savegpr0_18",
    "_savegpr0_19",
    "_savegpr0_20",
    "_savegpr0_21",
    "_savegpr0_22",
    "_savegpr0_23",
    "_savegpr0_24",
    "_savegpr0_25",
    "_savegpr0_26",
    "_savegpr0_27",
    "_savegpr0_28",
    "_savegpr0_29",
    "_savegpr0_30",
    "_savegpr0_31",
    "_restgpr0_14",
    "_restgpr0_15",
    "_restgpr0_16",
    "_restgpr0_17",
    "_restgpr0_18",
    "_restgpr0_19",
    "_restgpr0_20",
    "_restgpr0_21",
    "_restgpr0_22",
    "_restgpr0_23",
    "_restgpr0_24",
    "_restgpr0_25",
    "_restgpr0_26",
    "_restgpr0_27",
    "_restgpr0_28",
    "_restgpr0_29",
    "_restgpr0_30",
    "_restgpr0_31",
    "_savegpr1_14",
    "_savegpr1_15",
    "_savegpr1_16",
    "_savegpr1_17",
    "_savegpr1_18",
    "_savegpr1_19",
    "_savegpr1_20",
    "_savegpr1_21",
    "_savegpr1_22",
    "_savegpr1_23",
    "_savegpr1_24",
    "_savegpr1_25",
    "_savegpr1_26",
    "_savegpr1_27",
    "_savegpr1_28",
    "_savegpr1_29",
    "_savegpr1_30",
    "_savegpr1_31",
    "_restgpr1_14",
    "_restgpr1_15",
    "_restgpr1_16",
    "_restgpr1_17",
    "_restgpr1_18",
    "_restgpr1_19",
    "_restgpr1_20",
    "_restgpr1_21",
    "_restgpr1_22",
    "_restgpr1_23",
    "_restgpr1_24",
    "_restgpr1_25",
    "_restgpr1_26",
    "_restgpr1_27",
    "_restgpr1_28",
    "_restgpr1_29",
    "_restgpr1_30",
    "_restgpr1_31",
    "_savefpr_14",
    "_savefpr_15",
    "_savefpr_16",
    "_savefpr_17",
    "_savefpr_18",
    "_savefpr_19",
    "_savefpr_20",
    "_savefpr_21",
    "_savefpr_22",
    "_savefpr_23",
    "_savefpr_24",
    "_savefpr_25",
    "_savefpr_26",
    "_savefpr_27",
    "_savefpr_28",
    "_savefpr_29",
    "_savefpr_30",
    "_savefpr_31",
    "_restfpr_14",
    "_restfpr_15",
    "_restfpr_16",
    "_restfpr_17",
    "_restfpr_18",
    "_restfpr_19",
    "_restfpr_20",
    "_restfpr_21",
    "_restfpr_22",
    "_restfpr_23",
    "_restfpr_24",
    "_restfpr_25",
    "_restfpr_26",
    "_restfpr_27",
    "_restfpr_28",
    "_restfpr_29",
    "_restfpr_30",
    "_restfpr_31",
    "_savevr_20",
    "_savevr_21",
    "_savevr_22",
    "_savevr_23",
    "_savevr_24",
    "_savevr_25",
    "_savevr_26",
    "_savevr_27",
    "_savevr_28",
    "_savevr_29",
    "_savevr_30",
    "_savevr_31",
    "_restvr_20",
    "_restvr_21",
    "_restvr_22",
    "_restvr_23",
    "_restvr_24",
    "_restvr_25",
    "_restvr_26",
    "_restvr_27",
    "_restvr_28",
    "_restvr_29",
    "_restvr_30",
    "_restvr_31",
);
const ROUTINES: [(u16, u8, u32); 180] = [
    (0, 12, 0xf9c1_ff70),    // std r14,-144(r1)
    (12, 12, 0xf9e1_ff78),   // std r15,-136(r1)
    (24, 12, 0xfa01_ff80),   // std r16,-128(r1)
    (36, 12, 0xfa21_ff88),   // std r17,-120(r1)
    (48, 12, 0xfa41_ff90),   // std r18,-112(r1)
    (60, 12, 0xfa61_ff98),   // std r19,-104(r1)
    (72, 12, 0xfa81_ffa0),   // std r20,-96(r1)
    (84, 12, 0xfaa1_ffa8),   // std r21,-88(r1)
    (96, 12, 0xfac1_ffb0),   // std r22,-80(r1)
    (108, 12, 0xfae1_ffb8),  // std r23,-72(r1)
    (120, 12, 0xfb01_ffc0),  // std r24,-64(r1)
    (132, 12, 0xfb21_ffc8),  // std r25,-56(r1)
    (144, 12, 0xfb41_ffd0),  // std r26,-48(r1)
    (156, 12, 0xfb61_ffd8),  // std r27,-40(r1)
    (168, 12, 0xfb81_ffe0),  // std r28,-32(r1)
    (180, 12, 0xfba1_ffe8),  // std r29,-24(r1)
    (192, 12, 0xfbc1_fff0),  // std r30,-16(r1)
    (204, 12, 0xfbe1_fff8),  // std r31,-8(r1)
    (0, 0, 0xf801_0010),     // std r0,16(r1)
    (0, 0, 0x4e80_0020),     // blr
    (216, 12, 0xe9c1_ff70),  // ld r14,-144(r1)
    (228, 12, 0xe9e1_ff78),  // ld r15,-136(r1)
    (240, 12, 0xea01_ff80),  // ld r16,-128(r1)
    (252, 12, 0xea21_ff88),  // ld r17,-120(r1)
    (264, 12, 0xea41_ff90),  // ld r18,-112(r1)
    (276, 12, 0xea61_ff98),  // ld r19,-104(r1)
    (288, 12, 0xea81_ffa0),  // ld r20,-96(r1)
    (300, 12, 0xeaa1_ffa8),  // ld r21,-88(r1)
    (312, 12, 0xeac1_ffb0),  // ld r22,-80(r1)
    (324, 12, 0xeae1_ffb8),  // ld r23,-72(r1)
    (336, 12, 0xeb01_ffc0),  // ld r24,-64(r1)
    (348, 12, 0xeb21_ffc8),  // ld r25,-56(r1)
    (360, 12, 0xeb41_ffd0),  // ld r26,-48(r1)
    (372, 12, 0xeb61_ffd8),  // ld r27,-40(r1)
    (384, 12, 0xeb81_ffe0),  // ld r28,-32(r1)
    (396, 12, 0xe801_0010),  // ld r0,16(r1)
    (0, 0, 0xeba1_ffe8),     // ld r29,-24(r1)
    (0, 0, 0x7c08_03a6),     // mtlr r0
    (0, 0, 0xebc1_fff0),     // ld r30,-16(r1)
    (0, 0, 0xebe1_fff8),     // ld r31,-8(r1)
    (0, 0, 0x4e80_0020),     // blr
    (408, 12, 0xebc1_fff0),  // ld r30,-16(r1)
    (420, 12, 0xe801_0010),  // ld r0,16(r1)
    (0, 0, 0xebe1_fff8),     // ld r31,-8(r1)
    (0, 0, 0x7c08_03a6),     // mtlr r0
    (0, 0, 0x4e80_0020),     // blr
    (432, 12, 0xf9cc_ff70),  // std r14,-144(r12)
    (444, 12, 0xf9ec_ff78),  // std r15,-136(r12)
    (456, 12, 0xfa0c_ff80),  // std r16,-128(r12)
    (468, 12, 0xfa2c_ff88),  // std r17,-120(r12)
    (480, 12, 0xfa4c_ff90),  // std r18,-112(r12)
    (492, 12, 0xfa6c_ff98),  // std r19,-104(r12)
    (504, 12, 0xfa8c_ffa0),  // std r20,-96(r12)
    (516, 12, 0xfaac_ffa8),  // std r21,-88(r12)
    (528, 12, 0xfacc_ffb0),  // std r22,-80(r12)
    (540, 12, 0xfaec_ffb8),  // std r23,-72(r12)
    (552, 12, 0xfb0c_ffc0),  // std r24,-64(r12)
    (564, 12, 0xfb2c_ffc8),  // std r25,-56(r12)
    (576, 12, 0xfb4c_ffd0),  // std r26,-48(r12)
    (588, 12, 0xfb6c_ffd8),  // std r27,-40(r12)
    (600, 12, 0xfb8c_ffe0),  // std r28,-32(r12)
    (612, 12, 0xfbac_ffe8),  // std r29,-24(r12)
    (624, 12, 0xfbcc_fff0),  // std r30,-16(r12)
    (636, 12, 0xfbec_fff8),  // std r31,-8(r12)
    (0, 0, 0x4e80_0020),     // blr
    (648, 12, 0xe9cc_ff70),  // ld r14,-144(r12)
    (660, 12, 0xe9ec_ff78),  // ld r15,-136(r12)
    (672, 12, 0xea0c_ff80),  // ld r16,-128(r12)
    (684, 12, 0xea2c_ff88),  // ld r17,-120(r12)
    (696, 12, 0xea4c_ff90),  // ld r18,-112(r12)
    (708, 12, 0xea6c_ff98),  // ld r19,-104(r12)
    (720, 12, 0xea8c_ffa0),  // ld r20,-96(r12)
    (732, 12, 0xeaac_ffa8),  // ld r21,-88(r12)
    (744, 12, 0xeacc_ffb0),  // ld r22,-80(r12)
    (756, 12, 0xeaec_ffb8),  // ld r23,-72(r12)
    (768, 12, 0xeb0c_ffc0),  // ld r24,-64(r12)
    (780, 12, 0xeb2c_ffc8),  // ld r25,-56(r12)
    (792, 12, 0xeb4c_ffd0),  // ld r26,-48(r12)
    (804, 12, 0xeb6c_ffd8),  // ld r27,-40(r12)
    (816, 12, 0xeb8c_ffe0),  // ld r28,-32(r12)
    (828, 12, 0xebac_ffe8),  // ld r29,-24(r12)
    (840, 12, 0xebcc_fff0),  // ld r30,-16(r12)
    (852, 12, 0xebec_fff8),  // ld r31,-8(r12)
    (0, 0, 0x4e80_0020),     // blr
    (864, 11, 0xd9c1_ff70),  // stfd f14,-144(r1)
    (875, 11, 0xd9e1_ff78),  // stfd f15,-136(r1)
    (886, 11, 0xda01_ff80),  // stfd f16,-128(r1)
    (897, 11, 0xda21_ff88),  // stfd f17,-120(r1)
    (908, 11, 0xda41_ff90),  // stfd f18,-112(r1)
    (919, 11, 0xda61_ff98),  // stfd f19,-104(r1)
    (930, 11, 0xda81_ffa0),  // stfd f20,-96(r1)
    (941, 11, 0xdaa1_ffa8),  // stfd f21,-88(r1)
    (952, 11, 0xdac1_ffb0),  // stfd f22,-80(r1)
    (963, 11, 0xdae1_ffb8),  // stfd f23,-72(r1)
    (974, 11, 0xdb01_ffc0),  // stfd f24,-64(r1)
    (985, 11, 0xdb21_ffc8),  // stfd f25,-56(r1)
    (996, 11, 0xdb41_ffd0),  // stfd f26,-48(r1)
    (1007, 11, 0xdb61_ffd8), // stfd f27,-40(r1)
    (1018, 11, 0xdb81_ffe0), // stfd f28,-32(r1)
    (1029, 11, 0xdba1_ffe8), // stfd f29,-24(r1)
    (1040, 11, 0xdbc1_fff0), // stfd f30,-16(r1)
    (1051, 11, 0xdbe1_fff8), // stfd f31,-8(r1)
    (0, 0, 0xf801_0010),     // std r0,16(r1)
    (0, 0, 0x4e80_0020),     // blr
    (1062, 11, 0xc9c1_ff70), // lfd f14,-144(r1)
    (1073, 11, 0xc9e1_ff78), // lfd f15,-136(r1)
    (1084, 11, 0xca01_ff80), // lfd f16,-128(r1)
    (1095, 11, 0xca21_ff88), // lfd f17,-120(r1)
    (1106, 11, 0xca41_ff90), // lfd f18,-112(r1)
    (1117, 11, 0xca61_ff98), // lfd f19,-104(r1)
    (1128, 11, 0xca81_ffa0), // lfd f20,-96(r1)
    (1139, 11, 0xcaa1_ffa8), // lfd f21,-88(r1)
    (1150, 11, 0xcac1_ffb0), // lfd f22,-80(r1)
    (1161, 11, 0xcae1_ffb8), // lfd f23,-72(r1)
    (1172, 11, 0xcb01_ffc0), // lfd f24,-64(r1)
    (1183, 11, 0xcb21_ffc8), // lfd f25,-56(r1)
    (1194, 11, 0xcb41_ffd0), // lfd f26,-48(r1)
    (1205, 11, 0xcb61_ffd8), // lfd f27,-40(r1)
    (1216, 11, 0xcb81_ffe0), // lfd f28,-32(r1)
    (1227, 11, 0xe801_0010), // ld r0,16(r1)
    (0, 0, 0xcba1_ffe8),     // lfd f29,-24(r1)
    (0, 0, 0x7c08_03a6),     // mtlr r0
    (0, 0, 0xcbc1_fff0),     // lfd f30,-16(r1)
    (0, 0, 0xcbe1_fff8),     // lfd f31,-8(r1)
    (0, 0, 0x4e80_0020),     // blr
    (1238, 11, 0xcbc1_fff0), // lfd f30,-16(r1)
    (1249, 11, 0xe801_0010), // ld r0,16(r1)
    (0, 0, 0xcbe1_fff8),     // lfd f31,-8(r1)
    (0, 0, 0x7c08_03a6),     // mtlr r0
    (0, 0, 0x4e80_0020),     // blr
    (1260, 10, 0x3980_ff40), // li r12,-192
    (0, 0, 0x7e8c_01ce),     // stvx v20,r12,r0
    (1270, 10, 0x3980_ff50), // li r12,-176
    (0, 0, 0x7eac_01ce),     // stvx v21,r12,r0
    (1280, 10, 0x3980_ff60), // li r12,-160
    (0, 0, 0x7ecc_01ce),     // stvx v22,r12,r0
    (1290, 10, 0x3980_ff70), // li r12,-144
    (0, 0, 0x7eec_01ce),     // stvx v23,r12,r0
    (1300, 10, 0x3980_ff80), // li r12,-128
    (0, 0, 0x7f0c_01ce),     // stvx v24,r12,r0
    (1310, 10, 0x3980_ff90), // li r12,-112
    (0, 0, 0x7f2c_01ce),     // stvx v25,r12,r0
    (1320, 10, 0x3980_ffa0), // li r12,-96
    (0, 0, 0x7f4c_01ce),     // stvx v26,r12,r0
    (1330, 10, 0x3980_ffb0), // li r12,-80
    (0, 0, 0x7f6c_01ce),     // stvx v27,r12,r0
    (1340, 10, 0x3980_ffc0), // li r12,-64
    (0, 0, 0x7f8c_01ce),     // stvx v28,r12,r0
    (1350, 10, 0x3980_ffd0), // li r12,-48
    (0, 0, 0x7fac_01ce),     // stvx v29,r12,r0
    (1360, 10, 0x3980_ffe0), // li r12,-32
    (0, 0, 0x7fcc_01ce),     // stvx v30,r12,r0
    (1370, 10, 0x3980_fff0), // li r12,-16
    (0, 0, 0x7fec_01ce),     // stvx v31,r12,r0
    (0, 0, 0x4e80_0020),     // blr
    (1380, 10, 0x3980_ff40), // li r12,-192
    (0, 0, 0x7e8c_00ce),     // lvx v20,r12,r0
    (1390, 10, 0x3980_ff50), // li r12,-176
    (0, 0, 0x7eac_00ce),     // lvx v21,r12,r0
    (1400, 10, 0x3980_ff60), // li r12,-160
    (0, 0, 0x7ecc_00ce),     // lvx v22,r12,r0
    (1410, 10, 0x3980_ff70), // li r12,-144
    (0, 0, 0x7eec_00ce),     // lvx v23,r12,r0
    (1420, 10, 0x3980_ff80), // li r12,-128
    (0, 0, 0x7f0c_00ce),     // lvx v24,r12,r0
    (1430, 10, 0x3980_ff90), // li r12,-112
    (0, 0, 0x7f2c_00ce),     // lvx v25,r12,r0
    (1440, 10, 0x3980_ffa0), // li r12,-96
    (0, 0, 0x7f4c_00ce),     // lvx v26,r12,r0
    (1450, 10, 0x3980_ffb0), // li r12,-80
    (0, 0, 0x7f6c_00ce),     // lvx v27,r12,r0
    (1460, 10, 0x3980_ffc0), // li r12,-64
    (0, 0, 0x7f8c_00ce),     // lvx v28,r12,r0
    (1470, 10, 0x3980_ffd0), // li r12,-48
    (0, 0, 0x7fac_00ce),     // lvx v29,r12,r0
    (1480, 10, 0x3980_ffe0), // li r12,-32
    (0, 0, 0x7fcc_00ce),     // lvx v30,r12,r0
    (1490, 10, 0x3980_fff0), // li r12,-16
    (0, 0, 0x7fec_00ce),     // lvx v31,r12,r0
    (0, 0, 0x4e80_0020),     // blr
];

/// The member's name in diagnostics and maps.
const MEMBER_NAME: &str = "<bald: ppc64 register save/restore routines>";

/// One relocation-free tail of the linker-generated save/restore code.
#[derive(Clone, Copy)]
pub struct Routine {
    words: &'static [(u16, u8, u32)],
}

impl Routine {
    pub fn byte_len(self) -> usize {
        self.words.len() * 4
    }

    pub fn write(self, out: &mut [u8], big: bool) {
        for (dst, &(_, _, word)) in out[..self.byte_len()].as_chunks_mut::<4>().0.iter_mut().zip(self.words) {
            *dst = if big { word.to_be_bytes() } else { word.to_le_bytes() };
        }
    }
}

/// Only a placed copy of our reserved member is a source of thunk bodies.
pub fn is_generated_member(name: &str, rank: u32) -> bool {
    rank == u32::MAX - 1 && name == MEMBER_NAME
}

/// A far call to these helpers must preserve r0, r12 and LR. Copying the
/// called tail into its caller's island avoids any scratch-register veneer.
pub fn routine(target: u64, base: Option<u64>) -> Option<Routine> {
    let offset = target.checked_sub(base?)?;
    if offset % 4 != 0 {
        return None;
    }
    let start = usize::try_from(offset / 4).ok()?;
    let tail = ROUTINES.get(start..)?;
    let len = tail.iter().position(|word| word.2 == 0x4e80_0020)? + 1;
    Some(Routine { words: &tail[..len] })
}

/// The relocatable object that defines every routine, each a hidden global
/// function at its offset in one `.text` section: little-endian ELFv2, or
/// the transcoded image of a big-endian ELFv1 one (little-endian tables,
/// big-endian code).
fn object(big_endian: bool) -> Vec<u8> {
    let mut code = Vec::with_capacity(ROUTINES.len() * 4);
    let mut strtab = vec![0u8];
    let mut symbols: Vec<Sym> = vec![bytemuck::Zeroable::zeroed()];
    for (index, &(start, len, insn)) in ROUTINES.iter().enumerate() {
        let start = usize::from(start);
        let label = &NAMES[start..start + usize::from(len)];
        code.extend_from_slice(&if big_endian { insn.to_be_bytes() } else { insn.to_le_bytes() });
        if label.is_empty() {
            continue;
        }
        symbols.push(Sym {
            st_name: strtab.len() as u32,
            st_info: (STB_GLOBAL << 4) | STT_FUNC,
            st_other: 2, // STV_HIDDEN: a module's private helpers.
            st_shndx: 1,
            st_value: 4 * index as u64,
            st_size: 0,
        });
        strtab.extend_from_slice(label.as_bytes());
        strtab.push(0);
    }
    let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let ehdr_size = std::mem::size_of::<Ehdr>();
    let code_off = ehdr_size;
    let sym_off = (code_off + code.len()).next_multiple_of(8);
    let sym_size = symbols.len() * std::mem::size_of::<Sym>();
    let str_off = sym_off + sym_size;
    let shstr_off = str_off + strtab.len();
    let sh_off = (shstr_off + shstrtab.len()).next_multiple_of(8);
    let section = |name: u32, sh_type: u32, offset: usize, size: usize| Shdr {
        sh_name: name,
        sh_type,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: offset as u64,
        sh_size: size as u64,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    };
    let sections: [Shdr; 5] = [
        bytemuck::Zeroable::zeroed(),
        Shdr {
            sh_flags: SHF_ALLOC | SHF_EXECINSTR,
            sh_addralign: 16,
            ..section(1, SHT_PROGBITS, code_off, code.len())
        },
        Shdr {
            sh_link: 3,
            // Every symbol after the null one is global.
            sh_info: 1,
            sh_addralign: 8,
            sh_entsize: std::mem::size_of::<Sym>() as u64,
            ..section(7, SHT_SYMTAB, sym_off, sym_size)
        },
        section(15, SHT_STRTAB, str_off, strtab.len()),
        section(23, SHT_STRTAB, shstr_off, shstrtab.len()),
    ];
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    if big_endian {
        ident[EI_TRANSCODED_MSB] = ELFDATA2MSB;
    }
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: bald_elf_types::EM_PPC64,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: sh_off as u64,
        // Big-endian routines work with either ABI; little-endian uses ELFv2.
        e_flags: if big_endian { 0 } else { 2 },
        e_ehsize: ehdr_size as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: std::mem::size_of::<Shdr>() as u16,
        e_shnum: sections.len() as u16,
        e_shstrndx: 4,
    };
    let mut out = vec![0u8; sh_off + std::mem::size_of_val(&sections)];
    out[..ehdr_size].copy_from_slice(bytemuck::bytes_of(&ehdr));
    out[code_off..code_off + code.len()].copy_from_slice(&code);
    out[sym_off..str_off].copy_from_slice(bytemuck::cast_slice(&symbols));
    out[str_off..shstr_off].copy_from_slice(&strtab);
    out[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);
    out[sh_off..].copy_from_slice(bytemuck::cast_slice(&sections));
    out
}

/// The machine an input was built for, and its byte order, from its ELF
/// header.
fn machine(data: &[u8]) -> Option<(u16, bool)> {
    if !data.starts_with(&ELF_MAGIC) {
        return None;
    }
    let bytes = [*data.get(18)?, *data.get(19)?];
    match *data.get(5)? {
        ELFDATA2LSB => Some((u16::from_le_bytes(bytes), false)),
        ELFDATA2MSB => Some((u16::from_be_bytes(bytes), true)),
        _ => None,
    }
}

/// Offer the routines to a ppc64 link as a trailing archive member. A link
/// for any other machine is left alone.
pub fn append_member<'link>(storage: &'link LinkStorage, raw: &mut Vec<RawInput<'link>>) -> Result<()> {
    let first = raw.iter().find_map(|input| match input {
        RawInput::Object(object) => Some((object.e_machine, object.big_endian)),
        RawInput::Member(member) => machine(member.data),
        RawInput::Dso(dso) => Some((dso.e_machine, dso.big_endian)),
        RawInput::Lto(_) => None,
    });
    let Some((bald_elf_types::EM_PPC64, big_endian)) = first else {
        return Ok(());
    };
    let data: &'link [u8] = storage.retain(object(big_endian));
    let scan = bald_input_scan::scan_member_retained(storage, MEMBER_NAME, data)?;
    // SAFETY: metadata teardown does not read borrowed input.
    raw.push(RawInput::Member(storage.with_arena(|arena| unsafe {
        arena.boxed_borrowed(MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: MEMBER_NAME,
            archive_name_len: 0,
            rank: u32::MAX - 1,
            read_until: 0.into(),
            data,
            syms: scan.symbols,
            meta: scan.metadata,
        })
    })));
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_label_is_defined_once_and_the_code_ends_in_a_return() {
        assert_eq!(super::ROUTINES.last().unwrap().2, 0x4e80_0020);
        let labels: Vec<&str> = super::ROUTINES
            .iter()
            .map(|&(start, len, _)| {
                let start = usize::from(start);
                &super::NAMES[start..start + usize::from(len)]
            })
            .filter(|label| !label.is_empty())
            .collect();
        assert_eq!(labels.len(), 6 * 18 + 2 * 12);
        let mut unique = labels.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), labels.len());
    }

    #[test]
    fn the_object_parses_as_ppc64_elfv2() {
        let data = super::object(false);
        assert_eq!(super::machine(&data), Some((bald_elf_types::EM_PPC64, false)));
        assert_eq!(&data[..4], b"\x7fELF");
    }

    #[test]
    fn the_big_endian_object_is_abi_neutral_with_big_endian_code() {
        let data = super::object(true);
        assert_eq!(data[bald_elf_types::EI_TRANSCODED_MSB], bald_elf_types::ELFDATA2MSB);
        assert_eq!(u32::from_le_bytes(data[48..52].try_into().unwrap()), 0);
        // `.text` starts right after the header: `std r14,-144(r1)`.
        assert_eq!(&data[64..68], &0xf9c1_ff70u32.to_be_bytes());
    }
}

#[cfg(test)]
mod original_routines;
