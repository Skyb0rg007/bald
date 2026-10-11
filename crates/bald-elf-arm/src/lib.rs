//! 32-bit ARM (EABI5) ELF definitions: relocation numbers, the instruction
//! fields they patch, and the header flags a link merges.
//!
//! ARM keeps a relocation's addend in the bytes it patches (REL), and for a
//! branch or a MOVW/MOVT those bytes are an instruction: the addend is an
//! immediate scattered across its encoding. Reading it (when an object is
//! widened) and writing the result (when the relocation is applied) are two
//! views of one field, so both live here.

pub mod branch;
pub mod encode;

use anyhow::Result;

pub const R_ARM_NONE: u32 = 0;
pub const R_ARM_PC24: u32 = 1;
pub const R_ARM_REL32: u32 = 3;
pub const R_ARM_ABS16: u32 = 5;
pub const R_ARM_ABS8: u32 = 8;
pub const R_ARM_THM_CALL: u32 = 10;
pub const R_ARM_GOTOFF32: u32 = 24;
pub const R_ARM_BASE_PREL: u32 = 25;
pub const R_ARM_GOT_BREL: u32 = 26;
pub const R_ARM_PLT32: u32 = 27;
pub const R_ARM_CALL: u32 = 28;
pub const R_ARM_JUMP24: u32 = 29;
pub const R_ARM_THM_JUMP24: u32 = 30;
pub const R_ARM_TARGET1: u32 = 38;
pub const R_ARM_V4BX: u32 = 40;
pub const R_ARM_TARGET2: u32 = 41;
pub const R_ARM_PREL31: u32 = 42;
pub const R_ARM_MOVW_ABS_NC: u32 = 43;
pub const R_ARM_MOVT_ABS: u32 = 44;
pub const R_ARM_MOVW_PREL_NC: u32 = 45;
pub const R_ARM_MOVT_PREL: u32 = 46;
pub const R_ARM_THM_MOVW_ABS_NC: u32 = 47;
pub const R_ARM_THM_MOVT_ABS: u32 = 48;
pub const R_ARM_THM_MOVW_PREL_NC: u32 = 49;
pub const R_ARM_THM_MOVT_PREL: u32 = 50;
pub const R_ARM_THM_JUMP19: u32 = 51;
pub const R_ARM_TLS_GOTDESC: u32 = 90;
pub const R_ARM_TLS_CALL: u32 = 91;
pub const R_ARM_TLS_DESCSEQ: u32 = 92;
pub const R_ARM_THM_TLS_CALL: u32 = 93;
pub const R_ARM_GOT_PREL: u32 = 96;
pub const R_ARM_THM_JUMP11: u32 = 102;
pub const R_ARM_THM_JUMP8: u32 = 103;
pub const R_ARM_TLS_GD32: u32 = 104;
pub const R_ARM_TLS_LDM32: u32 = 105;
pub const R_ARM_TLS_LDO32: u32 = 106;
pub const R_ARM_TLS_IE32: u32 = 107;
pub const R_ARM_TLS_LE32: u32 = 108;
pub const R_ARM_THM_TLS_DESCSEQ16: u32 = 129;
pub const R_ARM_THM_TLS_DESCSEQ32: u32 = 130;

/// The unwind index table: 8-byte (function, unwind) pairs, SHF_LINK_ORDER
/// to the code they describe, found at run time through PT_ARM_EXIDX.
pub const SHT_ARM_EXIDX: u32 = 0x7000_0001;
pub const PT_ARM_EXIDX: u32 = 0x7000_0001;
/// An `.ARM.exidx` word saying the function cannot be unwound through.
pub const EXIDX_CANTUNWIND: u32 = 1;

pub const EF_ARM_EABIMASK: u32 = 0xff00_0000;
pub const EF_ARM_EABI_VER5: u32 = 0x0500_0000;
pub const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
pub const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;
pub const EF_ARM_BE8: u32 = 0x80_0000;

/// A relocation's name, for diagnostics.
pub fn rtype_name(rtype: u32) -> String {
    let name = match rtype {
        R_ARM_NONE => "R_ARM_NONE",
        R_ARM_PC24 => "R_ARM_PC24",
        bald_elf_types::R_ARM_ABS32 => "R_ARM_ABS32",
        R_ARM_REL32 => "R_ARM_REL32",
        R_ARM_ABS16 => "R_ARM_ABS16",
        R_ARM_ABS8 => "R_ARM_ABS8",
        R_ARM_THM_CALL => "R_ARM_THM_CALL",
        bald_elf_types::R_ARM_TLS_DESC => "R_ARM_TLS_DESC",
        bald_elf_types::R_ARM_TLS_DTPMOD32 => "R_ARM_TLS_DTPMOD32",
        bald_elf_types::R_ARM_TLS_DTPOFF32 => "R_ARM_TLS_DTPOFF32",
        bald_elf_types::R_ARM_TLS_TPOFF32 => "R_ARM_TLS_TPOFF32",
        bald_elf_types::R_ARM_COPY => "R_ARM_COPY",
        bald_elf_types::R_ARM_GLOB_DAT => "R_ARM_GLOB_DAT",
        bald_elf_types::R_ARM_JUMP_SLOT => "R_ARM_JUMP_SLOT",
        bald_elf_types::R_ARM_RELATIVE => "R_ARM_RELATIVE",
        bald_elf_types::R_ARM_IRELATIVE => "R_ARM_IRELATIVE",
        R_ARM_GOTOFF32 => "R_ARM_GOTOFF32",
        R_ARM_BASE_PREL => "R_ARM_BASE_PREL",
        R_ARM_GOT_BREL => "R_ARM_GOT_BREL",
        R_ARM_PLT32 => "R_ARM_PLT32",
        R_ARM_CALL => "R_ARM_CALL",
        R_ARM_JUMP24 => "R_ARM_JUMP24",
        R_ARM_THM_JUMP24 => "R_ARM_THM_JUMP24",
        R_ARM_TARGET1 => "R_ARM_TARGET1",
        R_ARM_V4BX => "R_ARM_V4BX",
        R_ARM_TARGET2 => "R_ARM_TARGET2",
        R_ARM_PREL31 => "R_ARM_PREL31",
        R_ARM_MOVW_ABS_NC => "R_ARM_MOVW_ABS_NC",
        R_ARM_MOVT_ABS => "R_ARM_MOVT_ABS",
        R_ARM_MOVW_PREL_NC => "R_ARM_MOVW_PREL_NC",
        R_ARM_MOVT_PREL => "R_ARM_MOVT_PREL",
        R_ARM_THM_MOVW_ABS_NC => "R_ARM_THM_MOVW_ABS_NC",
        R_ARM_THM_MOVT_ABS => "R_ARM_THM_MOVT_ABS",
        R_ARM_THM_MOVW_PREL_NC => "R_ARM_THM_MOVW_PREL_NC",
        R_ARM_THM_MOVT_PREL => "R_ARM_THM_MOVT_PREL",
        R_ARM_THM_JUMP19 => "R_ARM_THM_JUMP19",
        R_ARM_TLS_GOTDESC => "R_ARM_TLS_GOTDESC",
        R_ARM_TLS_CALL => "R_ARM_TLS_CALL",
        R_ARM_TLS_DESCSEQ => "R_ARM_TLS_DESCSEQ",
        R_ARM_THM_TLS_CALL => "R_ARM_THM_TLS_CALL",
        R_ARM_GOT_PREL => "R_ARM_GOT_PREL",
        R_ARM_THM_JUMP11 => "R_ARM_THM_JUMP11",
        R_ARM_THM_JUMP8 => "R_ARM_THM_JUMP8",
        R_ARM_TLS_GD32 => "R_ARM_TLS_GD32",
        R_ARM_TLS_LDM32 => "R_ARM_TLS_LDM32",
        R_ARM_TLS_LDO32 => "R_ARM_TLS_LDO32",
        R_ARM_TLS_IE32 => "R_ARM_TLS_IE32",
        R_ARM_TLS_LE32 => "R_ARM_TLS_LE32",
        R_ARM_THM_TLS_DESCSEQ16 => "R_ARM_THM_TLS_DESCSEQ16",
        R_ARM_THM_TLS_DESCSEQ32 => "R_ARM_THM_TLS_DESCSEQ32",
        other => return format!("R_ARM_<{other}>"),
    };
    name.into()
}

/// The shape of the field a relocation patches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    /// No field: a marker on an instruction (V4BX, NONE).
    None,
    /// A whole 32-bit word.
    Word,
    /// `PREL31`: the low 31 bits of a word; bit 31 belongs to the data.
    Prel31,
    /// ARM B/BL/BLX: a 24-bit word offset.
    ArmBranch,
    /// ARM MOVW/MOVT: imm4:imm12.
    ArmMov,
    /// Thumb-2 BL/BLX/B.W: S:I1:I2:imm10:imm11.
    ThumbBranch25,
    /// Thumb-2 conditional B.W: S:J2:J1:imm6:imm11.
    ThumbBranch21,
    /// Thumb-2 MOVW/MOVT: imm4:i:imm3:imm8.
    ThumbMov,
    /// Thumb B (16-bit): imm11.
    ThumbBranch12,
    /// Thumb B<cond> (16-bit): imm8.
    ThumbBranch9,
}

/// Which field a relocation type patches, or `None` for a type bald does not
/// carry out (the scan refuses those by name).
pub fn field(rtype: u32) -> Option<Field> {
    Some(match rtype {
        R_ARM_NONE | R_ARM_V4BX => Field::None,
        bald_elf_types::R_ARM_ABS32
        | R_ARM_REL32
        | R_ARM_BASE_PREL
        | R_ARM_GOTOFF32
        | R_ARM_GOT_PREL
        | R_ARM_GOT_BREL
        | R_ARM_TLS_GD32
        | R_ARM_TLS_LDM32
        | R_ARM_TLS_LDO32
        | R_ARM_TLS_IE32
        | R_ARM_TLS_LE32
        | R_ARM_TLS_GOTDESC
        | R_ARM_TARGET1
        | R_ARM_TARGET2 => Field::Word,
        R_ARM_PREL31 => Field::Prel31,
        R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PLT32 | R_ARM_TLS_CALL => Field::ArmBranch,
        R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS | R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL => Field::ArmMov,
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_TLS_CALL => Field::ThumbBranch25,
        R_ARM_THM_JUMP19 => Field::ThumbBranch21,
        R_ARM_THM_MOVW_ABS_NC
        | R_ARM_THM_MOVT_ABS
        | R_ARM_THM_MOVW_PREL_NC
        | R_ARM_THM_MOVT_PREL => Field::ThumbMov,
        R_ARM_THM_JUMP11 => Field::ThumbBranch12,
        R_ARM_THM_JUMP8 => Field::ThumbBranch9,
        _ => return None,
    })
}

impl Field {
    /// Bytes the field occupies.
    pub const fn width(self) -> usize {
        match self {
            Field::None => 0,
            Field::ThumbBranch12 | Field::ThumbBranch9 => 2,
            _ => 4,
        }
    }
    /// A 32-bit Thumb-2 instruction: two halfwords, not one word.
    pub const fn is_thumb32(self) -> bool {
        matches!(
            self,
            Field::ThumbBranch25 | Field::ThumbBranch21 | Field::ThumbMov
        )
    }
}

/// The bytes of a field as the word `encode` works on, from an object in
/// the given order: a Thumb-2 instruction is two halfwords with the first in
/// the low half. Little-endian, that is just the word; an armeb (BE32)
/// object stores each halfword big-endian, first one first.
#[inline(always)]
pub fn load<const BE: bool>(bytes: &[u8], field: Field) -> u32 {
    use bald_elf_byteorder::{get16, get32};
    match field.width() {
        0 => 0,
        2 => u32::from(get16::<BE>(bytes)),
        _ if BE && field.is_thumb32() => {
            u32::from(get16::<BE>(bytes)) | (u32::from(get16::<BE>(&bytes[2..])) << 16)
        }
        _ => get32::<BE>(bytes),
    }
}

/// Store a word `load` read (and `encode` rewrote) back into its field.
#[inline(always)]
pub fn store<const BE: bool>(bytes: &mut [u8], field: Field, word: u32) {
    use bald_elf_byteorder::{put16, put32};
    match field.width() {
        0 => {}
        2 => put16::<BE>(bytes, word as u16),
        _ if BE && field.is_thumb32() => {
            put16::<BE>(bytes, word as u16);
            put16::<BE>(&mut bytes[2..], (word >> 16) as u16);
        }
        _ => put32::<BE>(bytes, word),
    }
}

/// The implicit addend of a REL relocation, decoded from the bytes at `off`.
/// A type with no known field, or one that does not fit in `content`, reads
/// as zero; the scan refuses the former and the parser the latter.
pub fn rel_addend<const BE: bool>(rtype: u32, content: &[u8], off: usize) -> i64 {
    let Some(field) = field(rtype) else {
        return 0;
    };
    let Some(bytes) = off
        .checked_add(field.width())
        .and_then(|end| content.get(off..end))
    else {
        return 0;
    };
    encode::read(field, load::<BE>(bytes, field))
}

/// ICF's view of a relocated field: its width and the input bits that
/// survive application, as `load` reads them. Branches may be rewritten
/// between BL and BLX, so that bit is not part of what makes two functions
/// identical.
pub fn icf_field(rtype: u32) -> (usize, u64) {
    let Some(field) = field(rtype) else {
        return (0, 0);
    };
    let keep: u32 = match field {
        Field::None | Field::Word => 0,
        Field::Prel31 => 0x8000_0000,
        // cond:op, except where BL and BLX differ, and the calls that may
        // be rewritten into NOPs whole.
        Field::ArmBranch => 0,
        Field::ArmMov => 0xfff0_f000,
        Field::ThumbBranch25 => 0xf800 | (0xc000 << 16),
        Field::ThumbBranch21 => 0xfbc0 | (0xd000 << 16),
        Field::ThumbMov => 0xfbf0 | (0x8f00 << 16),
        Field::ThumbBranch12 => 0xf800,
        Field::ThumbBranch9 => 0xff00,
    };
    (field.width(), keep as u64)
}

/// Merge the ELF header flags of every input: all must be EABI version 5,
/// and none may disagree about the floating-point calling convention. The
/// output says hard-float when any input does, soft when any input does,
/// and neither when no input made a claim — as GNU ld writes it. A
/// big-endian link's shared libraries are BE8 images; its objects are BE32
/// until the link makes them BE8, which the caller then says.
pub fn merge_eflags<'a>(
    inputs: impl IntoIterator<Item = (&'a str, u32)>,
    big_endian: bool,
) -> Result<u32> {
    let mut float: Option<(&str, u32)> = None;
    for (name, flags) in inputs {
        if flags & EF_ARM_EABIMASK != EF_ARM_EABI_VER5 {
            return Err(bald_error::unsupported(format!(
                "{name}: ARM EABI version {} is not supported (only version 5)",
                flags >> 24
            )));
        }
        if flags & EF_ARM_BE8 != 0 && !big_endian {
            return Err(bald_error::unsupported(format!(
                "{name}: big-endian (BE8) ARM is not supported"
            )));
        }
        let abi = flags & (EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT);
        if abi == 0 {
            continue;
        }
        match float {
            Some((first, seen)) if seen != abi => {
                anyhow::bail!(
                    "{name} uses the {} floating-point ABI, but {first} uses the {}; \
                     VFP register arguments cannot be mixed with soft-float calls",
                    float_name(abi),
                    float_name(seen)
                );
            }
            Some(_) => {}
            None => float = Some((name, abi)),
        }
    }
    Ok(EF_ARM_EABI_VER5 | float.map_or(0, |(_, abi)| abi))
}

fn float_name(abi: u32) -> &'static str {
    if abi == EF_ARM_ABI_FLOAT_HARD {
        "hard-float"
    } else {
        "soft-float"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eflags_merge_rejects_mixed_float_abis() {
        let hard = EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD;
        let soft = EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT;
        assert_eq!(
            merge_eflags([("a.o", hard), ("b.o", EF_ARM_EABI_VER5)], false).unwrap(),
            hard
        );
        assert!(merge_eflags([("a.o", hard), ("b.o", soft)], false).is_err());
        assert!(merge_eflags([("a.o", 0x0400_0000)], false).is_err());
        let be8 = EF_ARM_EABI_VER5 | EF_ARM_BE8;
        assert!(merge_eflags([("libc.so", be8)], false).is_err());
        assert_eq!(
            merge_eflags([("libc.so", be8), ("a.o", hard)], true).unwrap(),
            hard
        );
    }
}
