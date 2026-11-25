//! 32-bit PowerPC (EM_PPC, big-endian, the SysV "secure PLT" ABI):
//! relocation numbers and names, the psABI's constants, and the code bald
//! synthesizes — PLT header and entries, IFUNC stubs and branch thunks —
//! after mold's `arch-ppc32.cc`
//! (<https://github.com/rui314/psabi/blob/main/ppc32.pdf>).
//!
//! The ISA has no PC-relative loads, so every stub finds itself with
//! `bcl 20,31,.+4` and reaches its `.got.plt` slot 16-bit half by half. None
//! relies on r30, the per-object `.got2` pointer `-fPIC` code keeps, which
//! is why one PLT entry serves every caller.
#![no_std]
#![forbid(unsafe_code)]

/// `.got.plt`'s address, where glibc's loader installs its resolver and link
/// map for lazy binding (the secure-PLT ABI's `_GLOBAL_OFFSET_TABLE_`).
pub const DT_PPC_GOT: i64 = 0x7000_0000;
/// Variant-1 TLS with PowerPC's biases: DTP-relative offsets count from
/// 0x8000 past the block's start (the thread pointer, r2, sits at 0x7000; see
/// `bald_elf_ppc64::TP_OFFSET`), so a 16-bit signed displacement reaches more
/// of it.
pub const DTP_OFFSET: u64 = 0x8000;

pub const R_PPC_NONE: u32 = 0;
pub const R_PPC_ADDR32: u32 = 1;
pub const R_PPC_ADDR24: u32 = 2;
pub const R_PPC_ADDR16: u32 = 3;
pub const R_PPC_ADDR16_LO: u32 = 4;
pub const R_PPC_ADDR16_HI: u32 = 5;
pub const R_PPC_ADDR16_HA: u32 = 6;
pub const R_PPC_ADDR14: u32 = 7;
pub const R_PPC_ADDR14_BRTAKEN: u32 = 8;
pub const R_PPC_ADDR14_BRNTAKEN: u32 = 9;
pub const R_PPC_REL24: u32 = 10;
pub const R_PPC_REL14: u32 = 11;
pub const R_PPC_REL14_BRTAKEN: u32 = 12;
pub const R_PPC_REL14_BRNTAKEN: u32 = 13;
pub const R_PPC_GOT16: u32 = 14;
pub const R_PPC_GOT16_LO: u32 = 15;
pub const R_PPC_GOT16_HI: u32 = 16;
pub const R_PPC_GOT16_HA: u32 = 17;
/// A call through the PLT. Its addend is the offset of r30 from the
/// caller's `.got2` (0x8000 under `-fPIC`), which only GNU ld's per-object
/// call stubs use.
pub const R_PPC_PLTREL24: u32 = 18;
pub const R_PPC_COPY: u32 = 19;
pub const R_PPC_GLOB_DAT: u32 = 20;
pub const R_PPC_JMP_SLOT: u32 = 21;
pub const R_PPC_RELATIVE: u32 = 22;
/// A `bl` that must not go through the PLT (`@local`).
pub const R_PPC_LOCAL24PC: u32 = 23;
pub const R_PPC_UADDR32: u32 = 24;
pub const R_PPC_UADDR16: u32 = 25;
pub const R_PPC_REL32: u32 = 26;
pub const R_PPC_PLT32: u32 = 27;
pub const R_PPC_PLTREL32: u32 = 28;
pub const R_PPC_PLT16_LO: u32 = 29;
pub const R_PPC_PLT16_HI: u32 = 30;
pub const R_PPC_PLT16_HA: u32 = 31;
pub const R_PPC_SDAREL16: u32 = 32;
pub const R_PPC_SECTOFF: u32 = 33;
pub const R_PPC_SECTOFF_LO: u32 = 34;
pub const R_PPC_SECTOFF_HI: u32 = 35;
pub const R_PPC_SECTOFF_HA: u32 = 36;
pub const R_PPC_ADDR30: u32 = 37;
pub const R_PPC_TLS: u32 = 67;
pub const R_PPC_DTPMOD32: u32 = 68;
pub const R_PPC_TPREL16: u32 = 69;
pub const R_PPC_TPREL16_LO: u32 = 70;
pub const R_PPC_TPREL16_HI: u32 = 71;
pub const R_PPC_TPREL16_HA: u32 = 72;
pub const R_PPC_TPREL32: u32 = 73;
pub const R_PPC_DTPREL16: u32 = 74;
pub const R_PPC_DTPREL16_LO: u32 = 75;
pub const R_PPC_DTPREL16_HI: u32 = 76;
pub const R_PPC_DTPREL16_HA: u32 = 77;
pub const R_PPC_DTPREL32: u32 = 78;
pub const R_PPC_GOT_TLSGD16: u32 = 79;
pub const R_PPC_GOT_TLSGD16_LO: u32 = 80;
pub const R_PPC_GOT_TLSGD16_HI: u32 = 81;
pub const R_PPC_GOT_TLSGD16_HA: u32 = 82;
pub const R_PPC_GOT_TLSLD16: u32 = 83;
pub const R_PPC_GOT_TLSLD16_LO: u32 = 84;
pub const R_PPC_GOT_TLSLD16_HI: u32 = 85;
pub const R_PPC_GOT_TLSLD16_HA: u32 = 86;
pub const R_PPC_GOT_TPREL16: u32 = 87;
pub const R_PPC_GOT_TPREL16_LO: u32 = 88;
pub const R_PPC_GOT_TPREL16_HI: u32 = 89;
pub const R_PPC_GOT_TPREL16_HA: u32 = 90;
pub const R_PPC_GOT_DTPREL16: u32 = 91;
pub const R_PPC_GOT_DTPREL16_LO: u32 = 92;
pub const R_PPC_GOT_DTPREL16_HI: u32 = 93;
pub const R_PPC_GOT_DTPREL16_HA: u32 = 94;
pub const R_PPC_TLSGD: u32 = 95;
pub const R_PPC_TLSLD: u32 = 96;
pub const R_PPC_PLTSEQ: u32 = 119;
pub const R_PPC_PLTCALL: u32 = 120;
pub const R_PPC_REL16DX_HA: u32 = 246;
pub const R_PPC_IRELATIVE: u32 = 248;
pub const R_PPC_REL16: u32 = 249;
pub const R_PPC_REL16_LO: u32 = 250;
pub const R_PPC_REL16_HI: u32 = 251;
pub const R_PPC_REL16_HA: u32 = 252;

/// Bytes of the PLT header (the lazy resolver's entry) and of each PLT
/// entry. An IFUNC stub is an entry's size too.
pub const PLT_HEADER_SIZE: u64 = 64;
pub const PLT_ENTRY_SIZE: u64 = 36;
/// `nop` (`ori 0,0,0`), the code fill between functions.
pub const NOP: u32 = 0x6000_0000;
/// How far `bl` reaches: a signed 26-bit byte offset.
pub const BRANCH_RANGE: i64 = 1 << 25;

/// The split immediate of POWER9 `addpcis`, excluding opcode/register bits;
/// `R_PPC_REL16DX_HA` and `R_PPC64_REL16DX_HA` both write it.
#[inline]
pub const fn rel16dx_ha(value: u64) -> u32 {
    let h = ha(value) as u32;
    (h & 0xffc1) | ((h & 0x3e) << 15)
}
/// The halves of a 32-bit value as `addis`/`addi` pairs take them: `ha`
/// rounds up when the low half, added as a signed value, would borrow.
#[inline]
pub const fn lo(v: u64) -> u16 {
    v as u16
}
#[inline]
pub const fn hi(v: u64) -> u16 {
    (v >> 16) as u16
}
#[inline]
pub const fn ha(v: u64) -> u16 {
    (v.wrapping_add(0x8000) >> 16) as u16
}

/// `mflr r0; bcl 20,31,.+4; mflr r12; mtlr r0`: r12 = this address + 8, LR
/// kept. Every stub opens with it.
const SELF_ADDRESS: [u32; 4] = [0x7c08_02a6, 0x429f_0005, 0x7d88_02a6, 0x7c08_03a6];

fn store(out: &mut [u8], words: &[u32]) {
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
}

/// The PLT header: `.got.plt` slots point here until bound. The entry that
/// jumped here left its slot's address in r11; the slot's index times 12 is
/// its `.rela.plt` record's offset, which glibc's `_dl_runtime_resolve`
/// takes in r11, with the link map in r12. The loader keeps its resolver in
/// `.got.plt[1]` and the link map in `.got.plt[2]`.
pub fn plt_header(plt: u64, got_plt: u64) -> [u8; PLT_HEADER_SIZE as usize] {
    // r12 = .got.plt + 12, the first slot, from the header's address + 8.
    let offset = got_plt.wrapping_add(12).wrapping_sub(plt + 8);
    let mut out = [0; PLT_HEADER_SIZE as usize];
    let mut words = [NOP; 16];
    words[..4].copy_from_slice(&SELF_ADDRESS);
    words[4..12].copy_from_slice(&[
        0x3d8c_0000 | u32::from(ha(offset)), // addis r12, r12, offset@ha
        0x398c_0000 | u32::from(lo(offset)), // addi r12, r12, offset@l
        0x7d6c_5850,                         // subf r11, r12, r11
        0x1d6b_0003,                         // mulli r11, r11, 3
        0x800c_fff8,                         // lwz r0, -8(r12)
        0x7c09_03a6,                         // mtctr r0
        0x818c_fffc,                         // lwz r12, -4(r12)
        0x4e80_0420,                         // bctr
    ]);
    store(&mut out, &words);
    out
}

/// A stub at `at` that jumps to the address held in the word at `slot`: a
/// PLT entry (its `.got.plt` slot), an IFUNC stub (its `.igot` slot), or a
/// thunk to a function bound through the PLT. r11 is left holding the
/// slot's address, which the PLT header needs.
pub fn load_stub(at: u64, slot: u64) -> [u8; PLT_ENTRY_SIZE as usize] {
    let mut out = address_stub::<{ PLT_ENTRY_SIZE as usize }>(at, slot);
    store(
        &mut out[24..],
        &[
            0x818b_0000, // lwz r12, 0(r11)
            0x7d89_03a6, // mtctr r12
            0x4e80_0420, // bctr
        ],
    );
    out
}

/// Bytes of a range-extension thunk: mold's, without its trailing `nop`.
pub const THUNK_SIZE: u64 = 32;

/// A range-extension thunk at `at` that jumps to `target`, the callee or its
/// PLT entry, from anywhere in the address space.
pub fn branch_stub(at: u64, target: u64) -> [u8; THUNK_SIZE as usize] {
    let mut out = address_stub::<{ THUNK_SIZE as usize }>(at, target);
    store(
        &mut out[24..],
        &[
            0x7d69_03a6, // mtctr r11
            0x4e80_0420, // bctr
        ],
    );
    out
}

fn address_stub<const N: usize>(at: u64, target: u64) -> [u8; N] {
    let offset = target.wrapping_sub(at + 8);
    let mut out = [0; N];
    store(&mut out, &SELF_ADDRESS);
    store(
        &mut out[16..],
        &[
            0x3d6c_0000 | u32::from(ha(offset)), // addis r11, r12, offset@ha
            0x396b_0000 | u32::from(lo(offset)), // addi r11, r11, offset@l
        ],
    );
    out
}

/// ICF's view of a relocated field: its width and the mask of the bits
/// relocation leaves alone, as a big-endian value. Branches keep their
/// opcode and AA/LK bits, conditional ones their BO/BI fields too.
pub fn icf_field(kind: u32) -> (usize, u64) {
    match kind {
        R_PPC_ADDR24 | R_PPC_REL24 | R_PPC_PLTREL24 | R_PPC_LOCAL24PC => (4, 0xfc00_0003),
        R_PPC_ADDR14
        | R_PPC_ADDR14_BRTAKEN
        | R_PPC_ADDR14_BRNTAKEN
        | R_PPC_REL14
        | R_PPC_REL14_BRTAKEN
        | R_PPC_REL14_BRNTAKEN => (4, 0xffff_0003),
        R_PPC_ADDR30 => (4, 3),
        R_PPC_REL16DX_HA => (4, 0xffe0_003e),
        R_PPC_ADDR32 | R_PPC_UADDR32 | R_PPC_REL32 | R_PPC_PLT32 | R_PPC_PLTREL32 | R_PPC_DTPREL32 | R_PPC_TPREL32 => {
            (4, 0)
        }
        R_PPC_ADDR16..=R_PPC_ADDR16_HA
        | R_PPC_GOT16..=R_PPC_GOT16_HA
        | R_PPC_UADDR16
        | R_PPC_PLT16_LO..=R_PPC_SECTOFF_HA
        | R_PPC_TPREL16..=R_PPC_TPREL16_HA
        | R_PPC_DTPREL16..=R_PPC_DTPREL16_HA
        | R_PPC_GOT_TLSGD16..=R_PPC_GOT_DTPREL16_HA
        | R_PPC_REL16..=R_PPC_REL16_HA => (2, 0),
        // TLS and inline-PLT markers carry no field.
        _ => (0, 0),
    }
}

pub fn rtype_name(rtype: u32) -> Option<&'static str> {
    #[rustfmt::skip]
    const NAMES: bald_indexed_names::IndexedNames<76> =
        bald_indexed_names::IndexedNames::new(concat!(
            "R_PPC_NONE\0", "R_PPC_ADDR32\0", "R_PPC_ADDR24\0",
            "R_PPC_ADDR16\0", "R_PPC_ADDR16_LO\0", "R_PPC_ADDR16_HI\0",
            "R_PPC_ADDR16_HA\0", "R_PPC_ADDR14\0", "R_PPC_ADDR14_BRTAKEN\0",
            "R_PPC_ADDR14_BRNTAKEN\0", "R_PPC_REL24\0", "R_PPC_REL14\0",
            "R_PPC_REL14_BRTAKEN\0", "R_PPC_REL14_BRNTAKEN\0", "R_PPC_GOT16\0",
            "R_PPC_GOT16_LO\0", "R_PPC_GOT16_HI\0", "R_PPC_GOT16_HA\0",
            "R_PPC_PLTREL24\0", "R_PPC_COPY\0", "R_PPC_GLOB_DAT\0",
            "R_PPC_JMP_SLOT\0", "R_PPC_RELATIVE\0", "R_PPC_LOCAL24PC\0",
            "R_PPC_UADDR32\0", "R_PPC_UADDR16\0", "R_PPC_REL32\0",
            "R_PPC_PLT32\0", "R_PPC_PLTREL32\0", "R_PPC_PLT16_LO\0",
            "R_PPC_PLT16_HI\0", "R_PPC_PLT16_HA\0", "R_PPC_SDAREL16\0",
            "R_PPC_SECTOFF\0", "R_PPC_SECTOFF_LO\0", "R_PPC_SECTOFF_HI\0",
            "R_PPC_SECTOFF_HA\0", "R_PPC_ADDR30\0", "R_PPC_TLS\0",
            "R_PPC_DTPMOD32\0", "R_PPC_TPREL16\0", "R_PPC_TPREL16_LO\0",
            "R_PPC_TPREL16_HI\0", "R_PPC_TPREL16_HA\0", "R_PPC_TPREL32\0",
            "R_PPC_DTPREL16\0", "R_PPC_DTPREL16_LO\0", "R_PPC_DTPREL16_HI\0",
            "R_PPC_DTPREL16_HA\0", "R_PPC_DTPREL32\0", "R_PPC_GOT_TLSGD16\0",
            "R_PPC_GOT_TLSGD16_LO\0", "R_PPC_GOT_TLSGD16_HI\0", "R_PPC_GOT_TLSGD16_HA\0",
            "R_PPC_GOT_TLSLD16\0", "R_PPC_GOT_TLSLD16_LO\0", "R_PPC_GOT_TLSLD16_HI\0",
            "R_PPC_GOT_TLSLD16_HA\0", "R_PPC_GOT_TPREL16\0", "R_PPC_GOT_TPREL16_LO\0",
            "R_PPC_GOT_TPREL16_HI\0", "R_PPC_GOT_TPREL16_HA\0", "R_PPC_GOT_DTPREL16\0",
            "R_PPC_GOT_DTPREL16_LO\0", "R_PPC_GOT_DTPREL16_HI\0", "R_PPC_GOT_DTPREL16_HA\0",
            "R_PPC_TLSGD\0", "R_PPC_TLSLD\0", "R_PPC_PLTSEQ\0",
            "R_PPC_PLTCALL\0", "R_PPC_IRELATIVE\0", "R_PPC_REL16\0",
            "R_PPC_REL16_LO\0", "R_PPC_REL16_HI\0", "R_PPC_REL16_HA\0", "R_PPC_REL16DX_HA\0",
        ));
    NAMES.get(match rtype {
        R_PPC_NONE => 0,
        R_PPC_ADDR32 => 1,
        R_PPC_ADDR24 => 2,
        R_PPC_ADDR16 => 3,
        R_PPC_ADDR16_LO => 4,
        R_PPC_ADDR16_HI => 5,
        R_PPC_ADDR16_HA => 6,
        R_PPC_ADDR14 => 7,
        R_PPC_ADDR14_BRTAKEN => 8,
        R_PPC_ADDR14_BRNTAKEN => 9,
        R_PPC_REL24 => 10,
        R_PPC_REL14 => 11,
        R_PPC_REL14_BRTAKEN => 12,
        R_PPC_REL14_BRNTAKEN => 13,
        R_PPC_GOT16 => 14,
        R_PPC_GOT16_LO => 15,
        R_PPC_GOT16_HI => 16,
        R_PPC_GOT16_HA => 17,
        R_PPC_PLTREL24 => 18,
        R_PPC_COPY => 19,
        R_PPC_GLOB_DAT => 20,
        R_PPC_JMP_SLOT => 21,
        R_PPC_RELATIVE => 22,
        R_PPC_LOCAL24PC => 23,
        R_PPC_UADDR32 => 24,
        R_PPC_UADDR16 => 25,
        R_PPC_REL32 => 26,
        R_PPC_PLT32 => 27,
        R_PPC_PLTREL32 => 28,
        R_PPC_PLT16_LO => 29,
        R_PPC_PLT16_HI => 30,
        R_PPC_PLT16_HA => 31,
        R_PPC_SDAREL16 => 32,
        R_PPC_SECTOFF => 33,
        R_PPC_SECTOFF_LO => 34,
        R_PPC_SECTOFF_HI => 35,
        R_PPC_SECTOFF_HA => 36,
        R_PPC_ADDR30 => 37,
        R_PPC_TLS => 38,
        R_PPC_DTPMOD32 => 39,
        R_PPC_TPREL16 => 40,
        R_PPC_TPREL16_LO => 41,
        R_PPC_TPREL16_HI => 42,
        R_PPC_TPREL16_HA => 43,
        R_PPC_TPREL32 => 44,
        R_PPC_DTPREL16 => 45,
        R_PPC_DTPREL16_LO => 46,
        R_PPC_DTPREL16_HI => 47,
        R_PPC_DTPREL16_HA => 48,
        R_PPC_DTPREL32 => 49,
        R_PPC_GOT_TLSGD16 => 50,
        R_PPC_GOT_TLSGD16_LO => 51,
        R_PPC_GOT_TLSGD16_HI => 52,
        R_PPC_GOT_TLSGD16_HA => 53,
        R_PPC_GOT_TLSLD16 => 54,
        R_PPC_GOT_TLSLD16_LO => 55,
        R_PPC_GOT_TLSLD16_HI => 56,
        R_PPC_GOT_TLSLD16_HA => 57,
        R_PPC_GOT_TPREL16 => 58,
        R_PPC_GOT_TPREL16_LO => 59,
        R_PPC_GOT_TPREL16_HI => 60,
        R_PPC_GOT_TPREL16_HA => 61,
        R_PPC_GOT_DTPREL16 => 62,
        R_PPC_GOT_DTPREL16_LO => 63,
        R_PPC_GOT_DTPREL16_HI => 64,
        R_PPC_GOT_DTPREL16_HA => 65,
        R_PPC_TLSGD => 66,
        R_PPC_TLSLD => 67,
        R_PPC_PLTSEQ => 68,
        R_PPC_PLTCALL => 69,
        R_PPC_IRELATIVE => 70,
        R_PPC_REL16 => 71,
        R_PPC_REL16_LO => 72,
        R_PPC_REL16_HI => 73,
        R_PPC_REL16_HA => 74,
        R_PPC_REL16DX_HA => 75,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(bytes: &[u8], index: usize) -> u32 {
        u32::from_be_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    }

    #[test]
    fn stubs_match_mold_encodings() {
        // mold's printf$plt at 0x210444 loading .got.plt slot 0x230714.
        let entry = load_stub(0x21_0444, 0x23_0714);
        assert_eq!(word(&entry, 4), 0x3d6c_0002);
        assert_eq!(word(&entry, 5), 0x396b_02c8);
        assert_eq!(word(&entry, 8), 0x4e80_0420);
        // Its header at 0x2103e0 with .got.plt at 0x230704.
        let header = plt_header(0x21_03e0, 0x23_0704);
        assert_eq!(word(&header, 4), 0x3d8c_0002);
        assert_eq!(word(&header, 5), 0x398c_0328);
        assert_eq!(word(&header, 15), NOP);
        // A backwards thunk borrows into the high half.
        let thunk = branch_stub(0x1_0000, 0x8000);
        assert_eq!(word(&thunk, 4), 0x3d6c_ffff);
        assert_eq!(word(&thunk, 5), 0x396b_7ff8);
    }

    #[test]
    fn high_adjusted_halves_carry_the_signed_low_half() {
        for v in [0u64, 0x7fff, 0x8000, 0x1_7fff, 0x1_8000, 0xffff_8000] {
            let rebuilt = (u32::from(ha(v)) << 16).wrapping_add(lo(v) as i16 as i32 as u32);
            assert_eq!(rebuilt, v as u32);
        }
        assert_eq!(hi(0x1234_8000), 0x1234);
    }

    #[test]
    fn names_follow_the_numbering() {
        assert_eq!(rtype_name(R_PPC_PLTREL24), Some("R_PPC_PLTREL24"));
        assert_eq!(rtype_name(R_PPC_REL16_HA), Some("R_PPC_REL16_HA"));
        assert_eq!(rtype_name(200), None);
    }
}
