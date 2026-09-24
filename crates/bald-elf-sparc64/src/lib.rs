//! SPARC V9 (EM_SPARCV9, ELFCLASS64, big-endian, RELA) definitions:
//! relocation numbers and names, header flags, and the shapes of the PLT
//! that mold's `arch-sparc64.cc` and the psABI describe.
//!
//! SPARC keeps its instruction fields in whole 32-bit words: `sethi` takes
//! the high 22 bits of a value, the arithmetic and memory forms a signed
//! 13-bit immediate, `call` a 30-bit word displacement. A relocation ORs its
//! field into a word the assembler left zero there.
//!
//! One relocation type, `R_SPARC_OLO10`, carries a second addend in the
//! upper 24 bits of `r_info`'s type word, so a type read from a record must
//! go through [`r_type`] before it is compared, and [`type_data`] recovers
//! that addend. The transcoded record keeps both, so `-r` and
//! `--emit-relocs` copy it through unchanged.

pub const EM_SPARCV9: u16 = 43;

/// e_flags: the memory model (TSO 0, PSO 1, RMO 2) and the UltraSPARC /
/// HAL instruction-set extensions.
pub const EF_SPARCV9_MM: u32 = 3;
pub const EF_SPARC_SUN_US1: u32 = 0x200;
pub const EF_SPARC_HAL_R1: u32 = 0x400;
pub const EF_SPARC_SUN_US3: u32 = 0x800;

/// A symbol naming an application register (`.register %g2, #scratch`):
/// its value is the register number, not an address, and an undefined one
/// asks nothing of the link.
pub const STT_SPARC_REGISTER: u8 = 13;
/// A `.dynamic` entry GNU ld writes per register symbol; nothing reads it.
pub const DT_SPARC_REGISTER: i64 = 0x7000_0001;

pub const R_SPARC_NONE: u32 = 0;
pub const R_SPARC_8: u32 = 1;
pub const R_SPARC_16: u32 = 2;
pub const R_SPARC_32: u32 = 3;
pub const R_SPARC_DISP8: u32 = 4;
pub const R_SPARC_DISP16: u32 = 5;
pub const R_SPARC_DISP32: u32 = 6;
pub const R_SPARC_WDISP30: u32 = 7;
pub const R_SPARC_WDISP22: u32 = 8;
pub const R_SPARC_HI22: u32 = 9;
pub const R_SPARC_22: u32 = 10;
pub const R_SPARC_13: u32 = 11;
pub const R_SPARC_LO10: u32 = 12;
pub const R_SPARC_GOT10: u32 = 13;
pub const R_SPARC_GOT13: u32 = 14;
pub const R_SPARC_GOT22: u32 = 15;
pub const R_SPARC_PC10: u32 = 16;
pub const R_SPARC_PC22: u32 = 17;
pub const R_SPARC_WPLT30: u32 = 18;
pub const R_SPARC_COPY: u32 = 19;
pub const R_SPARC_GLOB_DAT: u32 = 20;
pub const R_SPARC_JMP_SLOT: u32 = 21;
pub const R_SPARC_RELATIVE: u32 = 22;
pub const R_SPARC_UA32: u32 = 23;
pub const R_SPARC_PLT32: u32 = 24;
pub const R_SPARC_HIPLT22: u32 = 25;
pub const R_SPARC_LOPLT10: u32 = 26;
pub const R_SPARC_PCPLT32: u32 = 27;
pub const R_SPARC_PCPLT22: u32 = 28;
pub const R_SPARC_PCPLT10: u32 = 29;
pub const R_SPARC_10: u32 = 30;
pub const R_SPARC_11: u32 = 31;
pub const R_SPARC_64: u32 = 32;
pub const R_SPARC_OLO10: u32 = 33;
pub const R_SPARC_HH22: u32 = 34;
pub const R_SPARC_HM10: u32 = 35;
pub const R_SPARC_LM22: u32 = 36;
pub const R_SPARC_PC_HH22: u32 = 37;
pub const R_SPARC_PC_HM10: u32 = 38;
pub const R_SPARC_PC_LM22: u32 = 39;
pub const R_SPARC_WDISP16: u32 = 40;
pub const R_SPARC_WDISP19: u32 = 41;
pub const R_SPARC_7: u32 = 43;
pub const R_SPARC_5: u32 = 44;
pub const R_SPARC_6: u32 = 45;
pub const R_SPARC_DISP64: u32 = 46;
pub const R_SPARC_PLT64: u32 = 47;
pub const R_SPARC_HIX22: u32 = 48;
pub const R_SPARC_LOX10: u32 = 49;
pub const R_SPARC_H44: u32 = 50;
pub const R_SPARC_M44: u32 = 51;
pub const R_SPARC_L44: u32 = 52;
pub const R_SPARC_REGISTER: u32 = 53;
pub const R_SPARC_UA64: u32 = 54;
pub const R_SPARC_UA16: u32 = 55;
pub const R_SPARC_TLS_GD_HI22: u32 = 56;
pub const R_SPARC_TLS_GD_LO10: u32 = 57;
pub const R_SPARC_TLS_GD_ADD: u32 = 58;
pub const R_SPARC_TLS_GD_CALL: u32 = 59;
pub const R_SPARC_TLS_LDM_HI22: u32 = 60;
pub const R_SPARC_TLS_LDM_LO10: u32 = 61;
pub const R_SPARC_TLS_LDM_ADD: u32 = 62;
pub const R_SPARC_TLS_LDM_CALL: u32 = 63;
pub const R_SPARC_TLS_LDO_HIX22: u32 = 64;
pub const R_SPARC_TLS_LDO_LOX10: u32 = 65;
pub const R_SPARC_TLS_LDO_ADD: u32 = 66;
pub const R_SPARC_TLS_IE_HI22: u32 = 67;
pub const R_SPARC_TLS_IE_LO10: u32 = 68;
pub const R_SPARC_TLS_IE_LD: u32 = 69;
pub const R_SPARC_TLS_IE_LDX: u32 = 70;
pub const R_SPARC_TLS_IE_ADD: u32 = 71;
pub const R_SPARC_TLS_LE_HIX22: u32 = 72;
pub const R_SPARC_TLS_LE_LOX10: u32 = 73;
pub const R_SPARC_TLS_DTPMOD32: u32 = 74;
pub const R_SPARC_TLS_DTPMOD64: u32 = 75;
pub const R_SPARC_TLS_DTPOFF32: u32 = 76;
pub const R_SPARC_TLS_DTPOFF64: u32 = 77;
pub const R_SPARC_TLS_TPOFF32: u32 = 78;
pub const R_SPARC_TLS_TPOFF64: u32 = 79;
pub const R_SPARC_GOTDATA_HIX22: u32 = 80;
pub const R_SPARC_GOTDATA_LOX10: u32 = 81;
pub const R_SPARC_GOTDATA_OP_HIX22: u32 = 82;
pub const R_SPARC_GOTDATA_OP_LOX10: u32 = 83;
pub const R_SPARC_GOTDATA_OP: u32 = 84;
pub const R_SPARC_SIZE32: u32 = 86;
pub const R_SPARC_JMP_IREL: u32 = 248;
pub const R_SPARC_IRELATIVE: u32 = 249;

/// The relocation type proper: the low byte of the type word.
#[inline(always)]
pub const fn r_type(rtype: u32) -> u32 {
    rtype & 0xff
}

/// `R_SPARC_OLO10`'s second addend: the upper 24 bits of the type word,
/// added to the low ten bits of `S + A`.
#[inline(always)]
pub const fn type_data(rtype: u32) -> u32 {
    rtype >> 8
}

/// A SPARC relocation's name, for diagnostics.
pub fn rtype_name(rtype: u32) -> String {
    const NAMES: [&str; 87] = [
        "R_SPARC_NONE",
        "R_SPARC_8",
        "R_SPARC_16",
        "R_SPARC_32",
        "R_SPARC_DISP8",
        "R_SPARC_DISP16",
        "R_SPARC_DISP32",
        "R_SPARC_WDISP30",
        "R_SPARC_WDISP22",
        "R_SPARC_HI22",
        "R_SPARC_22",
        "R_SPARC_13",
        "R_SPARC_LO10",
        "R_SPARC_GOT10",
        "R_SPARC_GOT13",
        "R_SPARC_GOT22",
        "R_SPARC_PC10",
        "R_SPARC_PC22",
        "R_SPARC_WPLT30",
        "R_SPARC_COPY",
        "R_SPARC_GLOB_DAT",
        "R_SPARC_JMP_SLOT",
        "R_SPARC_RELATIVE",
        "R_SPARC_UA32",
        "R_SPARC_PLT32",
        "R_SPARC_HIPLT22",
        "R_SPARC_LOPLT10",
        "R_SPARC_PCPLT32",
        "R_SPARC_PCPLT22",
        "R_SPARC_PCPLT10",
        "R_SPARC_10",
        "R_SPARC_11",
        "R_SPARC_64",
        "R_SPARC_OLO10",
        "R_SPARC_HH22",
        "R_SPARC_HM10",
        "R_SPARC_LM22",
        "R_SPARC_PC_HH22",
        "R_SPARC_PC_HM10",
        "R_SPARC_PC_LM22",
        "R_SPARC_WDISP16",
        "R_SPARC_WDISP19",
        "R_SPARC_GLOB_JMP",
        "R_SPARC_7",
        "R_SPARC_5",
        "R_SPARC_6",
        "R_SPARC_DISP64",
        "R_SPARC_PLT64",
        "R_SPARC_HIX22",
        "R_SPARC_LOX10",
        "R_SPARC_H44",
        "R_SPARC_M44",
        "R_SPARC_L44",
        "R_SPARC_REGISTER",
        "R_SPARC_UA64",
        "R_SPARC_UA16",
        "R_SPARC_TLS_GD_HI22",
        "R_SPARC_TLS_GD_LO10",
        "R_SPARC_TLS_GD_ADD",
        "R_SPARC_TLS_GD_CALL",
        "R_SPARC_TLS_LDM_HI22",
        "R_SPARC_TLS_LDM_LO10",
        "R_SPARC_TLS_LDM_ADD",
        "R_SPARC_TLS_LDM_CALL",
        "R_SPARC_TLS_LDO_HIX22",
        "R_SPARC_TLS_LDO_LOX10",
        "R_SPARC_TLS_LDO_ADD",
        "R_SPARC_TLS_IE_HI22",
        "R_SPARC_TLS_IE_LO10",
        "R_SPARC_TLS_IE_LD",
        "R_SPARC_TLS_IE_LDX",
        "R_SPARC_TLS_IE_ADD",
        "R_SPARC_TLS_LE_HIX22",
        "R_SPARC_TLS_LE_LOX10",
        "R_SPARC_TLS_DTPMOD32",
        "R_SPARC_TLS_DTPMOD64",
        "R_SPARC_TLS_DTPOFF32",
        "R_SPARC_TLS_DTPOFF64",
        "R_SPARC_TLS_TPOFF32",
        "R_SPARC_TLS_TPOFF64",
        "R_SPARC_GOTDATA_HIX22",
        "R_SPARC_GOTDATA_LOX10",
        "R_SPARC_GOTDATA_OP_HIX22",
        "R_SPARC_GOTDATA_OP_LOX10",
        "R_SPARC_GOTDATA_OP",
        "R_SPARC_H34",
        "R_SPARC_SIZE32",
    ];
    let kind = r_type(rtype);
    match kind {
        R_SPARC_JMP_IREL => "R_SPARC_JMP_IREL".to_string(),
        R_SPARC_IRELATIVE => "R_SPARC_IRELATIVE".to_string(),
        _ => NAMES
            .get(kind as usize)
            .map_or_else(|| format!("R_SPARC_<{kind}>"), |name| (*name).to_string()),
    }
}

/// Merge the inputs' header flags as GNU ld does: the most restrictive
/// memory model (TSO is 0) and the union of the extension bits, which may
/// not mix UltraSPARC and HAL code.
pub fn merge_eflags(flags: impl IntoIterator<Item = u32>) -> Result<u32, &'static str> {
    const EXT: u32 = EF_SPARC_SUN_US1 | EF_SPARC_HAL_R1 | EF_SPARC_SUN_US3;
    let mut model = None::<u32>;
    let mut ext = 0;
    for f in flags {
        if f & !(EF_SPARCV9_MM | EXT) != 0 {
            return Err("unknown SPARC ELF header flags");
        }
        let mm = f & EF_SPARCV9_MM;
        model = Some(model.map_or(mm, |m| m.min(mm)));
        ext |= f & EXT;
    }
    if ext & EF_SPARC_HAL_R1 != 0 && ext & (EF_SPARC_SUN_US1 | EF_SPARC_SUN_US3) != 0 {
        return Err("cannot link UltraSPARC-specific code with HAL-specific code");
    }
    Ok(model.unwrap_or(0) | ext)
}

/// ICF's view of a relocated field: its width and the mask of the bits
/// relocation leaves alone (as a big-endian value). The instruction forms
/// keep their opcode and registers; a TLS form the writer may replace with
/// another instruction preserves nothing.
pub fn icf_field(kind: u32) -> (usize, u64) {
    match r_type(kind) {
        R_SPARC_8 | R_SPARC_DISP8 => (1, 0),
        R_SPARC_16 | R_SPARC_UA16 | R_SPARC_DISP16 => (2, 0),
        R_SPARC_32 | R_SPARC_UA32 | R_SPARC_DISP32 | R_SPARC_PLT32 | R_SPARC_PCPLT32
        | R_SPARC_SIZE32 | R_SPARC_TLS_DTPOFF32 => (4, 0),
        R_SPARC_64 | R_SPARC_UA64 | R_SPARC_DISP64 | R_SPARC_PLT64 | R_SPARC_REGISTER
        | R_SPARC_TLS_DTPOFF64 => (8, 0),
        R_SPARC_WDISP30 | R_SPARC_WPLT30 => (4, 0xc000_0000),
        R_SPARC_HI22
        | R_SPARC_22
        | R_SPARC_GOT22
        | R_SPARC_PC22
        | R_SPARC_HIPLT22
        | R_SPARC_PCPLT22
        | R_SPARC_LM22
        | R_SPARC_HH22
        | R_SPARC_PC_HH22
        | R_SPARC_PC_LM22
        | R_SPARC_HIX22
        | R_SPARC_H44
        | R_SPARC_WDISP22
        | R_SPARC_TLS_GD_HI22
        | R_SPARC_TLS_LDM_HI22
        | R_SPARC_TLS_LDO_HIX22
        | R_SPARC_TLS_IE_HI22
        | R_SPARC_TLS_LE_HIX22
        | R_SPARC_GOTDATA_HIX22
        | R_SPARC_GOTDATA_OP_HIX22 => (4, 0xffc0_0000),
        R_SPARC_LO10
        | R_SPARC_10
        | R_SPARC_GOT10
        | R_SPARC_PC10
        | R_SPARC_LOPLT10
        | R_SPARC_PCPLT10
        | R_SPARC_HM10
        | R_SPARC_PC_HM10
        | R_SPARC_M44
        | R_SPARC_TLS_LDM_LO10
        | R_SPARC_TLS_LDO_LOX10
        | R_SPARC_TLS_IE_LO10 => (4, 0xffff_fc00),
        R_SPARC_13
        | R_SPARC_GOT13
        | R_SPARC_OLO10
        | R_SPARC_LOX10
        | R_SPARC_TLS_LE_LOX10
        | R_SPARC_GOTDATA_LOX10
        | R_SPARC_GOTDATA_OP_LOX10 => (4, 0xffff_e000),
        R_SPARC_L44 => (4, 0xffff_f000),
        R_SPARC_11 => (4, 0xffff_f800),
        R_SPARC_7 => (4, 0xffff_ff80),
        R_SPARC_6 => (4, 0xffff_ffc0),
        R_SPARC_5 => (4, 0xffff_ffe0),
        R_SPARC_WDISP19 => (4, 0xfff8_0000),
        R_SPARC_WDISP16 => (4, 0xffcf_c000),
        // Replaced whole by a TLS relaxation.
        R_SPARC_TLS_GD_LO10 | R_SPARC_TLS_GD_ADD | R_SPARC_TLS_GD_CALL | R_SPARC_TLS_LDM_ADD
        | R_SPARC_TLS_LDM_CALL | R_SPARC_GOTDATA_OP => (4, 0),
        _ => (0, 0),
    }
}

/// `nop` (`sethi 0, %g0`).
pub const NOP: u32 = 0x0100_0000;

/// `.plt` opens with four 32-byte entries the loader fills with its lazy
/// resolver (`.PLT0`, `.PLT1`, ...): the linker leaves them zero.
pub const PLT_HEADER_SIZE: u64 = 128;
/// A small PLT entry: `sethi (. - .PLT0), %g1; ba,a %xcc, .PLT1` and six
/// `nop`s the loader overwrites with a jump to the bound target.
pub const PLT_ENTRY_SIZE: u64 = 32;
/// How many small entries fit before `.plt` passes the 1 MiB reach of their
/// branch to `.PLT1`; later ones are large.
pub const NUM_SMALL_PLT: u64 = (0x10_0000 - PLT_HEADER_SIZE) / PLT_ENTRY_SIZE;
/// Large entries come in blocks of this many 24-byte stubs followed by as
/// many 8-byte data words, so a stub reaches its word with a 13-bit `ldx`.
const LARGE_BLOCK: u64 = 160;

/// Bytes of `.plt` for `count` entries. A block of large entries takes 32
/// bytes per entry too, so the formula does not change past the split.
pub const fn plt_size(count: u64) -> u64 {
    PLT_HEADER_SIZE + count * PLT_ENTRY_SIZE
}

/// Offset in `.plt` of entry `index`'s code: what its canonical address and
/// its lazy `JMP_SLOT` name.
pub const fn plt_entry_offset(index: u64) -> u64 {
    if index < NUM_SMALL_PLT {
        return PLT_HEADER_SIZE + index * PLT_ENTRY_SIZE;
    }
    let i = index - NUM_SMALL_PLT;
    0x10_0000 + (i / LARGE_BLOCK) * LARGE_BLOCK * 32 + (i % LARGE_BLOCK) * 24
}

/// Offset in `.plt` of large entry `index`'s data word, in a `.plt` of
/// `count` entries (the last block may be short, which moves its words).
pub const fn plt_data_offset(index: u64, count: u64) -> u64 {
    let i = index - NUM_SMALL_PLT;
    let block = i / LARGE_BLOCK;
    let rest = count - NUM_SMALL_PLT - block * LARGE_BLOCK;
    let stubs = if rest < LARGE_BLOCK {
        rest
    } else {
        LARGE_BLOCK
    };
    0x10_0000 + block * LARGE_BLOCK * 32 + stubs * 24 + (i % LARGE_BLOCK) * 8
}

/// A small entry at `entry`, in a `.plt` at `plt`: `sethi` carries the
/// entry's offset, from which the resolver finds its relocation, and
/// `ba,a` branches to `.PLT1`.
pub const fn small_plt_entry(plt: u64, entry: u64) -> [u32; 8] {
    let back = plt.wrapping_add(PLT_ENTRY_SIZE).wrapping_sub(entry + 4);
    [
        0x0300_0000 | (entry.wrapping_sub(plt) as u32 & 0x3f_ffff), // sethi (. - .PLT0), %g1
        0x3068_0000 | ((back >> 2) as u32 & 0x7_ffff),              // ba,a %xcc, .PLT1
        NOP,
        NOP,
        NOP,
        NOP,
        NOP,
        NOP,
    ]
}

/// A large entry at `entry` whose data word is at `data`: it loads the
/// word, a distance from its own `call`, and jumps there. The word starts
/// as the distance to `.PLT0`, the loader's resolver, which rewrites it.
pub const fn large_plt_entry(entry: u64, data: u64) -> [u32; 6] {
    let call = entry + 4;
    [
        0x8a10_000f, // mov  %o7, %g5
        0x4000_0002, // call . + 8
        NOP,
        0xc25b_e000 | (data.wrapping_sub(call) as u32 & 0x1fff), // ldx [%o7 + .ptr], %g1
        0x83c3_c001,                                             // jmpl %o7 + %g1, %g1
        0x9e10_0005,                                             // mov  %g5, %o7
    ]
}

/// Bytes of `.iplt` for `count` IFUNCs: a 16-byte canonical stub each,
/// then a 32-byte body each (see [`iplt_stub`]).
pub const fn iplt_size(count: u64) -> u64 {
    count * 48
}

/// IFUNC `index`'s two pieces, for `count` IFUNCs in an `.iplt` at `iplt`
/// whose `.igot` slot is at `slot`. SPARC has no PC-relative load, so a stub
/// finds its slot the way mold's PLT-GOT entry does, with `call . + 8`, and
/// that needs more than the 16 bytes a canonical stub has: the stub saves
/// `%o7` and calls its body, which loads the slot relative to itself.
/// Returns (stub offset, stub words, body offset, body words).
pub fn iplt_stub(iplt: u64, count: u64, index: u64, slot: u64) -> (u64, [u32; 4], u64, [u32; 8]) {
    let stub = index * 16;
    let body = count * 16 + index * 32;
    let to_body = body.wrapping_sub(stub + 4);
    let data = slot.wrapping_sub(iplt + body);
    (
        stub,
        [
            0x8a10_000f,                                         // mov  %o7, %g5
            0x4000_0000 | ((to_body >> 2) as u32 & 0x3fff_ffff), // call body
            NOP,
            0, // unreached: the body returns to the caller
        ],
        body,
        [
            0x4000_0002, // call . + 8
            0xc25b_e018, // ldx  [%o7 + 24], %g1
            0xc25b_c001, // ldx  [%o7 + %g1], %g1
            0x81c0_4000, // jmp  %g1
            0x9e10_0005, // mov  %g5, %o7
            NOP,
            (data >> 32) as u32, // .xword slot - body
            data as u32,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_type_words() {
        assert_eq!(rtype_name(R_SPARC_WDISP30), "R_SPARC_WDISP30");
        assert_eq!(rtype_name(R_SPARC_SIZE32), "R_SPARC_SIZE32");
        assert_eq!(rtype_name(R_SPARC_IRELATIVE), "R_SPARC_IRELATIVE");
        // OLO10 with a second addend of 0x10 in the upper type bits.
        let olo10 = (0x10 << 8) | R_SPARC_OLO10;
        assert_eq!(r_type(olo10), R_SPARC_OLO10);
        assert_eq!(type_data(olo10), 0x10);
        assert_eq!(rtype_name(olo10), "R_SPARC_OLO10");
    }

    #[test]
    fn eflags_take_the_strictest_model() {
        assert_eq!(merge_eflags([2, 0x200 | 1]), Ok(0x201));
        assert_eq!(merge_eflags([]), Ok(0));
        assert!(merge_eflags([0x400, 0x200]).is_err());
        assert!(merge_eflags([0x1000]).is_err());
    }

    #[test]
    fn plt_split_and_blocks() {
        assert_eq!(NUM_SMALL_PLT, 32764);
        assert_eq!(plt_entry_offset(0), 128);
        assert_eq!(plt_entry_offset(NUM_SMALL_PLT - 1), 0x10_0000 - 32);
        assert_eq!(plt_entry_offset(NUM_SMALL_PLT), 0x10_0000);
        assert_eq!(plt_entry_offset(NUM_SMALL_PLT + 161), 0x10_0000 + 5120 + 24);
        // A full block: 160 stubs, then their words.
        let count = NUM_SMALL_PLT + 200;
        assert_eq!(plt_data_offset(NUM_SMALL_PLT, count), 0x10_0000 + 160 * 24);
        // The short last block of 40.
        assert_eq!(
            plt_data_offset(NUM_SMALL_PLT + 161, count),
            0x10_0000 + 5120 + 40 * 24 + 8
        );
        assert_eq!(plt_size(count), 0x10_0000 + 200 * 32);
        // The ldx reach: the first stub of a full block to its word.
        let reach = plt_data_offset(NUM_SMALL_PLT, count) - (0x10_0000 + 4);
        assert!(reach < 0x1000);
    }

    #[test]
    fn small_entry_matches_gnu_ld() {
        // GNU ld's entry at 0x300180 in a .plt at 0x300100.
        let words = small_plt_entry(0x30_0100, 0x30_0180);
        assert_eq!(words[0], 0x0300_0080);
        assert_eq!(words[1], 0x306f_ffe7);
    }
}
