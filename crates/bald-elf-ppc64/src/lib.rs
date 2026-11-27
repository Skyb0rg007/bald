#![no_std]
#![forbid(unsafe_code)]

pub mod field;
pub mod patch;

/// Decode a thunk's aligned address and shape. The low two bits encode
/// TOC (0), PC-relative (1 or forced 3), and r2-saving (forced 2) thunks.
/// Keeping tags below the address preserves high-half kernel targets.
pub const fn thunk_parts(key: u64) -> (u64, u64) {
    (key & !3, if key & 1 != 0 { 1 } else { key & 2 })
}

/// One ppc64 ABI and byte order. Writers are generic over both, so the
/// common little-endian ELFv2 path needs no byte-order branches.
pub trait Abi: Copy + 'static {
    /// ELFv1: functions are called through descriptors, and the TOC save
    /// slot is `40(r1)`.
    const V1: bool;
    /// The instruction a caller's `nop` becomes to reload r2 after a call
    /// that left this module.
    const RESTORE_R2: u32 = if Self::V1 { LD_R2_40_R1 } else { LD_R2_24_R1 };
    fn get16(b: &[u8]) -> u16;
    fn put16(b: &mut [u8], v: u16);
    fn get32(b: &[u8]) -> u32;
    fn put32(b: &mut [u8], v: u32);
    fn put64(b: &mut [u8], v: u64);
}

/// Little-endian ELFv2.
#[derive(Clone, Copy)]
pub struct V2;
/// Big-endian ELFv1.
#[derive(Clone, Copy)]
pub struct V1;

impl Abi for V2 {
    const V1: bool = false;
    #[inline(always)]
    fn get16(b: &[u8]) -> u16 {
        u16::from_le_bytes([b[0], b[1]])
    }
    #[inline(always)]
    fn put16(b: &mut [u8], v: u16) {
        b[..2].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    fn get32(b: &[u8]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    #[inline(always)]
    fn put32(b: &mut [u8], v: u32) {
        b[..4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    fn put64(b: &mut [u8], v: u64) {
        b[..8].copy_from_slice(&v.to_le_bytes());
    }
}

impl Abi for V1 {
    const V1: bool = true;
    #[inline(always)]
    fn get16(b: &[u8]) -> u16 {
        u16::from_be_bytes([b[0], b[1]])
    }
    #[inline(always)]
    fn put16(b: &mut [u8], v: u16) {
        b[..2].copy_from_slice(&v.to_be_bytes());
    }
    #[inline(always)]
    fn get32(b: &[u8]) -> u32 {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
    #[inline(always)]
    fn put32(b: &mut [u8], v: u32) {
        b[..4].copy_from_slice(&v.to_be_bytes());
    }
    #[inline(always)]
    fn put64(b: &mut [u8], v: u64) {
        b[..8].copy_from_slice(&v.to_be_bytes());
    }
}

/// Big-endian ELFv2: ELFv2 call rules with big-endian fields.
#[derive(Clone, Copy)]
pub struct V2Be;
impl Abi for V2Be {
    const V1: bool = false;
    #[inline(always)]
    fn get16(b: &[u8]) -> u16 {
        V1::get16(b)
    }
    #[inline(always)]
    fn put16(b: &mut [u8], v: u16) {
        V1::put16(b, v);
    }
    #[inline(always)]
    fn get32(b: &[u8]) -> u32 {
        V1::get32(b)
    }
    #[inline(always)]
    fn put32(b: &mut [u8], v: u32) {
        V1::put32(b, v);
    }
    #[inline(always)]
    fn put64(b: &mut [u8], v: u64) {
        V1::put64(b, v);
    }
}

/// st_other bits 5-7: where a function's local entry point sits relative to
/// its global one. 0 means the two coincide and r2 is preserved; 1 means
/// they coincide but the function does not preserve r2 (Power10 code that
/// uses it as a scratch register); 2-6 give an offset of `1 << value` bytes,
/// the size of the global entry's TOC-pointer setup; 7 is reserved.
const STO_PPC64_LOCAL_SHIFT: u8 = 5;
pub const STO_PPC64_LOCAL_MASK: u8 = 0xe0;

/// Where the loader finds the lazy-binding stubs: 32 bytes before the first
/// one. glibc points `.plt` slot `i` at `DT_PPC64_GLINK + 32 + 4 * i`.
pub const DT_PPC64_GLINK: i64 = 0x7000_0000;
/// The optimizations the object's PLT stubs make that the loader must allow
/// for (`__tls_get_addr_opt`, local-entry calls). bald makes none, and says
/// so with a zero, as GNU ld and lld do for such a link.
pub const DT_PPC64_OPT: i64 = 0x7000_0003;
/// `DT_PPC64_OPT` bit: calls may arrive with another TOC pointer in r2 (or,
/// from Power10 code, none), so glibc binds no PLT call to a local entry.
pub const PPC64_OPT_MULTI_TOC: u64 = 2;

pub const R_PPC64_NONE: u32 = 0;
pub const R_PPC64_ADDR32: u32 = 1;
pub const R_PPC64_ADDR24: u32 = 2;
pub const R_PPC64_ADDR16: u32 = 3;
pub const R_PPC64_ADDR16_LO: u32 = 4;
pub const R_PPC64_ADDR16_HI: u32 = 5;
pub const R_PPC64_ADDR16_HA: u32 = 6;
pub const R_PPC64_ADDR14: u32 = 7;
pub const R_PPC64_ADDR14_BRTAKEN: u32 = 8;
pub const R_PPC64_ADDR14_BRNTAKEN: u32 = 9;
pub const R_PPC64_REL24: u32 = 10;
pub const R_PPC64_REL14: u32 = 11;
pub const R_PPC64_REL14_BRTAKEN: u32 = 12;
pub const R_PPC64_REL14_BRNTAKEN: u32 = 13;
pub const R_PPC64_GOT16: u32 = 14;
pub const R_PPC64_GOT16_LO: u32 = 15;
pub const R_PPC64_GOT16_HI: u32 = 16;
pub const R_PPC64_GOT16_HA: u32 = 17;
pub const R_PPC64_COPY: u32 = 19;
pub const R_PPC64_GLOB_DAT: u32 = 20;
pub const R_PPC64_JMP_SLOT: u32 = 21;
pub const R_PPC64_RELATIVE: u32 = 22;
pub const R_PPC64_REL32: u32 = 26;
pub const R_PPC64_PLT16_LO: u32 = 29;
pub const R_PPC64_PLT16_HI: u32 = 30;
pub const R_PPC64_PLT16_HA: u32 = 31;
pub const R_PPC64_ADDR16_HIGHER: u32 = 39;
pub const R_PPC64_ADDR16_HIGHERA: u32 = 40;
pub const R_PPC64_ADDR16_HIGHEST: u32 = 41;
pub const R_PPC64_ADDR16_HIGHESTA: u32 = 42;
pub const R_PPC64_REL64: u32 = 44;
pub const R_PPC64_TOC16: u32 = 47;
pub const R_PPC64_TOC16_LO: u32 = 48;
pub const R_PPC64_TOC16_HI: u32 = 49;
pub const R_PPC64_TOC16_HA: u32 = 50;
pub const R_PPC64_ADDR16_DS: u32 = 56;
pub const R_PPC64_ADDR16_LO_DS: u32 = 57;
pub const R_PPC64_GOT16_DS: u32 = 58;
pub const R_PPC64_GOT16_LO_DS: u32 = 59;
pub const R_PPC64_PLT16_LO_DS: u32 = 60;
pub const R_PPC64_TOC16_DS: u32 = 63;
pub const R_PPC64_TOC16_LO_DS: u32 = 64;
pub const R_PPC64_TLS: u32 = 67;
pub const R_PPC64_DTPMOD64: u32 = 68;
pub const R_PPC64_TPREL16: u32 = 69;
pub const R_PPC64_TPREL16_LO: u32 = 70;
pub const R_PPC64_TPREL16_HI: u32 = 71;
pub const R_PPC64_TPREL16_HA: u32 = 72;
pub const R_PPC64_TPREL64: u32 = 73;
pub const R_PPC64_DTPREL16: u32 = 74;
pub const R_PPC64_DTPREL16_LO: u32 = 75;
pub const R_PPC64_DTPREL16_HI: u32 = 76;
pub const R_PPC64_DTPREL16_HA: u32 = 77;
pub const R_PPC64_DTPREL64: u32 = 78;
pub const R_PPC64_GOT_TLSGD16: u32 = 79;
pub const R_PPC64_GOT_TLSGD16_LO: u32 = 80;
pub const R_PPC64_GOT_TLSGD16_HI: u32 = 81;
pub const R_PPC64_GOT_TLSGD16_HA: u32 = 82;
pub const R_PPC64_GOT_TLSLD16: u32 = 83;
pub const R_PPC64_GOT_TLSLD16_LO: u32 = 84;
pub const R_PPC64_GOT_TLSLD16_HI: u32 = 85;
pub const R_PPC64_GOT_TLSLD16_HA: u32 = 86;
pub const R_PPC64_GOT_TPREL16_DS: u32 = 87;
pub const R_PPC64_GOT_TPREL16_LO_DS: u32 = 88;
pub const R_PPC64_GOT_TPREL16_HI: u32 = 89;
pub const R_PPC64_GOT_TPREL16_HA: u32 = 90;
pub const R_PPC64_GOT_DTPREL16_DS: u32 = 91;
pub const R_PPC64_GOT_DTPREL16_LO_DS: u32 = 92;
pub const R_PPC64_GOT_DTPREL16_HI: u32 = 93;
pub const R_PPC64_GOT_DTPREL16_HA: u32 = 94;
pub const R_PPC64_TPREL16_DS: u32 = 95;
pub const R_PPC64_TPREL16_LO_DS: u32 = 96;
pub const R_PPC64_TPREL16_HIGHER: u32 = 97;
pub const R_PPC64_TPREL16_HIGHERA: u32 = 98;
pub const R_PPC64_TPREL16_HIGHEST: u32 = 99;
pub const R_PPC64_TPREL16_HIGHESTA: u32 = 100;
pub const R_PPC64_DTPREL16_DS: u32 = 101;
pub const R_PPC64_DTPREL16_LO_DS: u32 = 102;
pub const R_PPC64_DTPREL16_HIGHER: u32 = 103;
pub const R_PPC64_DTPREL16_HIGHERA: u32 = 104;
pub const R_PPC64_DTPREL16_HIGHEST: u32 = 105;
pub const R_PPC64_DTPREL16_HIGHESTA: u32 = 106;
pub const R_PPC64_TLSGD: u32 = 107;
pub const R_PPC64_TLSLD: u32 = 108;
pub const R_PPC64_ADDR16_HIGH: u32 = 110;
pub const R_PPC64_ADDR16_HIGHA: u32 = 111;
pub const R_PPC64_TPREL16_HIGH: u32 = 112;
pub const R_PPC64_TPREL16_HIGHA: u32 = 113;
pub const R_PPC64_DTPREL16_HIGH: u32 = 114;
pub const R_PPC64_DTPREL16_HIGHA: u32 = 115;
pub const R_PPC64_REL24_NOTOC: u32 = 116;
/// Power9-compatible TOC-less call, emitted by GNU as for `bl symbol@notoc`.
pub const R_PPC64_REL24_P9NOTOC: u32 = 124;
pub const R_PPC64_ENTRY: u32 = 118;
pub const R_PPC64_PLTSEQ: u32 = 119;
pub const R_PPC64_PLTCALL: u32 = 120;
pub const R_PPC64_PLTSEQ_NOTOC: u32 = 121;
pub const R_PPC64_PLTCALL_NOTOC: u32 = 122;
pub const R_PPC64_PCREL_OPT: u32 = 123;
pub const R_PPC64_D34: u32 = 128;
pub const R_PPC64_D34_LO: u32 = 129;
pub const R_PPC64_D34_HI30: u32 = 130;
pub const R_PPC64_D34_HA30: u32 = 131;
pub const R_PPC64_ADDR16_HIGHER34: u32 = 136;
pub const R_PPC64_ADDR16_HIGHERA34: u32 = 137;
pub const R_PPC64_ADDR16_HIGHEST34: u32 = 138;
pub const R_PPC64_ADDR16_HIGHESTA34: u32 = 139;
pub const R_PPC64_REL16DX_HA: u32 = 246;
pub const R_PPC64_PCREL34: u32 = 132;
pub const R_PPC64_GOT_PCREL34: u32 = 133;
pub const R_PPC64_PLT_PCREL34: u32 = 134;
pub const R_PPC64_PLT_PCREL34_NOTOC: u32 = 135;
pub const R_PPC64_TPREL34: u32 = 146;
pub const R_PPC64_DTPREL34: u32 = 147;
pub const R_PPC64_GOT_TLSGD_PCREL34: u32 = 148;
pub const R_PPC64_GOT_TLSLD_PCREL34: u32 = 149;
pub const R_PPC64_GOT_TPREL_PCREL34: u32 = 150;
/// ELFv1's IFUNC relocation for a descriptor slot: the loader calls the
/// resolver and copies the descriptor it returns.
pub const R_PPC64_JMP_IREL: u32 = 247;
pub const R_PPC64_IRELATIVE: u32 = 248;
pub const R_PPC64_REL16: u32 = 249;
pub const R_PPC64_REL16_LO: u32 = 250;
pub const R_PPC64_REL16_HI: u32 = 251;
pub const R_PPC64_REL16_HA: u32 = 252;

pub const NOP: u32 = 0x6000_0000;
/// `cror 15, 15, 15` and `cror 31, 31, 31`, which GCC once emitted in place
/// of a call's `nop`.
pub const CROR_15: u32 = 0x4def_7b82;
pub const CROR_31: u32 = 0x4fff_fb82;
/// `std r2, 24(r1)`: a call stub parks the caller's TOC pointer in the
/// ELFv2 TOC save slot of the caller's frame.
pub const STD_R2_24_R1: u32 = 0xf841_0018;
/// `ld r2, 24(r1)`: what the `nop` after a call through a stub becomes, so
/// the caller gets its own TOC pointer back.
const LD_R2_24_R1: u32 = 0xe841_0018;
/// ELFv1's TOC save slot is `40(r1)`.
pub const STD_R2_40_R1: u32 = 0xf841_0028;
const LD_R2_40_R1: u32 = 0xe841_0028;
pub const MTCTR_R12: u32 = 0x7d89_03a6;
pub const BCTR: u32 = 0x4e80_0420;
/// `add r3, r3, r13`: a general-dynamic call relaxed to initial-exec.
pub const ADD_R3_R3_R13: u32 = 0x7c63_6a14;
pub const ADDIS_R3_R13: u32 = 0x3c6d_0000;
pub const ADDI_R3_R3: u32 = 0x3863_0000;
/// `ld r3, 0(rA)`; rA comes from the instruction it replaces.
pub const LD_R3: u32 = 0xe860_0000;
/// `paddi r3, r13, 0, 0` and `pld r3, 0(0), 1`, prefix word first.
pub const PADDI_R3_R13: (u32, u32) = (0x0600_0000, 0x386d_0000);
pub const PLD_R3_PCREL: (u32, u32) = (0x0410_0000, 0xe460_0000);

/// Whether the short r2-saving thunk at `at`, `std r2, 24(r1); b x`,
/// reaches `target` with its `b`. The long form, which reaches through r2
/// as a TOC caller's long branch does, takes two thunk slots (as mold's
/// 24-byte thunks do).
#[inline]
pub fn save_r2_branch_reaches(at: u64, target: u64) -> bool {
    let v = target.wrapping_sub(at + 4) as i64;
    (-(1 << 25)..(1 << 25)).contains(&v)
}

/// Inputs shared by exact thunk sizing and instruction emission.
#[derive(Clone, Copy)]
pub struct ThunkPolicy {
    pub save_restore: Option<u64>,
    pub toc: u64,
    pub power10: bool,
}

/// Conservative distance threshold; the actual TOC displacement is checked too.
pub const FAR_THUNK: u64 = 1 << 30;

#[inline]
pub fn thunk_is_far(at: u64, target: u64) -> bool {
    at.abs_diff(target) >= FAR_THUNK
}

/// `r12 = r2 + v` for any 64-bit `v`: `lis r12, v@highest; ori r12, r12,
/// v@higher; sldi r12, r12, 32; oris r12, r12, v@h; ori r12, r12, v@l;
/// add r12, r12, r2`.
pub const fn r12_from_toc64(v: u64) -> [u32; 6] {
    [
        0x3d80_0000 | highest(v) as u32,
        0x618c_0000 | higher(v) as u32,
        0x798c_07c6,
        0x658c_0000 | hi(v) as u32,
        0x618c_0000 | lo(v) as u32,
        0x7d8c_1214,
    ]
}

/// Does an `@ha`/`@l` pair reach `v`?
#[inline]
pub const fn fits_ha(v: i64) -> bool {
    let v = v.wrapping_add(0x8000);
    v >= i32::MIN as i64 && v <= i32::MAX as i64
}

/// The TP bias of variant-1 TLS on PowerPC: r13 points 0x7000 past the start
/// of the thread's first TLS block, so a signed 16-bit offset reaches 4 KiB of
/// the runtime's data before it and 60 KiB of the block.
pub const TP_OFFSET: u64 = 0x7000;
/// The DTP bias: `__tls_get_addr` returns 0x8000 past the block's start for
/// an in-module offset of zero.
pub const DTP_OFFSET: u64 = 0x8000;
/// Absolute fields narrower than a pointer, including address-building halves.
#[inline]
pub fn absolute_field(kind: u32) -> bool {
    absolute34(kind)
        || matches!(kind, R_PPC64_ADDR32 | R_PPC64_ADDR16..=R_PPC64_ADDR16_HA
        | R_PPC64_ADDR16_HIGHER..=R_PPC64_ADDR16_HIGHESTA
        | R_PPC64_ADDR16_HIGH | R_PPC64_ADDR16_HIGHA | R_PPC64_ADDR16_DS | R_PPC64_ADDR16_LO_DS)
}
/// Absolute address fields introduced with prefixed 34-bit immediates.
#[inline]
pub fn absolute34(kind: u32) -> bool {
    matches!(kind, R_PPC64_D34..=R_PPC64_D34_HA30 | R_PPC64_ADDR16_HIGHER34..=R_PPC64_ADDR16_HIGHESTA34)
}
/// A slice above the low 34 bits, with carry from the signed low part.
#[inline]
pub fn field34(kind: u32, value: u64) -> u64 {
    let value = if matches!(kind, R_PPC64_D34_HA30 | R_PPC64_ADDR16_HIGHERA34 | R_PPC64_ADDR16_HIGHESTA34) {
        value.wrapping_add(1 << 33)
    } else {
        value
    };
    value
        >> match kind {
            R_PPC64_D34_HI30 | R_PPC64_D34_HA30 | R_PPC64_ADDR16_HIGHER34 | R_PPC64_ADDR16_HIGHERA34 => 34,
            R_PPC64_ADDR16_HIGHEST34 | R_PPC64_ADDR16_HIGHESTA34 => 50,
            _ => 0,
        }
}
/// The TOC pointer (`.TOC.`, what r2 holds) is `.got` + 0x8000, so a 16-bit
/// signed displacement from r2 reaches the first 64 KiB of the TOC.
pub const TOC_BIAS: u64 = 0x8000;

#[inline(always)]
pub const fn lo(v: u64) -> u16 {
    v as u16
}
#[inline(always)]
pub const fn hi(v: u64) -> u16 {
    (v >> 16) as u16
}
#[inline(always)]
pub const fn ha(v: u64) -> u16 {
    (v.wrapping_add(0x8000) >> 16) as u16
}
#[inline(always)]
pub const fn higher(v: u64) -> u16 {
    (v >> 32) as u16
}
#[inline(always)]
pub const fn highera(v: u64) -> u16 {
    (v.wrapping_add(0x8000) >> 32) as u16
}
#[inline(always)]
pub const fn highest(v: u64) -> u16 {
    (v >> 48) as u16
}
#[inline(always)]
pub const fn highesta(v: u64) -> u16 {
    (v.wrapping_add(0x8000) >> 48) as u16
}

/// Bytes from a function's global entry point to its local one, from its
/// st_other; `None` for the reserved encoding 7.
#[inline]
pub const fn local_entry_offset(st_other: u8) -> Option<u64> {
    match (st_other & STO_PPC64_LOCAL_MASK) >> STO_PPC64_LOCAL_SHIFT {
        0 | 1 => Some(0),
        7 => None,
        n => Some(1 << n),
    }
}

/// Does a function with this st_other expect r2 to hold its TOC pointer on
/// entry through its local entry point? Power10 code (encodings 0 and 1)
/// addresses data PC-relatively and does not.
#[inline]
pub const fn uses_toc(st_other: u8) -> bool {
    (st_other & STO_PPC64_LOCAL_MASK) >> STO_PPC64_LOCAL_SHIFT > 1
}

/// Does a function with this st_other return with the caller's r2 intact?
/// Only encoding 1 says it may not.
#[inline]
pub const fn preserves_r2(st_other: u8) -> bool {
    (st_other & STO_PPC64_LOCAL_MASK) >> STO_PPC64_LOCAL_SHIFT != 1
}

/// Store a 34-bit displacement into a Power10 prefixed instruction: the high
/// 18 bits in the prefix word, the low 16 in the suffix. Both words are in
/// the ABI's byte order in `pair`, prefix first.
#[inline]
pub fn patch34<A: Abi>(pair: &mut [u8], v: u64) {
    let prefix = A::get32(&pair[..4]);
    let suffix = A::get32(&pair[4..8]);
    A::put32(&mut pair[..4], (prefix & 0xfffc_0000) | ((v >> 16) as u32 & 0x3_ffff));
    A::put32(&mut pair[4..8], (suffix & 0xffff_0000) | (v as u32 & 0xffff));
}

/// Rewrite a PC-relative `pld rt, sym@got@pcrel` into `paddi rt, sym@pcrel`,
/// keeping its registers and displacement: lld's GOT relaxation. Any other
/// instruction is left as it is and gives `false`.
pub fn pld_to_paddi<A: Abi>(pair: &mut [u8]) -> bool {
    let prefix = A::get32(&pair[..4]);
    let suffix = A::get32(&pair[4..8]);
    if prefix & 0xff10_0000 != 0x0410_0000 || suffix & 0xfc00_0000 != 0xe400_0000 {
        return false;
    }
    A::put32(&mut pair[..4], (prefix & 0x00ff_ffff) | 0x0600_0000);
    A::put32(&mut pair[4..8], (suffix & 0x03ff_ffff) | 0x3800_0000);
    true
}

/// Does a 34-bit signed displacement hold `v`?
#[inline]
pub const fn fits34(v: i64) -> bool {
    v >= -(1 << 33) && v < (1 << 33)
}

/// The D-form (or DS-form, with its low bits) twin of an X-form
/// load/store/add, for initial-exec → local-exec: `lwzx rt, ra, r13` names
/// its thread-local through the `R_PPC64_TLS` marker, and becomes
/// `lwz rt, x@tprel@l(ra)` once the offset is a link-time constant. Returns
/// the new primary opcode bits and whether the displacement is DS-scaled.
pub const fn tls_d_form(insn: u32) -> Option<(u32, bool)> {
    if insn >> 26 != 31 {
        return None;
    }
    let (op, ds) = match (insn >> 1) & 0x3ff {
        87 => (34, false),  // lbzx -> lbz
        279 => (40, false), // lhzx -> lhz
        343 => (42, false), // lhax -> lha
        23 => (32, false),  // lwzx -> lwz
        535 => (48, false), // lfsx -> lfs
        599 => (50, false), // lfdx -> lfd
        215 => (38, false), // stbx -> stb
        407 => (44, false), // sthx -> sth
        151 => (36, false), // stwx -> stw
        663 => (52, false), // stfsx -> stfs
        727 => (54, false), // stfdx -> stfd
        266 => (14, false), // add -> addi
        21 => (58, true),   // ldx -> ld
        149 => (62, true),  // stdx -> std
        // lwax -> lwa: DS-form 58 with the low bits selecting lwa.
        341 => return Some(((58 << 26) | 2, true)),
        _ => return None,
    };
    Some((op << 26, ds))
}

/// `.plt` layout. The section starts with the eight-byte tail every call
/// stub branches to (`mtctr r12; bctr`), then the 52-byte lazy-binding
/// resolver, then one `b resolver` per entry — the glink stubs the loader
/// points each `.plt` slot at until it binds it, found through
/// `DT_PPC64_GLINK` — and after that, 16-byte aligned, the call stubs:
/// `std r2, 24(r1); addis r12, r2, slot@toc@ha; ld r12, slot@toc@l(r12);
/// b tail`, whose `bl` callers reload r2 from the frame afterwards.
pub const PLT_TAIL: u64 = 0;
pub const PLT_RESOLVER: u64 = 8;
const PLT_RESOLVER_SIZE: u64 = 52;
pub const PLT_GLINK: u64 = PLT_RESOLVER + PLT_RESOLVER_SIZE;

/// Bytes ahead of the first call stub in a PLT of `count` entries.
pub const fn plt_header_size(count: u64) -> u64 {
    (PLT_GLINK + 4 * count).next_multiple_of(16)
}

/// After the call stubs, `.plt` repeats them for Power10 callers
/// (`R_PPC64_REL24_NOTOC`), which keep no TOC pointer in r2: each loads its
/// slot PC-relatively (`pld r12, slot@pcrel; mtctr r12; bctr`) and saves
/// nothing. A caller that never uses one leaves it unexecuted, so it needs
/// no Power10 processor. The offset from a call stub to its twin, in a PLT of
/// `count` entries:
pub const fn plt_notoc_shift(count: u64) -> u64 {
    16 * count
}

/// `.iplt` holds three stubs per IFUNC. First the one that is the IFUNC's
/// address, which any caller may reach through a pointer — from any module,
/// with any r2 — so it finds its slot without r2 or Power10 instructions:
/// `mflr r0; bl tail; .quad slot - here`, the shared tail reading the
/// displacement through the link register. Then the call stubs of a TOC
/// caller and their shared tail, the PLT stubs' shape; then the Power10
/// twins. The offsets from the first to the other two, for `count` IFUNCs:
pub const fn iplt_toc_shift(count: u64) -> u64 {
    16 * count + 32
}
pub const fn iplt_notoc_shift(count: u64) -> u64 {
    32 * count + 48
}
pub const fn iplt_size(count: u64) -> u64 {
    48 * count + 48
}

/// ELFv1's `.plt` has the same landmarks at other sizes: a 16-byte tail
/// (`ld r12, 0(r11); ld r2, 8(r11); mtctr r12; bctr`, r11 pointing at the
/// callee's descriptor), mold's 44-byte resolver, then the glink stubs
/// (`li r0, i; b resolver`, or `lis; ori; b` from index 0x8000 on, the
/// strides glibc steps through), and 16-byte aligned, the call stubs
/// `std r2, 40(r1); addis r11, r2, slot@toc@ha; addi r11, r11, slot@toc@l;
/// b tail`. The first glink stub is at `PLT_GLINK` in both ABIs.
pub const V1_PLT_RESOLVER: u64 = 16;
const V1_PLT_RESOLVER_SIZE: u64 = 44;
const _: () = assert!(V1_PLT_RESOLVER + V1_PLT_RESOLVER_SIZE == PLT_GLINK);

/// Offset of glink stub `i` from the first.
pub const fn v1_glink_offset(i: u64) -> u64 {
    if i < 0x8000 { 8 * i } else { 8 * 0x8000 + 12 * (i - 0x8000) }
}

/// Bytes ahead of the first call stub in an ELFv1 PLT of `count` entries.
pub const fn v1_plt_header_size(count: u64) -> u64 {
    (PLT_GLINK + v1_glink_offset(count)).next_multiple_of(16)
}

/// ELFv1 `.got.plt` (the psABI's `.plt`): descriptor slots the loader fills,
/// the first reserved for its resolver and link map.
pub const V1_DESCRIPTOR: u64 = 24;
pub const fn v1_got_plt_size(count: u64) -> u64 {
    V1_DESCRIPTOR * (count + 1)
}

/// ELFv1 `.iplt`: one call stub per IFUNC, of the PLT stubs' shape, then
/// their shared tail. The IFUNC's address is its `.igot` descriptor slot
/// (`R_PPC64_JMP_IREL`), which a pointer can be called through from any
/// module, so no address stub is needed.
pub const fn v1_iplt_size(count: u64) -> u64 {
    16 * count + 16
}

/// `DT_PPC64_GLINK`: glibc reads its lazy stubs from 32 bytes past it.
pub const fn dt_glink(plt_addr: u64) -> u64 {
    plt_addr + PLT_GLINK - 32
}

pub fn rtype_name(rtype: u32) -> Option<&'static str> {
    use bald_elf_ppc64_abi::{R_PPC64_ADDR64, R_PPC64_TOC};
    #[rustfmt::skip]
    const NAMES: bald_indexed_names::IndexedNames<124> =
        bald_indexed_names::IndexedNames::new(concat!(
            "R_PPC64_NONE\0", "R_PPC64_ADDR32\0", "R_PPC64_ADDR24\0",
            "R_PPC64_ADDR16\0", "R_PPC64_ADDR16_LO\0", "R_PPC64_ADDR16_HI\0",
            "R_PPC64_ADDR16_HA\0", "R_PPC64_ADDR14\0", "R_PPC64_ADDR14_BRTAKEN\0",
            "R_PPC64_ADDR14_BRNTAKEN\0", "R_PPC64_REL24\0", "R_PPC64_REL14\0",
            "R_PPC64_REL14_BRTAKEN\0", "R_PPC64_REL14_BRNTAKEN\0", "R_PPC64_GOT16\0",
            "R_PPC64_GOT16_LO\0", "R_PPC64_GOT16_HI\0", "R_PPC64_GOT16_HA\0",
            "R_PPC64_COPY\0", "R_PPC64_GLOB_DAT\0", "R_PPC64_JMP_SLOT\0",
            "R_PPC64_RELATIVE\0", "R_PPC64_REL32\0", "R_PPC64_PLT16_LO\0",
            "R_PPC64_PLT16_HI\0", "R_PPC64_PLT16_HA\0", "R_PPC64_ADDR64\0",
            "R_PPC64_ADDR16_HIGHER\0", "R_PPC64_ADDR16_HIGHERA\0", "R_PPC64_ADDR16_HIGHEST\0",
            "R_PPC64_ADDR16_HIGHESTA\0", "R_PPC64_REL64\0", "R_PPC64_TOC16\0",
            "R_PPC64_TOC16_LO\0", "R_PPC64_TOC16_HI\0", "R_PPC64_TOC16_HA\0",
            "R_PPC64_TOC\0", "R_PPC64_ADDR16_DS\0", "R_PPC64_ADDR16_LO_DS\0",
            "R_PPC64_GOT16_DS\0", "R_PPC64_GOT16_LO_DS\0", "R_PPC64_PLT16_LO_DS\0",
            "R_PPC64_TOC16_DS\0", "R_PPC64_TOC16_LO_DS\0", "R_PPC64_TLS\0",
            "R_PPC64_DTPMOD64\0", "R_PPC64_TPREL16\0", "R_PPC64_TPREL16_LO\0",
            "R_PPC64_TPREL16_HI\0", "R_PPC64_TPREL16_HA\0", "R_PPC64_TPREL64\0",
            "R_PPC64_DTPREL16\0", "R_PPC64_DTPREL16_LO\0", "R_PPC64_DTPREL16_HI\0",
            "R_PPC64_DTPREL16_HA\0", "R_PPC64_DTPREL64\0", "R_PPC64_GOT_TLSGD16\0",
            "R_PPC64_GOT_TLSGD16_LO\0", "R_PPC64_GOT_TLSGD16_HI\0", "R_PPC64_GOT_TLSGD16_HA\0",
            "R_PPC64_GOT_TLSLD16\0", "R_PPC64_GOT_TLSLD16_LO\0", "R_PPC64_GOT_TLSLD16_HI\0",
            "R_PPC64_GOT_TLSLD16_HA\0", "R_PPC64_GOT_TPREL16_DS\0", "R_PPC64_GOT_TPREL16_LO_DS\0",
            "R_PPC64_GOT_TPREL16_HI\0", "R_PPC64_GOT_TPREL16_HA\0", "R_PPC64_GOT_DTPREL16_DS\0",
            "R_PPC64_GOT_DTPREL16_LO_DS\0", "R_PPC64_GOT_DTPREL16_HI\0", "R_PPC64_GOT_DTPREL16_HA\0",
            "R_PPC64_TPREL16_DS\0", "R_PPC64_TPREL16_LO_DS\0", "R_PPC64_TPREL16_HIGHER\0",
            "R_PPC64_TPREL16_HIGHERA\0", "R_PPC64_TPREL16_HIGHEST\0", "R_PPC64_TPREL16_HIGHESTA\0",
            "R_PPC64_DTPREL16_DS\0", "R_PPC64_DTPREL16_LO_DS\0", "R_PPC64_DTPREL16_HIGHER\0",
            "R_PPC64_DTPREL16_HIGHERA\0", "R_PPC64_DTPREL16_HIGHEST\0", "R_PPC64_DTPREL16_HIGHESTA\0",
            "R_PPC64_TLSGD\0", "R_PPC64_TLSLD\0", "R_PPC64_ADDR16_HIGH\0",
            "R_PPC64_ADDR16_HIGHA\0", "R_PPC64_TPREL16_HIGH\0", "R_PPC64_TPREL16_HIGHA\0",
            "R_PPC64_DTPREL16_HIGH\0", "R_PPC64_DTPREL16_HIGHA\0", "R_PPC64_REL24_NOTOC\0",
            "R_PPC64_ENTRY\0", "R_PPC64_PLTSEQ\0", "R_PPC64_PLTCALL\0",
            "R_PPC64_PLTSEQ_NOTOC\0", "R_PPC64_PLTCALL_NOTOC\0", "R_PPC64_PCREL_OPT\0",
            "R_PPC64_PCREL34\0", "R_PPC64_GOT_PCREL34\0", "R_PPC64_PLT_PCREL34\0",
            "R_PPC64_PLT_PCREL34_NOTOC\0", "R_PPC64_TPREL34\0", "R_PPC64_DTPREL34\0",
            "R_PPC64_GOT_TLSGD_PCREL34\0", "R_PPC64_GOT_TLSLD_PCREL34\0", "R_PPC64_GOT_TPREL_PCREL34\0",
            "R_PPC64_JMP_IREL\0", "R_PPC64_IRELATIVE\0", "R_PPC64_REL16\0",
            "R_PPC64_REL16_LO\0", "R_PPC64_REL16_HI\0", "R_PPC64_REL16_HA\0",
            "R_PPC64_REL24_P9NOTOC\0",
            "R_PPC64_D34\0",
            "R_PPC64_D34_LO\0",
            "R_PPC64_D34_HI30\0",
            "R_PPC64_D34_HA30\0",
            "R_PPC64_ADDR16_HIGHER34\0",
            "R_PPC64_ADDR16_HIGHERA34\0",
            "R_PPC64_ADDR16_HIGHEST34\0",
            "R_PPC64_ADDR16_HIGHESTA34\0",
            "R_PPC64_REL16DX_HA\0",
        ));
    NAMES.get(match rtype {
        R_PPC64_NONE => 0,
        R_PPC64_ADDR32 => 1,
        R_PPC64_ADDR24 => 2,
        R_PPC64_ADDR16 => 3,
        R_PPC64_ADDR16_LO => 4,
        R_PPC64_ADDR16_HI => 5,
        R_PPC64_ADDR16_HA => 6,
        R_PPC64_ADDR14 => 7,
        R_PPC64_ADDR14_BRTAKEN => 8,
        R_PPC64_ADDR14_BRNTAKEN => 9,
        R_PPC64_REL24 => 10,
        R_PPC64_REL14 => 11,
        R_PPC64_REL14_BRTAKEN => 12,
        R_PPC64_REL14_BRNTAKEN => 13,
        R_PPC64_GOT16 => 14,
        R_PPC64_GOT16_LO => 15,
        R_PPC64_GOT16_HI => 16,
        R_PPC64_GOT16_HA => 17,
        R_PPC64_COPY => 18,
        R_PPC64_GLOB_DAT => 19,
        R_PPC64_JMP_SLOT => 20,
        R_PPC64_RELATIVE => 21,
        R_PPC64_REL32 => 22,
        R_PPC64_PLT16_LO => 23,
        R_PPC64_PLT16_HI => 24,
        R_PPC64_PLT16_HA => 25,
        R_PPC64_ADDR64 => 26,
        R_PPC64_ADDR16_HIGHER => 27,
        R_PPC64_ADDR16_HIGHERA => 28,
        R_PPC64_ADDR16_HIGHEST => 29,
        R_PPC64_ADDR16_HIGHESTA => 30,
        R_PPC64_REL64 => 31,
        R_PPC64_TOC16 => 32,
        R_PPC64_TOC16_LO => 33,
        R_PPC64_TOC16_HI => 34,
        R_PPC64_TOC16_HA => 35,
        R_PPC64_TOC => 36,
        R_PPC64_ADDR16_DS => 37,
        R_PPC64_ADDR16_LO_DS => 38,
        R_PPC64_GOT16_DS => 39,
        R_PPC64_GOT16_LO_DS => 40,
        R_PPC64_PLT16_LO_DS => 41,
        R_PPC64_TOC16_DS => 42,
        R_PPC64_TOC16_LO_DS => 43,
        R_PPC64_TLS => 44,
        R_PPC64_DTPMOD64 => 45,
        R_PPC64_TPREL16 => 46,
        R_PPC64_TPREL16_LO => 47,
        R_PPC64_TPREL16_HI => 48,
        R_PPC64_TPREL16_HA => 49,
        R_PPC64_TPREL64 => 50,
        R_PPC64_DTPREL16 => 51,
        R_PPC64_DTPREL16_LO => 52,
        R_PPC64_DTPREL16_HI => 53,
        R_PPC64_DTPREL16_HA => 54,
        R_PPC64_DTPREL64 => 55,
        R_PPC64_GOT_TLSGD16 => 56,
        R_PPC64_GOT_TLSGD16_LO => 57,
        R_PPC64_GOT_TLSGD16_HI => 58,
        R_PPC64_GOT_TLSGD16_HA => 59,
        R_PPC64_GOT_TLSLD16 => 60,
        R_PPC64_GOT_TLSLD16_LO => 61,
        R_PPC64_GOT_TLSLD16_HI => 62,
        R_PPC64_GOT_TLSLD16_HA => 63,
        R_PPC64_GOT_TPREL16_DS => 64,
        R_PPC64_GOT_TPREL16_LO_DS => 65,
        R_PPC64_GOT_TPREL16_HI => 66,
        R_PPC64_GOT_TPREL16_HA => 67,
        R_PPC64_GOT_DTPREL16_DS => 68,
        R_PPC64_GOT_DTPREL16_LO_DS => 69,
        R_PPC64_GOT_DTPREL16_HI => 70,
        R_PPC64_GOT_DTPREL16_HA => 71,
        R_PPC64_TPREL16_DS => 72,
        R_PPC64_TPREL16_LO_DS => 73,
        R_PPC64_TPREL16_HIGHER => 74,
        R_PPC64_TPREL16_HIGHERA => 75,
        R_PPC64_TPREL16_HIGHEST => 76,
        R_PPC64_TPREL16_HIGHESTA => 77,
        R_PPC64_DTPREL16_DS => 78,
        R_PPC64_DTPREL16_LO_DS => 79,
        R_PPC64_DTPREL16_HIGHER => 80,
        R_PPC64_DTPREL16_HIGHERA => 81,
        R_PPC64_DTPREL16_HIGHEST => 82,
        R_PPC64_DTPREL16_HIGHESTA => 83,
        R_PPC64_TLSGD => 84,
        R_PPC64_TLSLD => 85,
        R_PPC64_ADDR16_HIGH => 86,
        R_PPC64_ADDR16_HIGHA => 87,
        R_PPC64_TPREL16_HIGH => 88,
        R_PPC64_TPREL16_HIGHA => 89,
        R_PPC64_DTPREL16_HIGH => 90,
        R_PPC64_DTPREL16_HIGHA => 91,
        R_PPC64_REL24_NOTOC => 92,
        R_PPC64_REL24_P9NOTOC => 114,
        R_PPC64_ENTRY => 93,
        R_PPC64_PLTSEQ => 94,
        R_PPC64_PLTCALL => 95,
        R_PPC64_PLTSEQ_NOTOC => 96,
        R_PPC64_PLTCALL_NOTOC => 97,
        R_PPC64_PCREL_OPT => 98,
        R_PPC64_PCREL34 => 99,
        R_PPC64_GOT_PCREL34 => 100,
        R_PPC64_PLT_PCREL34 => 101,
        R_PPC64_PLT_PCREL34_NOTOC => 102,
        R_PPC64_TPREL34 => 103,
        R_PPC64_DTPREL34 => 104,
        R_PPC64_GOT_TLSGD_PCREL34 => 105,
        R_PPC64_GOT_TLSLD_PCREL34 => 106,
        R_PPC64_GOT_TPREL_PCREL34 => 107,
        R_PPC64_JMP_IREL => 108,
        R_PPC64_IRELATIVE => 109,
        R_PPC64_REL16 => 110,
        R_PPC64_REL16_LO => 111,
        R_PPC64_REL16_HI => 112,
        R_PPC64_REL16_HA => 113,
        R_PPC64_D34 => 115,
        R_PPC64_D34_LO => 116,
        R_PPC64_D34_HI30 => 117,
        R_PPC64_D34_HA30 => 118,
        R_PPC64_ADDR16_HIGHER34 => 119,
        R_PPC64_ADDR16_HIGHERA34 => 120,
        R_PPC64_ADDR16_HIGHEST34 => 121,
        R_PPC64_ADDR16_HIGHESTA34 => 122,
        R_PPC64_REL16DX_HA => 123,
        _ => return None,
    })
}

/// How many bytes from its instruction a relocation may touch, for the
/// bounds check ahead of it. The TLS markers rewrite the call and the `nop`
/// after it. A plain 16-bit field (`halfword_field`) touches its halfword
/// alone, which may be data at the end of a section rather than half an
/// instruction, so a field that fails this check may still be in bounds.
#[inline]
pub fn reloc_width(rtype: u32) -> usize {
    use bald_elf_ppc64_abi::{R_PPC64_ADDR64, R_PPC64_TOC};
    match rtype {
        // `R_PPC64_TOC` is a descriptor's doubleword, written as ADDR64 is.
        R_PPC64_ADDR64 | R_PPC64_TOC | R_PPC64_REL64 | R_PPC64_DTPREL64 | R_PPC64_TPREL64 => 8,
        R_PPC64_D34..=R_PPC64_D34_HA30
        | R_PPC64_PCREL34
        | R_PPC64_GOT_PCREL34
        | R_PPC64_PLT_PCREL34
        | R_PPC64_PLT_PCREL34_NOTOC
        | R_PPC64_TPREL34
        | R_PPC64_DTPREL34
        | R_PPC64_GOT_TLSGD_PCREL34
        | R_PPC64_GOT_TLSLD_PCREL34
        | R_PPC64_GOT_TPREL_PCREL34 => 8,
        // The call and the `nop` after it.
        R_PPC64_TLSGD | R_PPC64_TLSLD => 8,
        _ => 4,
    }
}

/// Bounds begin at the field for plain integers (which may be unaligned),
/// and at the enclosing instruction for its halfwords and TLS markers.
fn relocation_start(rtype: u32, offset: usize) -> usize {
    if matches!(
        rtype,
        bald_elf_ppc64_abi::R_PPC64_ADDR64
            | bald_elf_ppc64_abi::R_PPC64_TOC
            | R_PPC64_REL64
            | R_PPC64_DTPREL64
            | R_PPC64_TPREL64
            | R_PPC64_ADDR32
            | R_PPC64_REL32
    ) {
        offset
    } else {
        field::insn(offset)
    }
}

/// Where a relocation's bytes end: past its instruction window, and past
/// the field it names at its own offset, which `.reloc x+7, ...` can put
/// anywhere. TLS markers name the instruction they sit in.
pub fn relocation_end(rtype: u32, offset: usize) -> Option<usize> {
    let window = relocation_start(rtype, offset).checked_add(reloc_width(rtype))?;
    let field = match rtype {
        R_PPC64_TLS | R_PPC64_TLSGD | R_PPC64_TLSLD => 0,
        _ if sixteen_bit_field(rtype) => 2,
        _ => reloc_width(rtype),
    };
    Some(window.max(offset.checked_add(field)?))
}

/// The relocations, other than `R_PPC64_REL16DX_HA`, that write a 16-bit
/// field at their offset (as opposed to [`halfword_field`], those that
/// write nothing else).
pub fn sixteen_bit_field(rtype: u32) -> bool {
    const SET: [u64; 4] = {
        #[rustfmt::skip]
        let rtypes = [
            R_PPC64_ADDR16, R_PPC64_ADDR16_LO, R_PPC64_ADDR16_HI, R_PPC64_ADDR16_HA, R_PPC64_GOT16, R_PPC64_GOT16_LO,
            R_PPC64_GOT16_HI, R_PPC64_GOT16_HA, R_PPC64_PLT16_LO, R_PPC64_PLT16_HI, R_PPC64_PLT16_HA,
            R_PPC64_ADDR16_HIGHER, R_PPC64_ADDR16_HIGHERA, R_PPC64_ADDR16_HIGHEST, R_PPC64_ADDR16_HIGHESTA,
            R_PPC64_TOC16, R_PPC64_TOC16_LO, R_PPC64_TOC16_HI, R_PPC64_TOC16_HA, R_PPC64_ADDR16_DS,
            R_PPC64_ADDR16_LO_DS, R_PPC64_GOT16_DS, R_PPC64_GOT16_LO_DS, R_PPC64_PLT16_LO_DS, R_PPC64_TOC16_DS,
            R_PPC64_TOC16_LO_DS, R_PPC64_TPREL16, R_PPC64_TPREL16_LO, R_PPC64_TPREL16_HI, R_PPC64_TPREL16_HA,
            R_PPC64_DTPREL16, R_PPC64_DTPREL16_LO, R_PPC64_DTPREL16_HI, R_PPC64_DTPREL16_HA, R_PPC64_GOT_TLSGD16,
            R_PPC64_GOT_TLSGD16_LO, R_PPC64_GOT_TLSGD16_HI, R_PPC64_GOT_TLSGD16_HA, R_PPC64_GOT_TLSLD16,
            R_PPC64_GOT_TLSLD16_LO, R_PPC64_GOT_TLSLD16_HI, R_PPC64_GOT_TLSLD16_HA, R_PPC64_GOT_TPREL16_DS,
            R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_GOT_TPREL16_HI, R_PPC64_GOT_TPREL16_HA, R_PPC64_GOT_DTPREL16_DS,
            R_PPC64_GOT_DTPREL16_LO_DS, R_PPC64_GOT_DTPREL16_HI, R_PPC64_GOT_DTPREL16_HA, R_PPC64_TPREL16_DS,
            R_PPC64_TPREL16_LO_DS, R_PPC64_TPREL16_HIGHER, R_PPC64_TPREL16_HIGHERA, R_PPC64_TPREL16_HIGHEST,
            R_PPC64_TPREL16_HIGHESTA, R_PPC64_DTPREL16_DS, R_PPC64_DTPREL16_LO_DS, R_PPC64_DTPREL16_HIGHER,
            R_PPC64_DTPREL16_HIGHERA, R_PPC64_DTPREL16_HIGHEST, R_PPC64_DTPREL16_HIGHESTA, R_PPC64_ADDR16_HIGH,
            R_PPC64_ADDR16_HIGHA, R_PPC64_TPREL16_HIGH, R_PPC64_TPREL16_HIGHA, R_PPC64_DTPREL16_HIGH,
            R_PPC64_DTPREL16_HIGHA, R_PPC64_REL16, R_PPC64_REL16_LO, R_PPC64_REL16_HI, R_PPC64_REL16_HA,
            R_PPC64_ADDR16_HIGHER34, R_PPC64_ADDR16_HIGHERA34, R_PPC64_ADDR16_HIGHEST34, R_PPC64_ADDR16_HIGHESTA34,
        ];
        let mut set = [0; 4];
        let mut i = 0;
        while i < rtypes.len() {
            set[rtypes[i] as usize / 64] |= 1 << (rtypes[i] % 64);
            i += 1;
        }
        set
    };
    rtype < 256 && SET[rtype as usize / 64] & 1 << (rtype % 64) != 0
}

/// The relocations that only rewrite the 16-bit field at their offset.
pub fn halfword_field(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_ADDR16
            | R_PPC64_ADDR16_LO
            | R_PPC64_ADDR16_HI
            | R_PPC64_ADDR16_HA
            | R_PPC64_ADDR16_HIGH
            | R_PPC64_ADDR16_HIGHA
            | R_PPC64_ADDR16_HIGHER
            | R_PPC64_ADDR16_HIGHERA
            | R_PPC64_ADDR16_HIGHEST
            | R_PPC64_ADDR16_HIGHESTA
            | R_PPC64_ADDR16_HIGHER34
            | R_PPC64_ADDR16_HIGHERA34
            | R_PPC64_ADDR16_HIGHEST34
            | R_PPC64_ADDR16_HIGHESTA34
            | R_PPC64_ADDR16_DS
            | R_PPC64_ADDR16_LO_DS
            | R_PPC64_TOC16
            | R_PPC64_REL16
            | R_PPC64_REL16_LO
            | R_PPC64_REL16_HI
            | R_PPC64_REL16_HA
    )
}

/// BFD rounds the earliest TOC table down to 256 bytes; LLD uses the GOT.
pub fn toc_pointer(got: u64, toc: Option<u64>, lld: bool) -> u64 {
    let first = if lld { got } else { toc.map_or(got, |toc| toc.min(got)) & !255 };
    first.wrapping_add(0x8000)
}

/// The unsplit 16-bit forms that require the small code model's TOC window.
#[inline]
pub fn toc_relative16(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_TOC16
            | R_PPC64_TOC16_DS
            | R_PPC64_GOT16
            | R_PPC64_GOT16_DS
            | R_PPC64_GOT_TLSGD16
            | R_PPC64_GOT_TLSLD16
            | R_PPC64_GOT_TPREL16_DS
    )
}
