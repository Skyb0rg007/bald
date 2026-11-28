//! Which ARM branches need a thunk, decided identically by the thunk planner
//! and the relocation writer.
//!
//! A thunk has two entries, Thumb at +0 and ARM at +4, and jumps to its
//! target in whichever state the target's low bit names. A branch needs one
//! when its target is out of range, or when it cannot change state itself:
//! BL and BLX can be rewritten into each other, B and B.W cannot. A Thumb
//! `b.w` to a PLT entry never needs one, because every entry opens with a
//! Thumb stub.

use crate::{
    R_ARM_CALL, R_ARM_JUMP24, R_ARM_PLT32, R_ARM_THM_CALL, R_ARM_THM_JUMP8, R_ARM_THM_JUMP11, R_ARM_THM_JUMP19,
    R_ARM_THM_JUMP24, R_ARM_THM_TLS_CALL, R_ARM_TLS_CALL,
};
use bald_binary_read::endian::{ByteOrder, Le};
/// Branch reach used to plan thunks: the Thumb range, less mold's margin,
/// for both instruction sets.
pub const THUNK_RANGE: i64 = (1 << 24) - 32;
/// Set in an encoded target to demand a thunk whatever the distance: no
/// branch reaches an address this high.
const FORCED: u64 = 1 << 63;
/// The encoded target of the TLS descriptor trampoline.
pub const TLSDESC_TRAMPOLINE: u64 = u64::MAX;
/// What a planned thunk jumps to. The veneer planner keys and measures
/// thunks by a plain address, so a target travels encoded (`encode`): a
/// forced one sets bit 63, out of every branch's reach, and the trampoline
/// is `u64::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThunkTarget {
    /// The TLS descriptor trampoline.
    TlsDesc,
    /// A branch destination, bit 0 set for a Thumb one. `forced` demands
    /// the thunk whatever the distance: the state change B and B.W cannot
    /// make.
    Branch { dest: u64, forced: bool },
}
impl ThunkTarget {
    #[inline]
    pub fn decode(raw: u64) -> Self {
        if raw == TLSDESC_TRAMPOLINE {
            Self::TlsDesc
        } else {
            Self::Branch { dest: raw & !FORCED, forced: raw & FORCED != 0 }
        }
    }
    #[inline]
    pub fn encode(self) -> u64 {
        match self {
            Self::TlsDesc => TLSDESC_TRAMPOLINE,
            Self::Branch { dest, forced } => dest | if forced { FORCED } else { 0 },
        }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct BranchContext {
    pub plt: (u64, u64),
    pub shared: bool,
    pub no_blx: bool,
    pub style: ThunkStyle,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThunkStyle {
    #[default]
    Interworking,
    PreV7,
    ThumbMovw {
        pic: bool,
    },
    ThumbV6m {
        pic: bool,
    },
    ThumbV6mPure {
        pic: bool,
    },
}
impl ThunkStyle {
    pub fn new(cpu_arch: u64, m_profile: bool, pic: bool) -> Self {
        const V7: u64 = 10;
        const V6_M: u64 = 11;
        const V6S_M: u64 = 12;
        match cpu_arch {
            V6_M | V6S_M if m_profile => Self::ThumbV6m { pic },
            _ if m_profile => Self::ThumbMovw { pic },
            arch if arch < V7 => Self::PreV7,
            _ => Self::Interworking,
        }
    }
    pub fn slot(self) -> u64 {
        if matches!(self, Self::ThumbV6mPure { .. }) {
            32
        } else if self == Self::PreV7 {
            20
        } else {
            16
        }
    }
    pub fn without_literals(self, pure: bool) -> Self {
        if pure && let Self::ThumbV6m { pic } = self {
            return Self::ThumbV6mPure { pic };
        }
        self
    }
    pub fn thumb_only(self) -> bool {
        matches!(self, Self::ThumbMovw { .. } | Self::ThumbV6m { .. } | Self::ThumbV6mPure { .. })
    }
}
/// Whether Thumb BL has the J1/J2 displacement bits (ARMv6T2 or v7+, including v6-M).
pub const fn has_j1j2(cpu_arch: u64) -> bool {
    cpu_arch == 8 || cpu_arch >= 10
}
/// Whether a 32-bit Thumb NOP is available (baseline M-profile lacks Thumb-2).
pub const fn has_thumb2(cpu_arch: u64) -> bool {
    has_j1j2(cpu_arch) && !matches!(cpu_arch, 11 | 12 | 16)
}

impl BranchContext {
    pub fn no_blx(cpu_arch: u64, fix_arm1176: bool) -> bool {
        const V4T: u64 = 2;
        const V6T2: u64 = 8;
        const V6K: u64 = 9;
        !if fix_arm1176 { cpu_arch == V6T2 || cpu_arch > V6K } else { cpu_arch > V4T }
    }
}

pub fn is_thumb_reloc(rtype: u32) -> bool {
    matches!(
        rtype,
        R_ARM_THM_CALL | R_ARM_THM_JUMP8 | R_ARM_THM_JUMP11 | R_ARM_THM_JUMP19 | R_ARM_THM_JUMP24 | R_ARM_THM_TLS_CALL
    )
}

/// The state a branch lands in. A place (a section symbol, a label with no
/// `.type %function`) carries no Thumb bit: `place` is the state its
/// instruction names (see `encoded_call_thumb`), which GNU ld and lld keep.
#[inline]
pub fn target_is_thumb(value: u64, place: Option<bool>) -> bool {
    place.unwrap_or(value & 1 != 0)
}

/// The state a call at `offset` lands in as encoded: BLX changes the
/// caller's state and BL keeps it. `None` for anything but R_ARM_CALL and
/// R_ARM_THM_CALL (whose instruction cannot change state), or a site past
/// the end of `bytes`.
pub fn encoded_call_thumb<const BE: bool>(bytes: &[u8], offset: usize, rtype: u32) -> Option<bool> {
    let (thumb, field) = match rtype {
        R_ARM_THM_CALL => (true, crate::Field::ThumbBranch25),
        R_ARM_CALL => (false, crate::Field::Word),
        _ => return None,
    };
    let word = crate::load::<BE>(bytes.get(offset..offset.checked_add(4)?)?, field);
    let blx = if thumb { word & 0x1000_0000 == 0 } else { word & 0xfe00_0000 == 0xfa00_0000 };
    Some(thumb != blx)
}

/// The state a branch to a place lands in: what a call's instruction names,
/// the caller's for any other branch.
#[inline]
pub fn place_state<const BE: bool>(bytes: &[u8], offset: usize, rtype: u32) -> bool {
    encoded_call_thumb::<BE>(bytes, offset, rtype).unwrap_or_else(|| is_thumb_reloc(rtype))
}

/// The planned thunk target of a branch relocation, or `None` for a relocation
/// that is no branch or a weak call to nothing (which becomes a NOP). The
/// destination is the symbol plus the addend with the pipeline bias the
/// assembler folded into it removed, so it names the function itself.
pub fn thunk_target(
    ctx: BranchContext,
    rtype: u32,
    value: u64,
    addend: i64,
    place: Option<bool>,
    undef_weak: bool,
) -> Option<ThunkTarget> {
    let thumb = is_thumb_reloc(rtype);
    // An old-style ARM branch (B, BL, conditional) is a JUMP24, as in lld.
    let rtype = if rtype == crate::R_ARM_PC24 { R_ARM_JUMP24 } else { rtype };
    if matches!(rtype, R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL) {
        return ctx.shared.then_some(ThunkTarget::TlsDesc);
    }
    if !is_thunk_reloc(rtype) {
        return None;
    }
    if undef_weak {
        return None;
    }
    let bias = if thumb { 4 } else { 8 };
    let dest = value.wrapping_add_signed(addend).wrapping_add(bias);
    let to_thumb = target_is_thumb(value, place);
    let in_plt = dest >= ctx.plt.0 && dest < ctx.plt.1;
    let forced = match rtype {
        R_ARM_JUMP24 | R_ARM_PLT32 => to_thumb,
        R_ARM_THM_JUMP19 | R_ARM_THM_JUMP24 => !to_thumb && !in_plt,
        R_ARM_CALL => to_thumb && ctx.no_blx,
        R_ARM_THM_CALL => !to_thumb && !in_plt && ctx.no_blx,
        _ => false,
    };
    // A place's destination carries its state explicitly.
    let dest = if place.is_some() { (dest & !1) | u64::from(to_thumb) } else { dest };
    Some(ThunkTarget::Branch { dest, forced })
}

/// Relocations whose branch or TLS call can request a range-extension thunk.
#[inline]
pub fn is_thunk_reloc(rtype: u32) -> bool {
    matches!(
        rtype,
        crate::R_ARM_PC24
            | R_ARM_CALL
            | R_ARM_JUMP24
            | R_ARM_PLT32
            | R_ARM_THM_CALL
            | R_ARM_THM_JUMP19
            | R_ARM_THM_JUMP24
            | R_ARM_TLS_CALL
            | R_ARM_THM_TLS_CALL
    )
}
/// Bytes of the thunk `thunk_code` writes for `target`.
pub fn thunk_len(target: u64, style: ThunkStyle) -> u64 {
    if ThunkTarget::decode(target) == ThunkTarget::TlsDesc {
        return 16;
    }
    match style {
        ThunkStyle::ThumbMovw { pic: false } => 10,
        ThunkStyle::ThumbMovw { pic: true } | ThunkStyle::ThumbV6m { pic: false } => 12,
        ThunkStyle::Interworking | ThunkStyle::ThumbV6m { pic: true } => 16,
        ThunkStyle::PreV7 | ThunkStyle::ThumbV6mPure { pic: false } => 20,
        ThunkStyle::ThumbV6mPure { pic: true } => 22,
    }
}

/// The mapping symbols of the thunk `thunk_code` writes for `target`:
/// `(offset, name)` for each run of ARM code, Thumb code and literal data.
pub fn thunk_mapping(target: u64, style: ThunkStyle) -> &'static [(u64, &'static [u8])] {
    if ThunkTarget::decode(target) == ThunkTarget::TlsDesc {
        return &[(0, b"$a")];
    }
    match style {
        ThunkStyle::ThumbMovw { .. } | ThunkStyle::ThumbV6mPure { .. } => &[(0, b"$t")],
        ThunkStyle::ThumbV6m { pic: false } => &[(0, b"$t"), (8, b"$d")],
        ThunkStyle::ThumbV6m { pic: true } => &[(0, b"$t"), (12, b"$d")],
        ThunkStyle::PreV7 => &[(0, b"$t"), (4, b"$a"), (16, b"$d")],
        ThunkStyle::Interworking => &[(0, b"$t"), (4, b"$a"), (12, b"$d")],
    }
}

/// lld's Thumb-only thunks at `at` to `dest`, which they enter in Thumb
/// state: there is no other.
fn thumb_thunk_code(at: u64, dest: u64, big_endian: bool, style: ThunkStyle) -> Vec<u8> {
    let target = dest as u32 | 1;
    // Each PC-relative form reads `pc` 12 bytes in.
    let delta = target.wrapping_sub(at as u32 + 12);
    let data = |word: u32| {
        if big_endian { word.to_be_bytes() } else { word.to_le_bytes() }
    };
    let mut code = Vec::with_capacity(16);
    match style {
        ThunkStyle::ThumbMovw { pic } => {
            // movw ip, #:lower16:S; movt ip, #:upper16:S; [add ip, pc;] bx ip
            let value = if pic { delta } else { target };
            for (opcode, half) in [(0x0c00_f240, value & 0xffff), (0x0c00_f2c0, value >> 16)] {
                let insn = crate::encode::write(crate::Field::ThumbMov, opcode, half);
                code.extend_from_slice(&insn.to_le_bytes());
            }
            let tail: &[u16] = if pic { &[0x44fc, 0x4760] } else { &[0x4760] };
            code.extend(tail.iter().flat_map(|half| half.to_le_bytes()));
        }
        ThunkStyle::ThumbV6mPure { pic } => {
            let value = if pic { target.wrapping_sub(at as u32 + 20) } else { target };
            let mut halfwords = vec![0xb403, 0x2000 | (value >> 24) as u16];
            for shift in [16, 8, 0] {
                halfwords.extend([0x0200, 0x3000 | ((value >> shift) as u16 & 0xff)]);
            }
            if pic {
                halfwords.push(0x4478);
            }
            halfwords.extend([0x9001, 0xbd01]);
            code.extend(halfwords.into_iter().flat_map(u16::to_le_bytes));
        }
        ThunkStyle::ThumbV6m { pic: false } => {
            // push {r0, r1}; ldr r0, 1f; str r0, [sp, #4]; pop {r0, pc}; 1: .word S
            for half in [0xb403u16, 0x4801, 0x9001, 0xbd01] {
                code.extend_from_slice(&half.to_le_bytes());
            }
            code.extend_from_slice(&data(target));
        }
        ThunkStyle::Interworking | ThunkStyle::PreV7 | ThunkStyle::ThumbV6m { .. } => {
            // push {r0}; ldr r0, 1f; mov ip, r0; pop {r0}; add pc, ip; nop;
            // 1: .word S - (P + 12)
            for half in [0xb401u16, 0x4802, 0x4684, 0xbc01, 0x44e7, 0x46c0] {
                code.extend_from_slice(&half.to_le_bytes());
            }
            code.extend_from_slice(&data(delta));
        }
    }
    code
}

/// The instructions of a thunk entry at `at` jumping to `target` (bit 0
/// set for a Thumb target), or of the TLS descriptor trampoline. The code is
/// little-endian in a big-endian (BE8) image too; its literal is data.
/// `style` picks the instructions, `thunk_len` bytes of them.
pub fn thunk_code(at: u64, target: u64, big_endian: bool, style: ThunkStyle) -> Vec<u8> {
    let target = match ThunkTarget::decode(target) {
        ThunkTarget::TlsDesc => {
            let mut code = Vec::with_capacity(16);
            for word in [0xe08e_0000u32, 0xe590_1004, 0xe12f_ff11, 0xe320_f000] {
                // add r0, lr, r0; ldr r1, [r0, #4]; bx r1; nop
                code.extend_from_slice(&word.to_le_bytes());
            }
            return code;
        }
        ThunkTarget::Branch { dest, .. } => dest,
    };
    if style.thumb_only() {
        return thumb_thunk_code(at, target, big_endian, style);
    }
    if style == ThunkStyle::PreV7 {
        // .thumb: bx pc; nop — .arm: ldr ip, 1f; add ip, ip, pc; bx ip;
        // 1: .word — `bx` changes state on every core that has Thumb.
        let mut code = vec![0x78, 0x47, 0xc0, 0x46];
        for word in [0xe59f_c004u32, 0xe08c_c00f, 0xe12f_ff1c] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        let delta = target.wrapping_sub(at + 16) as u32;
        code.extend_from_slice(&if big_endian { delta.to_be_bytes() } else { delta.to_le_bytes() });
        return code;
    }
    let mut code = vec![0u8; 16];
    // .thumb: bx pc; nop — .arm: ldr ip, 1f; add pc, ip, pc; 1: .word
    // In ARM state an ALU write to pc interworks, so the low bit of the
    // loaded offset picks the target's state.
    code[..4].copy_from_slice(&[0x78, 0x47, 0xc0, 0x46]);
    Le::put_at::<u32>(&mut code, 4, 0xe59f_c000u32);
    Le::put_at::<u32>(&mut code, 8, 0xe08c_f00fu32);
    let delta = target.wrapping_sub(at + 16) as u32;
    let delta = if big_endian { delta.to_be_bytes() } else { delta.to_le_bytes() };
    code[12..16].copy_from_slice(&delta);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    /// M-profile thunks are lld's, byte for byte: Thumb code, entered at +0.
    #[test]
    fn thumb_only_thunks_match_lld() {
        let movw = ThunkStyle::new(10, true, false);
        assert_eq!(movw, ThunkStyle::ThumbMovw { pic: false });
        assert_eq!(ThunkStyle::new(16, true, false), movw);
        assert_eq!(
            thunk_code(0x0800_0008, 0x2000_0001, false, movw),
            [0x40, 0xf2, 0x01, 0x0c, 0xc2, 0xf2, 0x00, 0x0c, 0x60, 0x47]
        );
        let v6m = ThunkStyle::new(11, true, false);
        assert_eq!(v6m, ThunkStyle::ThumbV6m { pic: false });
        assert_eq!(
            thunk_code(0x0800_000c, 0x2000_0001, false, v6m),
            [0x03, 0xb4, 0x01, 0x48, 0x01, 0x90, 0x01, 0xbd, 0x01, 0x00, 0x00, 0x20]
        );
        // movw ip, #lo; movt ip, #hi; add ip, pc; bx ip: `pc` reads +12.
        let pi = thunk_code(0x1000, 0x5001, false, ThunkStyle::ThumbMovw { pic: true });
        assert_eq!(pi, [0x43, 0xf6, 0xf5, 0x7c, 0xc0, 0xf2, 0x00, 0x0c, 0xfc, 0x44, 0x60, 0x47]);
        let pi = thunk_code(0x1000, 0x5001, false, ThunkStyle::ThumbV6m { pic: true });
        assert_eq!(pi[12..], 0x3ff5u32.to_le_bytes());
        // A-profile cores keep the interworking thunk.
        assert_eq!(ThunkStyle::new(10, false, false), ThunkStyle::Interworking);
        assert_eq!(ThunkStyle::new(9, false, true), ThunkStyle::PreV7);
    }

    /// A call to a place lands in the state its instruction names: an ARM
    /// BLX to a Thumb label plans a Thumb target, a Thumb BL a Thumb one.
    #[test]
    fn places_take_the_encoded_state() {
        let blx = 0xfa00_0000u32.to_le_bytes();
        assert!(place_state::<false>(&blx, 0, R_ARM_CALL));
        assert!(!place_state::<false>(&blx, 0, R_ARM_JUMP24));
        let thumb_bl = [0x00, 0xf0, 0x00, 0xf8];
        assert!(place_state::<false>(&thumb_bl, 0, R_ARM_THM_CALL));
        let ctx = BranchContext::default();
        let place = Some(place_state::<false>(&blx, 0, R_ARM_CALL));
        let target = thunk_target(ctx, R_ARM_CALL, 0x1000, -8, place, false);
        assert_eq!(target, Some(ThunkTarget::Branch { dest: 0x1001, forced: false }));
        // Without a place, the value's Thumb bit decides.
        assert!(target_is_thumb(0x1001, None) && !target_is_thumb(0x1000, None));
        assert!(target_is_thumb(0x1000, Some(true)));
    }

    /// The encoding the veneer planner keys thunks by round-trips.
    #[test]
    fn thunk_targets_round_trip_their_encoding() {
        for target in [
            ThunkTarget::TlsDesc,
            ThunkTarget::Branch { dest: 0x1001, forced: false },
            ThunkTarget::Branch { dest: 0x1000, forced: true },
        ] {
            assert_eq!(ThunkTarget::decode(target.encode()), target);
        }
        assert_eq!(ThunkTarget::Branch { dest: 0x1000, forced: true }.encode(), 0x1000 | 1 << 63);
        assert_eq!(ThunkTarget::TlsDesc.encode(), TLSDESC_TRAMPOLINE);
    }
}
