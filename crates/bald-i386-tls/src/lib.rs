//! i386 general- and local-dynamic TLS sequences an executable relaxes to
//! local-exec, as GNU ld and mold do (and an imported variable's GD sequence
//! to initial-exec, as GNU ld and lld do).
//!
//! An executable knows its own TLS layout, and a static one has no
//! `___tls_get_addr` to call at all (libc.a does not provide it), so the
//! `lea` + call pair that asks the runtime for a variable's address becomes a
//! read of the thread pointer plus a constant. The scan (which then allocates
//! no GOT entry and leaves the call's symbol alone) and the applier decide
//! with the same function, so they cannot disagree.

use bald_elf_types::{R_386_GOT32, R_386_GOT32X, R_386_PC32, R_386_PLT32, R_386_TLS_GD, R_386_TLS_LDM};
use bald_reloc_records::Relocations;

/// How the sequence calls `___tls_get_addr`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call {
    /// `call ___tls_get_addr@PLT` (e8 rel32), after a 7-byte GD `lea`
    /// (`8d 04 1d`) or a 6-byte LD `lea` (`8d 83`).
    Direct,
    /// `call ___tls_get_addr@PLT` and a `nop`, after a 6-byte GD `lea` of
    /// `x@tlsgd(%reg)`: the psABI's other 12-byte GD form.
    DirectNop,
    /// `call *___tls_get_addr@GOT(%ebx)` (ff 93 disp32), after a 6-byte
    /// `lea` (`8d 83`) — `-fno-plt` code.
    Indirect,
}

/// The scan's chosen GD/LD rewrite, including a shared positive IE slot.
pub struct Relaxation {
    pub call: Call,
    pub initial_exec: Option<i32>,
    pub weak: bool,
    pub positive: bool,
}

/// The call form of a relaxable sequence whose GD or LDM relocation is
/// `relas[index]`, or None when the bytes are not the sequence the psABI
/// describes (then the sequence is kept and gets its GOT entry).
pub fn relaxable(
    sec: &[u8],
    relas: &Relocations<'_>,
    index: usize,
    resolver: impl FnOnce(u32) -> bool,
) -> Option<Call> {
    let rela = &relas.at(index);
    let next = relas.get(index + 1)?;
    let off = usize::try_from(rela.r_offset).ok()?;
    let gd = match rela.rtype() {
        R_386_TLS_GD => true,
        R_386_TLS_LDM => false,
        _ => return None,
    };
    let at = |start: usize, bytes: &[u8]| sec.get(start..start + bytes.len()) == Some(bytes);
    let call = match next.rtype() {
        R_386_PLT32 | R_386_PC32 => Call::Direct,
        R_386_GOT32 | R_386_GOT32X => Call::Indirect,
        _ => return None,
    };
    // Replacing the call is only valid for the ABI resolver at its entry,
    // and only if its entire displacement is present. A matching opcode
    // alone can also be a user call or the start of a truncated sequence.
    let expected_addend = if call == Call::Indirect { 0 } else { -4 };
    if next.r_addend != expected_addend || !resolver(next.sym()) || (next.r_offset as usize).checked_add(4)? > sec.len()
    {
        return None;
    }
    // Every form's `lea` ends 4 bytes after its field, where the call
    // starts: `e8 rel32` puts the call's field 1 byte in, `ff /2 disp32` 2.
    // Compilers keep the GOT base in any register (`%edx` as often as
    // `%ebx`); the GD form ahead of a direct call is the SIB `lea` of
    // `x@tlsgd(,%ebx,1)`.
    let base_lea =
        |start: usize| at(start, &[0x8d]) && sec.get(start + 1).is_some_and(|m| m & 0xf8 == 0x80 && m & 7 != 4);
    let call = match (gd, call) {
        (true, Call::Direct) if off >= 3 && at(off - 3, &[0x8d, 0x04, 0x1d]) => call,
        // GNU ld relaxes the base-register GD form only with the `nop`
        // that pads it to the SIB form's length.
        (true, Call::Direct) if off >= 2 && base_lea(off - 2) && at(off + 9, &[0x90]) => Call::DirectNop,
        (true, Call::Direct) => return None,
        _ if off >= 2 && base_lea(off - 2) => call,
        _ => return None,
    };
    let call_ok = match call {
        Call::Direct | Call::DirectNop => at(off + 4, &[0xe8]) && next.r_offset == (off + 5) as u64,
        Call::Indirect => {
            let base = sec.get(off - 1).map_or(0, |m| m & 7);
            at(off + 4, &[0xff, 0x90 | base]) && next.r_offset == (off + 6) as u64
        }
    };
    call_ok.then_some(call)
}

/// `mov %gs:0, %eax`
const LOAD_TP: [u8; 6] = [0x65, 0xa1, 0, 0, 0, 0];

/// Rewrite a relaxable GD sequence whose relocation field is at `off`:
/// `%eax` becomes the thread pointer plus `tp_offset` (negative on i386,
/// whose thread pointer is the end of the TLS block).
pub fn gd_to_le(dst: &mut [u8], off: usize, call: Call, tp_offset: i32) {
    let start = match call {
        Call::Direct => off - 3,
        Call::DirectNop | Call::Indirect => off - 2,
    };
    dst[start..start + 6].copy_from_slice(&LOAD_TP);
    dst[start + 6..start + 8].copy_from_slice(&[0x81, 0xc0]); // add $imm32, %eax
    dst[start + 8..start + 12].copy_from_slice(&tp_offset.to_le_bytes());
}

/// Rewrite a relaxable GD sequence for an executable's imported
/// thread-local, as GNU ld does: `movl %gs:0, %eax; subl
/// x@gottpoff(%reg), %eax`, where `got_offset` is the GOT-base-relative
/// offset of a slot holding the negated TP offset (`R_386_TLS_TPOFF32`).
/// The SIB form's base is its index register, `%ebx`.
pub fn gd_to_ie(dst: &mut [u8], off: usize, call: Call, got_offset: i32) {
    let (start, base) = match call {
        Call::Direct => (off - 3, 3),
        Call::DirectNop | Call::Indirect => (off - 2, dst[off - 1] & 7),
    };
    dst[start..start + 6].copy_from_slice(&LOAD_TP);
    dst[start + 6..start + 8].copy_from_slice(&[0x2b, 0x80 | base]); // sub disp32(%base), %eax
    dst[start + 8..start + 12].copy_from_slice(&got_offset.to_le_bytes());
}

/// Reuse an existing positive TP-offset slot (`R_386_TLS_TPOFF`).
pub fn gd_to_ie_positive(dst: &mut [u8], off: usize, call: Call, got_offset: i32) {
    gd_to_ie(dst, off, call, got_offset);
    let start = if call == Call::Direct { off - 3 } else { off - 2 };
    dst[start + 6] = 0x03; // add disp32(%base), %eax
}

/// Rewrite a relaxable LD sequence: `%eax` becomes the start of the TLS
/// block, from which each `R_386_TLS_LDO_32` offset counts.
pub fn ld_to_le(dst: &mut [u8], off: usize, call: Call, block_size: u32) {
    let start = off - 2;
    dst[start..start + 6].copy_from_slice(&LOAD_TP);
    match call {
        // sub $imm32, %eax (short form): 11 bytes in all.
        Call::Direct | Call::DirectNop => {
            dst[start + 6] = 0x2d;
            dst[start + 7..start + 11].copy_from_slice(&block_size.to_le_bytes());
        }
        // sub $imm32, %eax (modrm form): 12 bytes, as the indirect call.
        Call::Indirect => {
            dst[start + 6..start + 8].copy_from_slice(&[0x81, 0xe8]);
            dst[start + 8..start + 12].copy_from_slice(&block_size.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Call, gd_to_ie, gd_to_ie_positive};

    #[test]
    fn gd_to_ie_reuses_a_positive_slot_with_addition() {
        for (mut bytes, off, call, base) in [
            ([0x8d, 0x04, 0x1d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0], 3, Call::Direct, 3),
            ([0x8d, 0x82, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x90], 2, Call::DirectNop, 2),
            ([0x8d, 0x83, 0, 0, 0, 0, 0xff, 0x93, 0, 0, 0, 0], 2, Call::Indirect, 3),
        ] {
            gd_to_ie_positive(&mut bytes, off, call, -4);
            assert_eq!(bytes, [0x65, 0xa1, 0, 0, 0, 0, 0x03, 0x80 | base, 0xfc, 0xff, 0xff, 0xff]);
        }
    }

    #[test]
    fn gd_to_ie_matches_gnu_ld_for_each_call_form() {
        // leal x@tlsgd(,%ebx,1), %eax; call ___tls_get_addr@PLT
        let mut sib = [0x8d, 0x04, 0x1d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0];
        gd_to_ie(&mut sib, 3, Call::Direct, -4);
        assert_eq!(sib, [0x65, 0xa1, 0, 0, 0, 0, 0x2b, 0x83, 0xfc, 0xff, 0xff, 0xff]);
        // leal x@tlsgd(%edx), %eax; call ___tls_get_addr@PLT; nop
        let mut nop = [0x8d, 0x82, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x90];
        gd_to_ie(&mut nop, 2, Call::DirectNop, 8);
        assert_eq!(nop, [0x65, 0xa1, 0, 0, 0, 0, 0x2b, 0x82, 8, 0, 0, 0]);
        // leal x@tlsgd(%ebx), %eax; call *___tls_get_addr@GOT(%ebx)
        let mut ind = [0x8d, 0x83, 0, 0, 0, 0, 0xff, 0x93, 0, 0, 0, 0];
        gd_to_ie(&mut ind, 2, Call::Indirect, -8);
        assert_eq!(ind, [0x65, 0xa1, 0, 0, 0, 0, 0x2b, 0x83, 0xf8, 0xff, 0xff, 0xff]);
    }
}
