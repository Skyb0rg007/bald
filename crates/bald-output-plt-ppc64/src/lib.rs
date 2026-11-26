//! ppc64 PLT and IFUNC stubs: ELFv2's here, ELFv1's in `v1`.
//!
//! A ppc64 PLT stub is where a call leaves this module's TOC: it saves the
//! caller's r2 in the ELFv2 TOC save slot (`24(r1)`), loads the target from
//! its `.plt` slot relative to r2, and branches there with the target in
//! r12, which the callee's global entry point derives its own r2 from. The
//! caller's `bl` is followed by the `ld r2, 24(r1)` that restores it.
//!
//! Lazy binding is the loader's to set up: glibc points every `.plt` slot at
//! the matching one-instruction glink stub it finds through
//! `DT_PPC64_GLINK`, and the stub falls into the resolver below, which turns
//! the stub's address back into a relocation index. So `.got.plt` (the
//! psABI's `.plt`) is left for the loader to fill, as mold leaves it.

use bald_elf_abi::Rela;
#[cfg(test)]
use bald_elf_ppc64::V2;
use bald_elf_ppc64::field::write32;
use bald_elf_ppc64::{
    Abi, BCTR, MTCTR_R12, NOP, PLT_GLINK, PLT_RESOLVER, PLT_TAIL, R_PPC64_JMP_SLOT, STD_R2_24_R1, TOC_BIAS, fits_ha,
    fits34, ha, lo, r12_from_toc64, save_r2_branch_reaches, thunk_is_far,
};
use bald_input_types::GlobalId;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{DynsymMap, GlobalSet};

pub mod v1;

pub(crate) const TRAP: u32 = 0x7fe0_0008;

/// `b` from `from` to `to`.
pub(crate) fn branch(from: u64, to: u64) -> u32 {
    0x4800_0000 | (to.wrapping_sub(from) as u32 & 0x03ff_fffc)
}

/// One 16-byte call stub at `at` loading `slot` (an absolute address)
/// relative to `toc`, then branching to the shared `mtctr r12; bctr`.
fn write_stub<A: Abi>(out: &mut [u8], at: usize, stub_addr: u64, slot: u64, toc: u64, tail: u64) {
    let v = slot.wrapping_sub(toc);
    write32::<A>(out, at, STD_R2_24_R1);
    write32::<A>(out, at + 4, 0x3d82_0000 | u32::from(ha(v))); // addis r12, r2, slot@toc@ha
    write32::<A>(out, at + 8, 0xe98c_0000 | u32::from(lo(v) & 0xfffc)); // ld r12, slot@toc@l(r12)
    write32::<A>(out, at + 12, branch(stub_addr + 12, tail));
}

/// A Power10 caller's twin of a call stub: `pld r12, slot@pcrel; mtctr r12;
/// bctr`. 16-byte aligned, so the prefixed load cannot cross a 64-byte
/// boundary.
fn write_notoc_stub<A: Abi>(out: &mut [u8], at: usize, stub_addr: u64, slot: u64, legacy_tail: Option<u64>) {
    if let Some(tail) = legacy_tail {
        write32::<A>(out, at, 0x7c08_02a6);
        write32::<A>(out, at + 4, branch(stub_addr + 4, tail) | 1);
        A::put64(&mut out[at + 8..at + 16], slot.wrapping_sub(stub_addr + 8));
        return;
    }
    let v = slot.wrapping_sub(stub_addr);
    write32::<A>(out, at, 0x0410_0000 | ((v >> 16) as u32 & 0x3_ffff));
    write32::<A>(out, at + 4, 0xe580_0000 | (v as u32 & 0xffff));
    write32::<A>(out, at + 8, MTCTR_R12);
    write32::<A>(out, at + 12, BCTR);
}

/// Write `.rela.plt` record `index`: the `JUMP_SLOT` binding `global` at
/// `slot`.
pub(crate) fn write_jump_slot(
    out: &mut [u8],
    rela_plt: &OutputSection,
    index: u64,
    slot: u64,
    dynsym_map: &DynsymMap,
    global: GlobalId,
) {
    let r = Rela {
        r_offset: slot,
        r_info: (u64::from(dynsym_map.index(global).get()) << 32) | u64::from(R_PPC64_JMP_SLOT),
        r_addend: 0,
    };
    let at = (rela_plt.offset + 24 * index).get() as usize;
    out[at..at + 24].copy_from_slice(bytemuck::bytes_of(&r));
}

fn write_tail<A: Abi>(out: &mut [u8], at: usize) {
    write32::<A>(out, at, MTCTR_R12);
    write32::<A>(out, at + 4, BCTR);
}

pub struct PltSections<'a> {
    pub plt: &'a OutputSection,
    pub got_plt: &'a OutputSection,
    pub rela_plt: &'a OutputSection,
    pub header_size: u64,
    pub got_addr: u64,
    pub power10: bool,
    pub canonical_plts: Option<&'a GlobalSet>,
}

/// Write the PLT, its JUMP_SLOT relocations, and nothing into `.got.plt`.
pub fn write_plt<A: Abi>(out: &mut [u8], symbols: &[GlobalId], dynsym_map: &DynsymMap, sections: PltSections<'_>) {
    let PltSections { plt, got_plt, rela_plt, header_size, got_addr, power10, canonical_plts } = sections;
    let base = plt.offset.get() as usize;
    let tail = plt.addr + PLT_TAIL;
    write_tail::<A>(out, base + PLT_TAIL as usize);

    // The lazy-binding resolver, mold's: find this code's address, turn the
    // glink stub's (in r12) into an index in r0, and enter the loader's
    // resolver from `.got.plt[0]` with its link map from `.got.plt[1]` in r11.
    let resolver = plt.addr + PLT_RESOLVER;
    let to_got_plt = got_plt.addr.wrapping_sub(resolver + 8);
    let code: [u32; 13] = [
        0x7c08_02a6,                             // mflr r0
        0x429f_0005,                             // bcl 20, 31, .+4
        0x7d68_02a6,                             // mflr r11 (resolver + 8)
        0x7c08_03a6,                             // mtlr r0
        0x398c_ffd4,                             // addi r12, r12, -44
        0x7c0b_6050,                             // subf r0, r11, r12
        0x7800_f082,                             // rldicl r0, r0, 62, 2
        0x3d6b_0000 | u32::from(ha(to_got_plt)), // addis r11, r11, .got.plt@ha
        0x396b_0000 | u32::from(lo(to_got_plt)), // addi r11, r11, .got.plt@l
        0xe98b_0000,                             // ld r12, 0(r11)
        MTCTR_R12,                               // mtctr r12
        0xe96b_0008,                             // ld r11, 8(r11)
        BCTR,                                    // bctr
    ];
    for (i, insn) in code.into_iter().enumerate() {
        write32::<A>(out, base + PLT_RESOLVER as usize + 4 * i, insn);
    }
    let toc = got_addr + TOC_BIAS;
    for (i, &global) in symbols.iter().enumerate() {
        let glink = plt.addr + PLT_GLINK + 4 * i as u64;
        write32::<A>(out, base + (PLT_GLINK + 4 * i as u64) as usize, branch(glink, resolver));
        let stub = header_size + 16 * i as u64;
        // `.got.plt` reserves two words for the loader: resolver, link map.
        let slot = got_plt.addr + 8 * (2 + i as u64);
        write_stub::<A>(out, base + stub as usize, plt.addr + stub, slot, toc, tail);
        let twin = stub + bald_elf_ppc64::plt_notoc_shift(symbols.len() as u64);
        let legacy = !power10 || canonical_plts.is_some_and(|set| set.contains(&global));
        let legacy_tail = legacy.then_some(plt.addr + header_size + 32 * symbols.len() as u64);
        write_notoc_stub::<A>(out, base + twin as usize, plt.addr + twin, slot, legacy_tail);
        write_jump_slot(out, rela_plt, i as u64, slot, dynsym_map, global);
    }
    if !power10 || canonical_plts.is_some() {
        write_address_tail::<A>(out, base + (header_size + 32 * symbols.len() as u64) as usize);
    }
    // Pad between the glink stubs and the first call stub with traps.
    let glink_end = PLT_GLINK + 4 * symbols.len() as u64;
    for at in (glink_end..header_size).step_by(4) {
        write32::<A>(out, base + at as usize, TRAP);
    }
}

/// Write IFUNC `index`'s three stubs (see `bald_elf_ppc64::iplt_size`),
/// all loading the `.igot` slot its resolver fills, and with the first
/// stub the shared tails.
pub fn write_iplt_stub<A: Abi>(
    out: &mut [u8],
    iplt: &OutputSection,
    count: usize,
    index: usize,
    slot: u64,
    got_addr: u64,
    power10: bool,
) {
    let count = count as u64;
    let base = iplt.offset.get() as usize;
    let address_tail = 16 * count;
    let toc_stubs = bald_elf_ppc64::iplt_toc_shift(count);
    let toc_tail = toc_stubs + 16 * count;
    let at = 16 * index as u64;
    // The address stub: `mflr r0; bl tail; .quad slot - (stub + 8)`.
    let here = iplt.addr + at;
    write32::<A>(out, base + at as usize, 0x7c08_02a6);
    write32::<A>(out, base + at as usize + 4, branch(here + 4, iplt.addr + address_tail) | 1);
    let disp = slot.wrapping_sub(here + 8);
    A::put64(&mut out[base + at as usize + 8..base + at as usize + 16], disp);
    let toc_stub = at + toc_stubs;
    write_stub::<A>(
        out,
        base + toc_stub as usize,
        iplt.addr + toc_stub,
        slot,
        got_addr + TOC_BIAS,
        iplt.addr + toc_tail,
    );
    let twin = at + bald_elf_ppc64::iplt_notoc_shift(count);
    write_notoc_stub::<A>(
        out,
        base + twin as usize,
        iplt.addr + twin,
        slot,
        (!power10).then_some(iplt.addr + address_tail),
    );
    if index == 0 {
        write_address_tail::<A>(out, base + address_tail as usize);
        write_tail::<A>(out, base + toc_tail as usize);
        write32::<A>(out, base + toc_tail as usize + 8, TRAP);
        write32::<A>(out, base + toc_tail as usize + 12, TRAP);
    }
}

/// PC-relative slot load shared by pre-Power10 PLT and all IFUNC address stubs.
fn write_address_tail<A: Abi>(out: &mut [u8], at: usize) {
    for (i, insn) in
        [0x7d88_02a6, 0x7c08_03a6, 0xe96c_0000, 0x7d8c_582a, MTCTR_R12, BCTR, TRAP, TRAP].into_iter().enumerate()
    {
        write32::<A>(out, at + 4 * i, insn);
    }
}

/// A legacy NOTOC local branch keeps LR, derives PC with bcl, then sets r12.
fn legacy_local<A: Abi>(addr: u64, target: u64) -> ([u8; 48], usize) {
    let mut code = [0; 48];
    let delta = target.wrapping_sub(addr.wrapping_add(8));
    let short = fits_ha(delta as i64);
    let common = [0x7c08_02a6, 0x429f_0005, 0x7d68_02a6, 0x7c08_03a6];
    let near = [0x3d8b_0000 | u32::from(ha(delta)), 0x398c_0000 | u32::from(lo(delta)), MTCTR_R12, BCTR];
    let [w0, w1, w2, w3, w4, _] = r12_from_toc64(delta);
    let far = [w0, w1, w2, w3, w4, 0x7d8c_5a14, MTCTR_R12, BCTR];
    let tail = if short { near.as_slice() } else { far.as_slice() };
    for (at, word) in common.iter().chain(tail).enumerate() {
        A::put32(&mut code[4 * at..4 * at + 4], *word);
    }
    (code, if short { 32 } else { 48 })
}

/// `pla r12, target@pcrel` at `at`.
fn pla(at: u64, target: u64) -> [u32; 2] {
    let v = target.wrapping_sub(at);
    [0x0610_0000 | ((v >> 16) as u32 & 0x3_ffff), 0x3980_0000 | (v as u32 & 0xffff)]
}

#[cfg(test)]
/// A range-extension or interworking thunk at `addr`, from its key (see
/// `bald_reloc_scan_ppc64::calls`), and its length: 16 bytes, or more where
/// the layout gave it more slots (`calls::thunk_slots`): 32 for an r2-saving
/// thunk whose `b` cannot reach (`save_r2_branch_reaches`), a Power10 thunk
/// at 60 mod 64 and a TOC caller's thunk to a far target (`thunk_is_far`),
/// 48 for an r2-saving one to a far target.
fn thunk_code_in<A: Abi>(addr: u64, target: u64, kind: u64, toc: u64) -> ([u8; 48], usize) {
    thunk_code_with_policy_in::<A>(
        addr,
        target,
        kind,
        bald_elf_ppc64::ThunkPolicy { toc, power10: true, save_restore: None },
    )
}
pub fn thunk_code_with_policy_in<A: Abi>(
    addr: u64,
    target: u64,
    kind: u64,
    policy: bald_elf_ppc64::ThunkPolicy,
) -> ([u8; 48], usize) {
    let toc = policy.toc;
    if kind == 1 && !policy.power10 {
        return legacy_local::<A>(addr, target);
    }
    let toc_branch = |v: u64| [0x3d82_0000 | u32::from(ha(v)), 0x398c_0000 | u32::from(lo(v))];
    let v = target.wrapping_sub(toc);
    let far = thunk_is_far(addr, target) || !fits_ha(v as i64);
    let [w0, w1, w2, w3, w4, w5] = r12_from_toc64(v);
    let words: &[u32] = match kind {
        // The whole offset from r2 into r12; mtctr r12; bctr
        0 if far => &[w0, w1, w2, w3, w4, w5, MTCTR_R12, BCTR],
        // addis r12, r2, x@toc@ha; addi r12, r12, x@toc@l; mtctr r12; bctr
        0 => {
            let [addis, addi] = toc_branch(v);
            &[addis, addi, MTCTR_R12, BCTR]
        }
        // pla r12, x@pcrel; mtctr r12; bctr
        1 if addr % 64 != 60 => {
            let [prefix, suffix] = pla(addr, target);
            &[prefix, suffix, MTCTR_R12, BCTR]
        }
        // A prefixed instruction may not cross 64 bytes: nop, then the same.
        1 => {
            let [prefix, suffix] = pla(addr + 4, target);
            &[NOP, prefix, suffix, MTCTR_R12, BCTR, TRAP, TRAP, TRAP]
        }
        _ if save_r2_branch_reaches(addr, target) => &[STD_R2_24_R1, branch(addr + 4, target), TRAP, TRAP],
        // std r2, 24(r1), then the far form.
        _ if far => &[STD_R2_24_R1, w0, w1, w2, w3, w4, w5, MTCTR_R12, BCTR, TRAP, TRAP, TRAP],
        // std r2, 24(r1), then the TOC caller's long branch: r2 still holds
        // the caller's TOC pointer.
        _ => {
            let [addis, addi] = toc_branch(v);
            &[STD_R2_24_R1, addis, addi, MTCTR_R12, BCTR, TRAP, TRAP, TRAP]
        }
    };
    let mut code = [0u8; 48];
    for (at, word) in code.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        A::put32(at, *word);
    }
    (code, words.len() * 4)
}

#[cfg(test)]
/// Little-endian ELFv2 thunk, retained for callers that only need its shape.
fn thunk_code(addr: u64, target: u64, kind: u64, toc: u64) -> ([u8; 48], usize) {
    thunk_code_in::<V2>(addr, target, kind, toc)
}

#[cfg(test)]
/// Does the thunk `thunk_code` writes reach its target? A `pla` reaches
/// 8 GiB either way, and an `addis`/`addi` pair from r2 2 GiB from the TOC
/// pointer, which a thunk within `FAR_THUNK` of its target can still miss
/// when the TOC is far from the code.
fn thunk_reaches(addr: u64, target: u64, kind: u64, toc: u64) -> bool {
    thunk_reaches_with_policy(
        addr,
        target,
        kind,
        bald_elf_ppc64::ThunkPolicy { toc, power10: true, save_restore: None },
    )
}
pub fn thunk_reaches_with_policy(addr: u64, target: u64, kind: u64, policy: bald_elf_ppc64::ThunkPolicy) -> bool {
    if copied_helper_len(target, kind, policy).is_some() {
        return true;
    }
    match kind {
        1 if !policy.power10 => true,
        1 => {
            let at = if addr % 64 == 60 { addr + 4 } else { addr };
            fits34(target.wrapping_sub(at) as i64)
        }
        _ => true,
    }
}

/// Bytes in an island-local copy of a linker-generated helper. Unlike a
/// normal far branch, this must not overwrite the helper's r0/r12 inputs.
pub fn copied_helper_len(target: u64, kind: u64, policy: bald_elf_ppc64::ThunkPolicy) -> Option<usize> {
    let body = bald_ppc64_save_restore::routine(target, policy.save_restore)?;
    Some(body.byte_len() + 4 * usize::from(kind == 2))
}

/// Copy the helper's relocation-free tail without acquiring the PC or TOC.
pub fn write_copied_helper(
    out: &mut [u8],
    target: u64,
    kind: u64,
    policy: bald_elf_ppc64::ThunkPolicy,
    big: bool,
    v1: bool,
) -> Option<usize> {
    let body = bald_ppc64_save_restore::routine(target, policy.save_restore)?;
    let prefix = 4 * usize::from(kind == 2);
    if prefix != 0 {
        let save = if v1 { 0xf841_0028u32 } else { STD_R2_24_R1 };
        out[..4].copy_from_slice(&if big { save.to_be_bytes() } else { save.to_le_bytes() });
    }
    body.write(&mut out[prefix..], big);
    Some(prefix + body.byte_len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(code: &[u8]) -> Vec<u32> {
        code.as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w)).collect()
    }

    #[test]
    fn thunks_that_cannot_fit_sixteen_bytes_take_thirty_two() {
        let toc = 0x2_8000;
        // Near: std r2; b.
        let (code, len) = thunk_code(0x1000, 0x5000, 2, toc);
        assert_eq!(len, 16);
        assert_eq!(words(&code[..8]), [STD_R2_24_R1, branch(0x1004, 0x5000)]);
        // Far: std r2, then addis/addi from r2, mtctr, bctr.
        let target = 0x1000 + (1 << 26);
        let (code, len) = thunk_code(0x1000, target, 2, toc);
        assert_eq!(len, 32);
        let v = target - toc;
        assert_eq!(
            words(&code[..20]),
            [STD_R2_24_R1, 0x3d82_0000 | u32::from(ha(v)), 0x398c_0000 | u32::from(lo(v)), MTCTR_R12, BCTR]
        );
        // A `pla` 4 bytes before a 64-byte boundary moves past it.
        let (code, len) = thunk_code(0x103c, 0x9000, 1, toc);
        assert_eq!(len, 32);
        assert_eq!(words(&code[..12]), [NOP, pla(0x1040, 0x9000)[0], pla(0x1040, 0x9000)[1]]);
        assert_eq!(thunk_code(0x1030, 0x9000, 1, toc).1, 16);
        // Far: the whole 64-bit offset from r2, std r2 first if it saves.
        let far = 0x2_0000_0000;
        let (code, len) = thunk_code(0x1000, far, 0, toc);
        assert_eq!(len, 32);
        assert_eq!(words(&code[..24]), r12_from_toc64(far - toc));
        assert_eq!(thunk_code(0x1000, far, 2, toc).1, 48);
        assert!(thunk_reaches(0x1000, far, 0, toc));
        assert!(thunk_reaches(0x1000, 0x1000 + (1 << 29), 0, 0x1_0000_0000));
        assert!(!thunk_reaches(0x1000, 0x3_0000_0000, 1, toc));
    }

    /// The far form computes r2 + v for any v, as the instructions would.
    #[test]
    fn far_thunks_build_any_offset() {
        for v in [0u64, 1 << 40, (-0x1234_5678_9abc_i64) as u64, 0x7fff_8000_ffff_8000] {
            let w = r12_from_toc64(v);
            let mut r12 = (i64::from((w[0] & 0xffff) as u16 as i16) << 16) as u64;
            r12 |= u64::from(w[1] & 0xffff);
            r12 <<= 32;
            r12 |= u64::from(w[3] & 0xffff) << 16;
            r12 |= u64::from(w[4] & 0xffff);
            assert_eq!(r12, v, "{v:#x}");
        }
    }
}
