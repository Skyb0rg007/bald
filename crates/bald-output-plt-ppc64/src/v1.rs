//! Big-endian ELFv1 PLT, IFUNC stubs and thunks.
//!
//! A function pointer is a descriptor here, and so is each `.got.plt` slot:
//! the loader copies the callee's descriptor into it when it binds the
//! call. A call stub saves r2 in the ELFv1 TOC save slot (`40(r1)`), points
//! r11 at the slot and branches to the shared tail, which loads the entry
//! and the callee's TOC pointer from it. Until the slot is bound, its entry
//! is the glink stub glibc pointed it at (`li r0, index; b resolver`), and
//! mold's resolver loads `_dl_runtime_resolve`'s descriptor and the link
//! map from the reserved first slot.

use bald_elf_ppc64::{
    BCTR, MTCTR_R12, PLT_GLINK, PLT_TAIL, STD_R2_40_R1, TOC_BIAS, V1_DESCRIPTOR, V1_PLT_RESOLVER,
    ha, lo, r12_from_toc64, thunk_is_far, v1_glink_offset,
};
use bald_input_types::GlobalId;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::DynsymMap;

use crate::{PltSections, TRAP, branch, write_jump_slot};

fn put(out: &mut [u8], at: usize, insn: u32) {
    out[at..at + 4].copy_from_slice(&insn.to_be_bytes());
}

fn put_all(out: &mut [u8], at: usize, code: &[u32]) {
    for (i, &insn) in code.iter().enumerate() {
        put(out, at + 4 * i, insn);
    }
}

/// `ld r12, 0(r11); ld r2, 8(r11); mtctr r12; bctr`: enter the function
/// whose descriptor r11 points at, with its TOC pointer.
const TAIL: [u32; 4] = [0xe98b_0000, 0xe84b_0008, MTCTR_R12, BCTR];

/// A call stub at `stub_addr` for the descriptor at `slot`, relative to
/// `toc`: `std r2, 40(r1); addis r11, r2, slot@toc@ha; addi r11, r11,
/// slot@toc@l; b tail`.
fn write_stub(out: &mut [u8], at: usize, stub_addr: u64, slot: u64, toc: u64, tail: u64) {
    let v = slot.wrapping_sub(toc);
    put_all(
        out,
        at,
        &[
            STD_R2_40_R1,
            0x3d62_0000 | u32::from(ha(v)),
            0x396b_0000 | u32::from(lo(v)),
            branch(stub_addr + 12, tail),
        ],
    );
}

/// Write the ELFv1 PLT and its JUMP_SLOT relocations; `.got.plt` is the
/// loader's to fill.
pub fn write_plt(
    out: &mut [u8],
    symbols: &[GlobalId],
    dynsym_map: &DynsymMap,
    sections: PltSections<'_>,
) {
    let PltSections {
        canonical_plts: _,
        plt,
        got_plt,
        rela_plt,
        header_size,
        got_addr,
        ..
    } = sections;
    let base = plt.offset.get() as usize;
    let tail = plt.addr + PLT_TAIL;
    put_all(out, base + PLT_TAIL as usize, &TAIL);
    // mold's PLT0: find this code's address, point r11 at `.got.plt`'s
    // reserved descriptor, and enter `_dl_runtime_resolve` through it with
    // the link map in r11 (the glink stub left the index in r0).
    let resolver = plt.addr + V1_PLT_RESOLVER;
    let to_got_plt = got_plt.addr.wrapping_sub(resolver + 8);
    put_all(
        out,
        base + V1_PLT_RESOLVER as usize,
        &[
            0x7d88_02a6,                             // mflr r12
            0x429f_0005,                             // bcl 20, 31, .+4
            0x7d68_02a6,                             // mflr r11
            0x7d88_03a6,                             // mtlr r12
            0x3d6b_0000 | u32::from(ha(to_got_plt)), // addis r11, r11, .got.plt@ha
            0x396b_0000 | u32::from(lo(to_got_plt)), // addi r11, r11, .got.plt@l
            0xe98b_0000,                             // ld r12, 0(r11)
            0xe84b_0008,                             // ld r2, 8(r11)
            MTCTR_R12,                               // mtctr r12
            0xe96b_0010,                             // ld r11, 16(r11)
            BCTR,                                    // bctr
        ],
    );
    let toc = got_addr + TOC_BIAS;
    for (i, &global) in symbols.iter().enumerate() {
        let index = i as u64;
        let glink_at = PLT_GLINK + v1_glink_offset(index);
        let glink = plt.addr + glink_at;
        let at = base + glink_at as usize;
        if index < 0x8000 {
            put(out, at, 0x3800_0000 | index as u32); // li r0, index
            put(out, at + 4, branch(glink + 4, resolver));
        } else {
            put(out, at, 0x3c00_0000 | (index >> 16) as u32); // lis r0, index@h
            put(out, at + 4, 0x6000_0000 | (index as u32 & 0xffff)); // ori r0, r0, index@l
            put(out, at + 8, branch(glink + 8, resolver));
        }
        let stub = header_size + 16 * index;
        let slot = got_plt.addr + V1_DESCRIPTOR * (1 + index);
        write_stub(out, base + stub as usize, plt.addr + stub, slot, toc, tail);
        write_jump_slot(out, rela_plt, index, slot, dynsym_map, global);
    }
    let glink_end = PLT_GLINK + v1_glink_offset(symbols.len() as u64);
    for at in (glink_end..header_size).step_by(4) {
        put(out, base + at as usize, TRAP);
    }
}

/// Write IFUNC `index`'s call stub, loading the `.igot` descriptor its
/// resolver's result is copied into, and with the first one the tail.
pub fn write_iplt_stub(
    out: &mut [u8],
    iplt: &OutputSection,
    count: usize,
    index: usize,
    slot: u64,
    got_addr: u64,
) {
    let base = iplt.offset.get() as usize;
    let tail = 16 * count as u64;
    let at = 16 * index as u64;
    write_stub(
        out,
        base + at as usize,
        iplt.addr + at,
        slot,
        got_addr + TOC_BIAS,
        iplt.addr + tail,
    );
    if index == 0 {
        put_all(out, base + tail as usize, &TAIL);
    }
}

/// A range-extension thunk at `addr` to `target`, a TOC caller's long
/// branch, which is the only kind ELFv1 has: `addis r12, r2, x@toc@ha;
/// addi r12, r12, x@toc@l; mtctr r12; bctr`, or for a far target
/// (`thunk_is_far`) the whole 64-bit offset from r2 in two slots. With its
/// length.
pub fn thunk_code(addr: u64, target: u64, toc: u64) -> ([u8; 32], usize) {
    let v = target.wrapping_sub(toc);
    let [w0, w1, w2, w3, w4, w5] = r12_from_toc64(v);
    let near = [
        0x3d82_0000 | u32::from(ha(v)),
        0x398c_0000 | u32::from(lo(v)),
        MTCTR_R12,
        BCTR,
    ];
    let far = [w0, w1, w2, w3, w4, w5, MTCTR_R12, BCTR];
    let words: &[u32] = if thunk_is_far(addr, target) || !bald_elf_ppc64::fits_ha(v as i64) {
        &far
    } else {
        &near
    };
    let mut code = [0u8; 32];
    for (at, word) in code.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        at.copy_from_slice(&word.to_be_bytes());
    }
    (code, words.len() * 4)
}
