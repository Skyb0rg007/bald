//! 32-bit PowerPC relocation application, after mold's `arch-ppc32.cc`.
//!
//! Every field is big-endian. The 16-bit forms fill an instruction's
//! immediate halfword (the relocation names the halfword itself), branches
//! keep their opcode and AA/LK bits, and words are plain values.
//!
//! A call through the PLT (`R_PPC_PLTREL24`) goes to the PLT entry, which
//! finds its `.got.plt` slot without r30; the relocation's addend, which
//! says where r30 points for GNU ld's per-object call stubs, is ignored, as
//! mold ignores it. A branch out of reach goes through the thunk the layout
//! planned for it.

use anyhow::{Result, bail};
use bald_binary_read::endian::{Be, ByteOrder};
use bald_elf_ppc32::{
    BRANCH_RANGE, DTP_OFFSET, R_PPC_ADDR14, R_PPC_ADDR14_BRNTAKEN, R_PPC_ADDR14_BRTAKEN, R_PPC_ADDR16, R_PPC_ADDR16_HA,
    R_PPC_ADDR16_HI, R_PPC_ADDR16_LO, R_PPC_ADDR24, R_PPC_ADDR30, R_PPC_ADDR32, R_PPC_DTPMOD32, R_PPC_DTPREL16,
    R_PPC_DTPREL16_HA, R_PPC_DTPREL16_HI, R_PPC_DTPREL16_LO, R_PPC_DTPREL32, R_PPC_GOT_TLSGD16, R_PPC_GOT_TLSGD16_HA,
    R_PPC_GOT_TLSGD16_HI, R_PPC_GOT_TLSGD16_LO, R_PPC_GOT_TLSLD16, R_PPC_GOT_TLSLD16_HA, R_PPC_GOT_TLSLD16_HI,
    R_PPC_GOT_TLSLD16_LO, R_PPC_GOT_TPREL16, R_PPC_GOT_TPREL16_HA, R_PPC_GOT_TPREL16_HI, R_PPC_GOT_TPREL16_LO,
    R_PPC_GOT16, R_PPC_GOT16_HA, R_PPC_GOT16_HI, R_PPC_GOT16_LO, R_PPC_LOCAL24PC, R_PPC_NONE, R_PPC_PLT16_HA,
    R_PPC_PLT16_HI, R_PPC_PLT16_LO, R_PPC_PLT32, R_PPC_PLTCALL, R_PPC_PLTREL24, R_PPC_PLTREL32, R_PPC_PLTSEQ,
    R_PPC_REL14, R_PPC_REL14_BRNTAKEN, R_PPC_REL14_BRTAKEN, R_PPC_REL16, R_PPC_REL16_HA, R_PPC_REL16_HI,
    R_PPC_REL16_LO, R_PPC_REL24, R_PPC_REL32, R_PPC_TLS, R_PPC_TLSGD, R_PPC_TLSLD, R_PPC_TPREL16, R_PPC_TPREL16_HA,
    R_PPC_TPREL16_HI, R_PPC_TPREL16_LO, R_PPC_TPREL32, R_PPC_UADDR16, R_PPC_UADDR32, ha, hi, lo,
};
use bald_elf_ppc32::{R_PPC_REL16DX_HA, rel16dx_ha};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, STT_TLS};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};

use bald_output_apply_routing::tls;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_reloc_scan::symbol_name;
use bald_reloc_scan_ppc32::calls::{Calls, branch_addend};
use bald_reloc_scan_ppc32::name;
use bald_resolve_types::Resolution;

/// Replace the bits of the instruction at `o` that `mask` selects.
fn patch(b: &mut [u8], o: usize, mask: u32, v: u32) {
    Be::put_at::<u32>(b, o, (Be::get_at::<u32>(b, o) & !mask) | (v & mask));
}

fn branch14(b: &mut [u8], o: usize, rtype: u32, v: i64, backwards: bool) {
    patch(b, o, 0xfffc, v as u32);
    if matches!(rtype, R_PPC_ADDR14_BRTAKEN | R_PPC_ADDR14_BRNTAKEN | R_PPC_REL14_BRTAKEN | R_PPC_REL14_BRNTAKEN) {
        let taken = matches!(rtype, R_PPC_ADDR14_BRTAKEN | R_PPC_REL14_BRTAKEN);
        patch(b, o, 1 << 21, u32::from(taken ^ backwards) << 21);
    }
}

/// How many bytes a relocation touches at its offset, for the bounds check.
fn width(rtype: u32) -> usize {
    match rtype {
        R_PPC_ADDR16..=R_PPC_ADDR16_HA
        | R_PPC_GOT16..=R_PPC_GOT16_HA
        | R_PPC_UADDR16
        | R_PPC_PLT16_LO..=R_PPC_PLT16_HA
        | R_PPC_TPREL16..=R_PPC_TPREL16_HA
        | R_PPC_DTPREL16..=R_PPC_DTPREL16_HA
        | R_PPC_GOT_TLSGD16..=R_PPC_GOT_TPREL16_HA
        | R_PPC_REL16..=R_PPC_REL16_HA => 2,
        _ => 4,
    }
}

/// Apply every relocation of one input section. `merged` maps a section
/// symbol in a merged section, plus its addend, to the output address.
pub fn apply_section<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    mut merged: impl FnMut(usize, i64) -> Result<u64>,
) -> Result<()> {
    let file = job.section.file();
    let shndx = job.section.section().index();
    let debug_tombstones = bald_output_debug_relocs::Tombstones::new(obj, layout, job);
    let relas = obj.relas_scratch(shndx)?;
    let relas = &relas.view();
    let values = &layout.values[file.index()];
    let symbol_flags = &layout.symbol_flags[file.index()];
    let alloc = obj.sections[shndx].sh_flags & SHF_ALLOC != 0;
    let code = obj.sections[shndx].sh_flags & SHF_EXECINSTR != 0;
    let tp = layout.tp_addr as i64;
    let dtp = (layout.tls_vaddr + DTP_OFFSET) as i64;
    // `_GLOBAL_OFFSET_TABLE_`, the start of `.got`: GOT-relative forms count
    // from it.
    let got = layout.got_base as i64;
    let slot = |sym: usize, kind: fn(GotTarget) -> GotEntry| -> Result<i64> {
        let id = InputSymbolId::new(file, SymbolId::from_usize_unchecked(sym));
        Ok(layout.got_slot(obj, resolution, id, kind)? as i64)
    };
    // What an inline PLT sequence's slot is relative to, as GNU ld decides:
    // r30 = `.got2` + the addend in `-fPIC` code (whose addend says so),
    // `_GLOBAL_OFFSET_TABLE_` in other PIC code, nothing (`lis`) otherwise.
    // A PPC32 section address cannot equal this 64-bit sentinel.
    let mut got2 = u64::MAX;
    let pic = layout.shared || layout.pie;
    let inline_plt_base = |a: i64, got2: &mut u64| {
        if a >= 0x8000 {
            if *got2 == u64::MAX {
                *got2 = got2_addr(obj, layout, job) as u64;
            }
            *got2 as i64 + a
        } else if pic {
            got
        } else {
            0
        }
    };
    let calls = Calls {
        resolution,
        shared: layout.shared,
        preemptible: layout.dynamic.as_ref().map(|dynamic| dynamic.preemptible),
        plt: layout.dynamic.as_ref().and_then(|dynamic| {
            let plt = &layout.outsecs[dynamic.plt_sec?];
            Some((plt.addr + dynamic.plt_header_size, dynamic.plt_map))
        }),
    };
    let mut weak_cache = u64::MAX;
    for (index, rela) in relas.iter().enumerate() {
        let rela = &rela;
        let rtype = rela.rtype();
        if matches!(rtype, R_PPC_NONE | R_PPC_TLSLD | R_PPC_PLTSEQ | R_PPC_PLTCALL) {
            continue;
        }
        if layout.lld
            && !layout.shared
            && matches!(rtype, R_PPC_REL24 | R_PPC_PLTREL24)
            && bald_reloc_scan_ppc32::gd_marker(relas, index).is_some_and(|marker| {
                !layout.tls_loader_bound(obj, resolution, InputSymbolId::new(file, SymbolId::from_u32(marker.sym())))
            })
        {
            continue;
        }
        let sym = SymbolId::from_u32(rela.sym()).index();
        if sym >= values.len() {
            bail!("{}: relocation references bad symbol index {sym}", obj.name);
        }
        if let Some(debug) = &debug_tombstones
            && let Some(value) = debug.value(obj, layout, resolution, job, sym)
            && debug.write(rtype, dst, rela.r_offset as usize, value)?
        {
            continue;
        }
        let esym = &obj.symbols[sym];
        let err = |what: &str| {
            anyhow::anyhow!("{}: relocation {} against `{}` {what}", obj.name, name(rtype), symbol_name(obj, sym))
        };
        let off = rela.r_offset as usize;
        if off.checked_add(width(rtype)).is_none_or(|end| end > dst.len()) {
            return Err(err("has out-of-bounds offset"));
        }
        let mut weak_undef = || {
            if weak_cache >> 1 != sym as u64 {
                let unresolved =
                    undefined_weak(obj, resolution, layout, InputSymbolId::new(file, SymbolId::from_u32(rela.sym())));
                weak_cache = ((sym as u64) << 1) | u64::from(unresolved);
            }
            weak_cache & 1 != 0
        };
        // Only locally bound weak TLS has no block. A runtime provider's
        // references must still reach the slots allocated by the scan.
        if esym.sym_type() == STT_TLS
            && matches!(rtype, R_PPC_TPREL16 | R_PPC_TPREL16_LO | R_PPC_TPREL16_HI | R_PPC_TPREL16_HA | R_PPC_TPREL32)
            && values[sym].get(layout.symbol_flags[file.index()][sym]) == Some(0)
            && weak_undef()
            && !layout.tls_loader_bound(obj, resolution, InputSymbolId::new(file, SymbolId::from_u32(rela.sym())))
        {
            continue;
        }
        let a = rela.r_addend;
        if !pic
            && !layout.lld
            && sym
                .checked_sub(obj.first_global)
                .and_then(|i| resolution.file_globals[file.index()].get(i))
                .is_some_and(|g| bald_reloc_scan_ppc32::protected::imported(layout.global_flags[g.index()]))
            && matches!(rtype, R_PPC_ADDR16_HA | R_PPC_ADDR16_LO)
        {
            let address = slot(sym, GotEntry::Addr)? as u64;
            if rtype == R_PPC_ADDR16_HA {
                Be::put_at::<u16>(dst, off, ha(address));
            } else if bald_reloc_scan_ppc32::protected::pair(obj.section_bytes(shndx)?, relas, index) {
                patch(dst, off - 2, 0xfc00_0000, 32 << 26);
                Be::put_at::<u16>(dst, off, lo(address));
            } else {
                Be::put_at::<u16>(dst, off, lo(a as u64));
            }
            continue;
        }
        let s = if symbol_flags[sym] & bald_input_types::symbol_flags::DISCARDED != 0 {
            (bald_output_apply_routing::discarded::value(job, obj, layout, sym, rela.r_offset, a)? as i64)
                .wrapping_sub(a)
        } else if symbol_flags.get(sym).is_some_and(|flags| flags & bald_input_types::symbol_flags::MERGE != 0) {
            merged(sym, a)? as i64 - a
        } else {
            let Some(value) = values[sym].get(layout.symbol_flags[file.index()][sym]) else {
                return Err(err("is undefined"));
            };
            value as i64
        };
        let p = (job.addr + rela.r_offset) as i64;
        if !alloc {
            // Debug information holds addresses and DTP-relative offsets
            // only, as mold's `apply_reloc_nonalloc` allows.
            match rtype {
                R_PPC_ADDR32 | R_PPC_UADDR32 => Be::put_at::<u32>(dst, off, (s + a) as u32),
                // A discarded variable's tombstone, which lld biases.
                R_PPC_DTPREL32 => {
                    let dtp = tls::dtp_base(layout, symbol_flags[sym], dtp, DTP_OFFSET as i64);
                    Be::put_at::<u32>(dst, off, (s + a - dtp) as u32);
                }
                _ => return Err(err("is not allowed in a non-allocated section")),
            }
            continue;
        }
        // LLD rejects split GOT TLS forms; never half-relax their marker.
        if layout.lld
            && matches!(
                rtype,
                R_PPC_GOT_TPREL16_LO
                    | R_PPC_GOT_TPREL16_HI
                    | R_PPC_GOT_TPREL16_HA
                    | R_PPC_GOT_TLSGD16_LO
                    | R_PPC_GOT_TLSGD16_HI
                    | R_PPC_GOT_TLSGD16_HA
            )
        {
            return Err(err("unknown relocation"));
        }
        let local_tls = layout.lld
            && !layout.shared
            && !layout.tls_loader_bound(obj, resolution, InputSymbolId::new(file, SymbolId::from_u32(rela.sym())));
        if local_tls && matches!(rtype, R_PPC_GOT_TPREL16 | R_PPC_GOT_TLSGD16 | R_PPC_TLS | R_PPC_TLSGD) {
            let v = if weak_undef() { a as u64 } else { (s + a - tp) as u64 };
            let at = off & !3;
            // Inline PLT sequences mark each instruction, unlike the direct
            // `bl` this relaxation replaces. Do not turn their loads/mtctr
            // into repeated TP-offset additions.
            if rtype == R_PPC_TLSGD && !direct_gd_call(Be::get_at::<u32>(dst, at)) {
                return Err(err("marks an unsupported inline-PLT TLS relaxation; a direct bl is required"));
            }
            match rtype {
                R_PPC_GOT_TLSGD16 => Be::put_at::<u32>(dst, at, 0x3c62_0000 | u32::from(ha(v))),
                R_PPC_TLSGD => Be::put_at::<u32>(dst, at, 0x3863_0000 | u32::from(lo(v))),
                R_PPC_GOT_TPREL16 => {
                    let rt = Be::get_at::<u32>(dst, at) & 0x03e0_0000;
                    Be::put_at::<u32>(dst, at, 0x3c02_0000 | rt | u32::from(ha(v)));
                }
                _ => {
                    let insn = Be::get_at::<u32>(dst, at);
                    let op = ppc_tls_d_form(insn)
                        .ok_or_else(|| err("marks an instruction with no TLS D-form equivalent"))?;
                    Be::put_at::<u32>(dst, at, op | (insn & 0x03ff_0000) | u32::from(lo(v)));
                }
            }
            continue;
        }
        if matches!(rtype, R_PPC_TLS | R_PPC_TLSGD) {
            continue;
        }
        let fits16 = |v: i64| (-0x8000..0x8000).contains(&v);
        match rtype {
            R_PPC_ADDR32 | R_PPC_UADDR32 => Be::put_at::<u32>(dst, off, (s + a) as u32),
            R_PPC_REL32 => Be::put_at::<u32>(dst, off, (s + a - p) as u32),
            R_PPC_REL16DX_HA => {
                let field = rel16dx_ha(s.wrapping_add(a).wrapping_sub(p) as u64);
                patch(dst, off, 0x001f_ffc1, field);
            }
            R_PPC_PLTREL32 => {
                let callee = calls.callee(file.index(), obj, rela, sym, s as u64);
                Be::put_at::<u32>(dst, off, (callee.unwrap_or(0) as i64 + a - p) as u32);
            }
            R_PPC_DTPREL32 => {
                let value = if !layout.lld && weak_undef() { a } else { s + a - dtp };
                Be::put_at::<u32>(dst, off, value as u32);
            }
            // An executable's own thread-pointer offset and module ID.
            R_PPC_TPREL32 => Be::put_at::<u32>(dst, off, (s + a - tp) as u32),
            R_PPC_DTPMOD32 => Be::put_at::<u32>(dst, off, 1),
            // word30 = (S + A - P) >> 2 in the high 30 bits: despite its
            // name, a PC-relative word that keeps its two low bits.
            R_PPC_ADDR30 => patch(dst, off, !3, (s + a - p) as u32),
            R_PPC_ADDR24 => {
                // ELF32 addresses wrap: the high 32 MiB is reachable by
                // an absolute branch's sign-extended displacement too.
                let v = i64::from((s + a) as i32);
                if !(-BRANCH_RANGE..BRANCH_RANGE).contains(&v) || v & 3 != 0 {
                    return Err(err("is out of range"));
                }
                patch(dst, off, 0x03ff_fffc, v as u32);
            }
            R_PPC_ADDR14 | R_PPC_ADDR14_BRTAKEN | R_PPC_ADDR14_BRNTAKEN => {
                let v = i64::from((s + a) as i32);
                if !fits16(v) || v & 3 != 0 {
                    return Err(err("is out of range"));
                }
                branch14(dst, off, rtype, v, s + a - p < 0);
            }
            R_PPC_REL14 | R_PPC_REL14_BRTAKEN | R_PPC_REL14_BRNTAKEN => {
                let target = calls.callee(file.index(), obj, rela, sym, s as u64);
                let mut distance = target.map_or(0, |target| target as i64 + a - p);
                if target.is_some()
                    && !fits16(i64::from(distance as i32))
                    && let Some(thunk) = (layout.veneer_route).get_at(p as u64, || (job.output.start() + off) as u64)
                {
                    distance = thunk as i64 - p;
                }
                let v = i64::from(distance as i32);
                if target.is_some() && (v as u64).wrapping_add(0x8000) & !0xfffc != 0 {
                    return Err(err(&format!("branch is out of range: {v:#x}")));
                }
                branch14(dst, off, rtype, v, distance < 0);
            }
            R_PPC_REL24 | R_PPC_LOCAL24PC | R_PPC_PLTREL24 => {
                let a = branch_addend(rela).unwrap_or(a);
                // A weak function nobody defined has no destination: the
                // call is guarded and never runs, so it branches to itself.
                let target = calls.callee(file.index(), obj, rela, sym, s as u64);
                let mut v = target.map_or(0, |target| target as i64 + a - p);
                if !(-BRANCH_RANGE..BRANCH_RANGE).contains(&v)
                    && let Some(thunk) = (layout.veneer_route).get_at(p as u64, || (job.output.start() + off) as u64)
                {
                    v = thunk as i64 - p;
                }
                if !(-BRANCH_RANGE..BRANCH_RANGE).contains(&v) || v & 3 != 0 {
                    return Err(err(&format!("branch is out of range: {v:#x}")));
                }
                patch(dst, off, 0x03ff_fffc, v as u32);
            }
            _ => {
                // The 16-bit halves: a value, then the half the type names.
                let v = match rtype {
                    R_PPC_ADDR16 | R_PPC_ADDR16_LO | R_PPC_ADDR16_HI | R_PPC_ADDR16_HA | R_PPC_UADDR16 => s + a,
                    R_PPC_REL16 | R_PPC_REL16_LO | R_PPC_REL16_HI | R_PPC_REL16_HA => s + a - p,
                    R_PPC_GOT16 | R_PPC_GOT16_LO | R_PPC_GOT16_HI | R_PPC_GOT16_HA => {
                        slot(sym, GotEntry::Addr)? + a - got
                    }
                    // An inline PLT call's slot (`-mlongcall`, `-fno-plt`):
                    // mold's GOT slot, as GNU ld reaches its PLT slot. Outside
                    // PIC output the slot is absolute, as in GNU ld, whatever
                    // register the PIC code's `addis` adds it to: that
                    // becomes a `lis` (r30 need not point anywhere, and in
                    // `-fpic` code linked into an executable it does not
                    // point where the addend says).
                    R_PPC_PLT16_LO | R_PPC_PLT16_HI | R_PPC_PLT16_HA if !pic => {
                        if rtype == R_PPC_PLT16_HA
                            && let Some(insn) = insn_at(dst, off)
                            && insn >> 26 == 15
                        {
                            Be::put_at::<u32>(dst, off & !3, insn & !(0x1f << 16));
                        }
                        slot(sym, GotEntry::Addr)?
                    }
                    R_PPC_PLT16_LO | R_PPC_PLT16_HI | R_PPC_PLT16_HA => {
                        slot(sym, GotEntry::Addr)? - inline_plt_base(a, &mut got2)
                    }
                    R_PPC_TPREL16 | R_PPC_TPREL16_LO | R_PPC_TPREL16_HI | R_PPC_TPREL16_HA => s + a - tp,
                    R_PPC_DTPREL16 | R_PPC_DTPREL16_LO | R_PPC_DTPREL16_HI | R_PPC_DTPREL16_HA => s + a - dtp,
                    R_PPC_GOT_TLSGD16 | R_PPC_GOT_TLSGD16_LO | R_PPC_GOT_TLSGD16_HI | R_PPC_GOT_TLSGD16_HA => {
                        let target = bald_reloc::got_target(
                            obj,
                            resolution,
                            InputSymbolId::new(file, SymbolId::from_u32(rela.sym())),
                        )?;
                        (layout.got_addr
                            + layout.got.tls_offset(
                                target,
                                GotEntry::TlsIndex,
                                a,
                                bald_got_types::tls::Addend::Reject,
                            )?) as i64
                            - got
                    }
                    R_PPC_GOT_TLSLD16 | R_PPC_GOT_TLSLD16_LO | R_PPC_GOT_TLSLD16_HI | R_PPC_GOT_TLSLD16_HA => {
                        (layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?) as i64 + a - got
                    }
                    R_PPC_GOT_TPREL16 | R_PPC_GOT_TPREL16_LO | R_PPC_GOT_TPREL16_HI | R_PPC_GOT_TPREL16_HA => {
                        let target = bald_reloc::got_target(
                            obj,
                            resolution,
                            InputSymbolId::new(file, SymbolId::from_u32(rela.sym())),
                        )?;
                        (layout.got_addr
                            + layout.got.tls_offset(target, GotEntry::TpOff, a, bald_got_types::tls::Addend::Reject)?)
                            as i64
                            - got
                    }
                    R_PPC_PLT32 => {
                        let v = slot(sym, GotEntry::Addr)? - inline_plt_base(a, &mut got2);
                        Be::put_at::<u32>(dst, off, v as u32);
                        continue;
                    }
                    other => {
                        return Err(bald_error::unsupported(format!(
                            "{}: {} is not supported for ppc32",
                            obj.name,
                            name(other)
                        )));
                    }
                };
                let u = v as u64;
                match rtype {
                    // Unadjusted, full-width halves: the value must fit.
                    R_PPC_ADDR16 | R_PPC_UADDR16 => {
                        // An address is 32 bits: 0xffff8000 is -0x8000.
                        if !addr16_range(code, insn_at(dst, off)).contains(&i64::from(v as i32)) {
                            return Err(err(&format!("is out of range: {v:#x}")));
                        }
                        Be::put_at::<u16>(dst, off, lo(u));
                    }
                    R_PPC_REL16 | R_PPC_GOT16 | R_PPC_TPREL16 | R_PPC_DTPREL16 | R_PPC_GOT_TLSGD16
                    | R_PPC_GOT_TLSLD16 | R_PPC_GOT_TPREL16 => {
                        // GNU ld's 32-bit `bfd_vma` wraps a distance across
                        // the top of the address space; lld's 64-bit one does not.
                        let checked = if rtype == R_PPC_REL16 && !layout.lld { i64::from(v as i32) } else { v };
                        if !fits16(checked) {
                            return Err(err(&format!("is out of range: {v:#x}")));
                        }
                        Be::put_at::<u16>(dst, off, lo(u));
                    }
                    R_PPC_ADDR16_HI | R_PPC_REL16_HI | R_PPC_GOT16_HI | R_PPC_PLT16_HI | R_PPC_TPREL16_HI
                    | R_PPC_DTPREL16_HI | R_PPC_GOT_TLSGD16_HI | R_PPC_GOT_TLSLD16_HI | R_PPC_GOT_TPREL16_HI => {
                        Be::put_at::<u16>(dst, off, hi(u))
                    }
                    R_PPC_ADDR16_HA | R_PPC_REL16_HA | R_PPC_GOT16_HA | R_PPC_PLT16_HA | R_PPC_TPREL16_HA
                    | R_PPC_DTPREL16_HA | R_PPC_GOT_TLSGD16_HA | R_PPC_GOT_TLSLD16_HA | R_PPC_GOT_TPREL16_HA => {
                        Be::put_at::<u16>(dst, off, ha(u))
                    }
                    _ => Be::put_at::<u16>(dst, off, lo(u)),
                }
            }
        }
    }
    Ok(())
}

/// The cold half of the one-word symbol/status cache. Keep its table
/// lookups out of the relocation loop's register allocation.
#[cold]
#[inline(never)]
fn undefined_weak(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    symbol: InputSymbolId,
) -> bool {
    layout.undefined_weak(obj, resolution, symbol)
}

/// What an `R_PPC_ADDR16` may hold, as GNU ld decides: in code, a signed
/// immediate, except for the unsigned ones of `andi.`, `ori` and `xori`
/// and `cmpli`'s either; in data, a halfword either way, allowing an
/// address to wrap.
fn addr16_range(code: bool, insn: Option<u32>) -> std::ops::RangeInclusive<i64> {
    match insn.map(|insn| insn >> 26) {
        _ if !code => -0x1_0000..=0xffff,
        Some(10) => -0x1_0000..=0xffff,
        Some(24 | 26 | 28) => 0..=0xffff,
        _ => -0x8000..=0x7fff,
    }
}

/// The instruction whose halfword is at `off`, if the section holds it.
fn insn_at(dst: &[u8], off: usize) -> Option<u32> {
    let at = off & !3;
    dst.get(at..at + 4).map(|_| Be::get_at::<u32>(dst, at))
}

/// Where this object's `.got2` landed: what its `-fPIC` code's r30 is
/// relative to (0 when it has none).
#[cold]
fn got2_addr(obj: &ObjectFile<'_>, layout: &RelocationLayout<'_, '_>, job: &Job) -> i64 {
    let placements = &layout.placements[job.section.file().index()];
    obj.sections
        .iter()
        .position(|section| obj.section_name(section) == b".got2")
        .and_then(|index| {
            let placement = placements.get(index)?;
            let section = placement.out_sec.output_section()?;
            Some((layout.outsecs[section].addr + placement.offset) as i64)
        })
        .unwrap_or(0)
}

/// X-form TLS access to D-form: add, integer loads and stores. Other
/// instructions are diagnosed rather than silently retaining a GOT read.
fn ppc_tls_d_form(insn: u32) -> Option<u32> {
    if insn >> 26 != 31 {
        return None;
    }
    let opcode = match (insn >> 1) & 0x3ff {
        266 => 14,
        23 => 32,
        87 => 34,
        151 => 36,
        215 => 38,
        279 => 40,
        343 => 42,
        407 => 44,
        535 => 48,
        599 => 50,
        663 => 52,
        727 => 54,
        _ => return None,
    };
    Some(opcode << 26)
}

fn direct_gd_call(insn: u32) -> bool {
    insn & 0xfc00_0003 == 0x4800_0001
}

#[cfg(test)]
mod tests {
    use super::direct_gd_call;

    #[test]
    fn gd_relaxation_accepts_relative_calls_not_inline_plt_or_tail_branches() {
        for instruction in [0x4800_0001, 0x4bff_fffd, 0x49ff_fffd] {
            assert!(direct_gd_call(instruction));
        }
        for instruction in [0x3d7e_0000, 0x816b_0000, 0x7d69_03a6, 0x4e80_0421, 0x4800_0000, 0x4800_0003] {
            assert!(!direct_gd_call(instruction));
        }
    }
}
