//! SPARC V9 relocation application, after mold's `arch-sparc64.cc`.
//!
//! Every field is big-endian, and almost every one is a piece of a 32-bit
//! instruction whose relocation replaces its field: `sethi`'s 22 high bits,
//! a 10- or 13-bit immediate, a branch's word displacement. The `HIX22` /
//! `LOX10` pairs build a negative value with `sethi` of its complement and
//! an `xor` whose immediate has the sign bits set.
//!
//! A section is applied as a unit, backwards, as mold does: a
//! general-dynamic `call __tls_get_addr` relaxed to initial-exec swaps
//! places with the instruction in its delay slot, which must already be
//! final when the call is rewritten.
//!
//! What the scan decided is decided again here from the same predicates
//! (`bald_reloc_scan_sparc64`): which TLS form an access takes, and whether
//! a `GOTDATA_OP` load keeps its GOT slot.

use anyhow::{Result, bail};
use bald_binary_read::endian::{Be, ByteOrder};
use bald_elf_sparc64::{
    NOP, R_SPARC_5, R_SPARC_6, R_SPARC_7, R_SPARC_8, R_SPARC_10, R_SPARC_11, R_SPARC_13, R_SPARC_16, R_SPARC_22,
    R_SPARC_32, R_SPARC_64, R_SPARC_DISP8, R_SPARC_DISP16, R_SPARC_DISP32, R_SPARC_DISP64, R_SPARC_GOT10,
    R_SPARC_GOT13, R_SPARC_GOT22, R_SPARC_GOTDATA_HIX22, R_SPARC_GOTDATA_LOX10, R_SPARC_GOTDATA_OP,
    R_SPARC_GOTDATA_OP_HIX22, R_SPARC_GOTDATA_OP_LOX10, R_SPARC_H34, R_SPARC_H44, R_SPARC_HH22, R_SPARC_HI22,
    R_SPARC_HIPLT22, R_SPARC_HIX22, R_SPARC_HM10, R_SPARC_L44, R_SPARC_LM22, R_SPARC_LO10, R_SPARC_LOPLT10,
    R_SPARC_LOX10, R_SPARC_M44, R_SPARC_NONE, R_SPARC_OLO10, R_SPARC_PC_HH22, R_SPARC_PC_HM10, R_SPARC_PC_LM22,
    R_SPARC_PC10, R_SPARC_PC22, R_SPARC_PCPLT10, R_SPARC_PCPLT22, R_SPARC_PCPLT32, R_SPARC_PLT32, R_SPARC_PLT64,
    R_SPARC_REGISTER, R_SPARC_SIZE32, R_SPARC_SIZE64, R_SPARC_TLS_DTPOFF32, R_SPARC_TLS_DTPOFF64, R_SPARC_TLS_GD_ADD,
    R_SPARC_TLS_GD_CALL, R_SPARC_TLS_GD_HI22, R_SPARC_TLS_GD_LO10, R_SPARC_TLS_IE_ADD, R_SPARC_TLS_IE_HI22,
    R_SPARC_TLS_IE_LD, R_SPARC_TLS_IE_LDX, R_SPARC_TLS_IE_LO10, R_SPARC_TLS_LDM_ADD, R_SPARC_TLS_LDM_CALL,
    R_SPARC_TLS_LDM_HI22, R_SPARC_TLS_LDM_LO10, R_SPARC_TLS_LDO_ADD, R_SPARC_TLS_LDO_HIX22, R_SPARC_TLS_LDO_LOX10,
    R_SPARC_TLS_LE_HIX22, R_SPARC_TLS_LE_LOX10, R_SPARC_UA16, R_SPARC_UA32, R_SPARC_UA64, R_SPARC_WDISP10,
    R_SPARC_WDISP16, R_SPARC_WDISP19, R_SPARC_WDISP22, R_SPARC_WDISP30, R_SPARC_WPLT30, r_type, rtype_name, type_data,
};
use bald_elf_types::STT_TLS;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{GlobalId, InputSymbolId, ObjectFile, SymbolId};

use bald_output_apply_routing::tls;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_reloc_scan::{GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE, GF_UNDEFINED_WEAK, TlsForm, tls_form};
use bald_reloc_scan_sparc64::{GotData, gotdata_form, tls_get_addr_symbol};
use bald_resolve_types::Resolution;

/// `add %g7, %o0, %o0`: the delay slot of a general-dynamic call relaxed
/// to initial-exec, adding the loaded TP offset to the thread pointer.
const ADD_G7_O0_O0: u32 = 0x9001_c008;
/// The `%hix`/`%lox` sign bits: `xor`'s 13-bit immediate is sign-extended,
/// and these three bits above the low ten make it negative.
const LOX_SIGN: u32 = 0x1c00;

#[inline]
fn patch(b: &mut [u8], o: usize, mask: u32, v: u32) {
    Be::put_at::<u32>(b, o, (Be::get_at::<u32>(b, o) & !mask) | v);
}
/// Bits `hi..=lo` of `v`, shifted down.
#[inline]
fn bits(v: u64, hi: u32, lo: u32) -> u32 {
    ((v >> lo) & ((1u64 << (hi - lo + 1)) - 1)) as u32
}
#[inline]
fn fits_signed(v: i64, n: u32) -> bool {
    (-(1i64 << (n - 1))..(1i64 << (n - 1))).contains(&v)
}
/// Signed-or-unsigned bounds for instruction and PLT fields. Plain GNU
/// data fields use the full bitfield magnitude in `absolute_field` below.
#[inline]
fn fits_field(v: i64, n: u32) -> bool {
    (-(1i64 << (n - 1))..(1i64 << n)).contains(&v)
}

/// The rs1/rs2/rd register fields of a format-3 instruction.
#[inline]
fn rs1(insn: u32) -> u32 {
    insn & (0x1f << 14)
}
#[inline]
fn rs2(insn: u32) -> u32 {
    insn & 0x1f
}
#[inline]
fn rd(insn: u32) -> u32 {
    insn & (0x1f << 25)
}

/// Bytes a relocation touches at its offset, for the bounds check ahead
/// of it. A general-dynamic call may take the instruction after it.
fn width(rtype: u32) -> usize {
    match rtype {
        R_SPARC_8 | R_SPARC_DISP8 => 1,
        R_SPARC_16 | R_SPARC_UA16 | R_SPARC_DISP16 => 2,
        R_SPARC_64 | R_SPARC_UA64 | R_SPARC_DISP64 | R_SPARC_PLT64 | R_SPARC_REGISTER | R_SPARC_TLS_DTPOFF64
        | R_SPARC_TLS_GD_CALL | R_SPARC_SIZE64 => 8,
        _ => 4,
    }
}

/// Per-section facts every relocation reads.
struct Section<'a, 'link> {
    job: &'a Job,
    obj: &'a ObjectFile<'link>,
    resolution: &'a Resolution<'link>,
    layout: &'a RelocationLayout<'a, 'link>,
}

impl Section<'_, '_> {
    fn global(&self, sym: usize) -> Option<GlobalId> {
        (sym >= self.obj.first_global)
            .then(|| self.resolution.file_globals[self.job.section.file().index()][sym - self.obj.first_global])
    }

    fn flags(&self, sym: usize) -> u8 {
        self.global(sym).map_or(0, |g| self.layout.global_flags[g.index()])
    }

    fn interposable(&self, sym: usize) -> bool {
        self.flags(sym) & GF_INTERPOSABLE != 0
    }

    /// The symbol's value is a constant, not an address that moves with
    /// the image: an absolute symbol, or a weak one nothing defines.
    fn absolute(&self, sym: usize) -> bool {
        match self.global(sym) {
            Some(_) => self.flags(sym) & (GF_BASE_REL | GF_DYNAMIC) == 0,
            None => {
                let esym = &self.obj.symbols[sym];
                esym.is_abs() || esym.is_undef()
            }
        }
    }

    /// The address of this symbol's GOT slot of one kind (allocated in scan).
    fn slot(&self, sym: usize, kind: fn(GotTarget) -> GotEntry) -> Result<u64> {
        let id = InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym));
        self.layout.got_slot(self.obj, self.resolution, id, kind)
    }

    fn address_slot(&self, sym: usize) -> Result<u64> {
        let id = InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym));
        Ok(self.layout.got_addr.wrapping_add(bald_output_apply_routing::got_addr_offset(
            self.obj,
            self.resolution,
            self.layout,
            id,
        )?))
    }

    /// A call's target: a preemptible export of this library, or a weak
    /// function an executable may still bind, through its PLT entry.
    fn call(&self, sym: usize, value: u64) -> u64 {
        if let Some(dynamic) = self.layout.dynamic.as_ref()
            && let Some(g) = self.global(sym)
        {
            let global = &self.resolution.globals[g.index()];
            let routed = dynamic.shared && dynamic.preemptible.contains(&g)
                || value == 0
                    && (global.is_unbound_weak()
                        || matches!(global.def, bald_resolve_types::Definition::Dynamic { .. }));
            if routed && let Some(plt) = dynamic.plt_addr(self.layout.outsecs, g) {
                return plt;
            }
        }
        value
    }

    /// `__tls_get_addr`, which a kept general- or local-dynamic call
    /// reaches without naming it.
    fn tls_get_addr(&self) -> Result<u64> {
        let sym = tls_get_addr_symbol(self.obj)
            .ok_or_else(|| anyhow::anyhow!("{}: no `__tls_get_addr` to call", self.obj.name))?;
        if let (Some(dynamic), Some(g)) = (self.layout.dynamic.as_ref(), self.global(sym))
            && let Some(plt) = dynamic.plt_addr(self.layout.outsecs, g)
        {
            return Ok(plt);
        }
        self.layout.values[self.job.section.file().index()][sym]
            .get(self.layout.symbol_flags[self.job.section.file().index()][sym])
            .ok_or_else(|| anyhow::anyhow!("{}: `__tls_get_addr` is undefined", self.obj.name))
    }
}

/// Apply every relocation of one input section. `merged` answers `S + A`
/// for a relocation against a section symbol of an SHF_MERGE section,
/// whose value depends on the addend.
#[inline(never)]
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
    let s = Section { job, obj, resolution, layout };
    let tp = layout.tp_addr;
    let dtp = layout.tls_vaddr;
    let got = layout.got_base;
    let unallocated = obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0;
    let gnu_bitfield = u32::from(!layout.lld);
    let bias8 = 1u64 << (7 + gnu_bitfield);
    let bias16 = 1u64 << (15 + gnu_bitfield);
    let bias32 = if layout.lld { 0 } else { 1u64 << 32 };

    for rela in relas.iter().rev() {
        let rela = &rela;
        let word = rela.rtype();
        let rtype = r_type(word);
        if rtype == R_SPARC_NONE {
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
            anyhow::anyhow!(
                "{}: relocation {} against `{}` {what}",
                obj.name,
                rtype_name(word),
                obj.sym_display_name(sym)
            )
        };
        let off = rela.r_offset as usize;
        if off.checked_add(width(rtype)).is_none_or(|end| end > dst.len()) {
            return Err(err("has out-of-bounds offset"));
        }
        let weak_undef =
            || layout.undefined_weak(obj, resolution, InputSymbolId::new(file, SymbolId::from_u32(rela.sym())));
        // Only locally bound weak TLS has no block. Loader-bound accesses
        // must follow the scan's GOT allocation and GD relaxation form.
        if esym.sym_type() == STT_TLS
            && matches!(rtype, R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10)
            && values[sym].get(layout.symbol_flags[file.index()][sym]) == Some(0)
            && s.flags(sym) & (GF_UNDEFINED_WEAK | GF_INTERPOSABLE) == GF_UNDEFINED_WEAK
        {
            continue;
        }
        // These GNU fields are filled by symbolic loader records. Their
        // link-time value is neither applied nor range-checked.
        if !layout.lld
            && !unallocated
            && (layout.shared || layout.pie)
            && s.interposable(sym)
            && bald_reloc_scan::loader_type_word(layout.arch, word)
        {
            continue;
        }
        if !layout.lld && layout.shared && matches!(rtype, R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10) {
            continue;
        }
        let a = rela.r_addend;
        let sa = if symbol_flags[sym] & bald_input_types::symbol_flags::DISCARDED != 0 {
            bald_output_apply_routing::discarded::value(job, obj, layout, sym, rela.r_offset, a)?
        } else if symbol_flags.get(sym).is_some_and(|flags| flags & bald_input_types::symbol_flags::MERGE != 0) {
            merged(sym, a)?
        } else {
            let Some(value) = values[sym].get(layout.symbol_flags[file.index()][sym]) else {
                return Err(err("is undefined"));
            };
            value.wrapping_add_signed(a)
        };
        let p = job.addr.wrapping_add(rela.r_offset);
        let pc = sa.wrapping_sub(p);
        // What a PLT form names: the PLT entry where the loader may bind
        // the call elsewhere.
        let via_plt = || s.call(sym, sa.wrapping_sub_signed(a)).wrapping_add_signed(a);
        let check = |v: i64, ok: bool| {
            if ok { Ok(v) } else { Err(err("is out of range")) }
        };
        // Most fields fit: consult loader binding only after the ordinary range check fails.
        let loader_field = || {
            !layout.lld
                && (layout.shared || layout.pie)
                && bald_reloc_scan::loader_type_word(bald_elf_types::Arch::Sparc64, rtype)
                && s.interposable(sym)
        };
        let field = |v: i64, n: u32| check(v, fits_field(v, n) || loader_field());
        let absolute_field = |v: i64, n: u32| {
            let (bias, width) = match n {
                8 => (bias8, 2 * bias8),
                16 => (bias16, 2 * bias16),
                32 => (bias32, (1u64 << 32) + bias32),
                _ => unreachable!("not an absolute data field"),
            };
            check(v, (v as u64).wrapping_add(bias) < width || loader_field())
        };
        let signed = |v: i64, n: u32| check(v, fits_signed(v, n));
        let insn = if width(rtype) >= 4 { Be::get_at::<u32>(dst, off) } else { 0 };
        match rtype {
            R_SPARC_64 | R_SPARC_UA64 | R_SPARC_REGISTER => {
                let sa = sa.wrapping_sub(tls::tls_base(layout, unallocated, symbol_flags[sym]));
                dst[off..off + 8].copy_from_slice(&sa.to_be_bytes())
            }
            R_SPARC_PLT64 => dst[off..off + 8].copy_from_slice(&via_plt().to_be_bytes()),
            R_SPARC_PLT32 => {
                let v = via_plt() as i64;
                Be::put_at::<u32>(dst, off, field(v, 32)? as u32);
            }
            R_SPARC_32 | R_SPARC_UA32 => {
                let sa = sa.wrapping_sub(tls::tls_base(layout, unallocated, symbol_flags[sym]));
                Be::put_at::<u32>(dst, off, absolute_field(sa as i64, 32)? as u32);
            }
            R_SPARC_16 | R_SPARC_UA16 => {
                let v = absolute_field(sa as i64, 16)?;
                dst[off..off + 2].copy_from_slice(&(v as u16).to_be_bytes());
            }
            R_SPARC_8 => dst[off] = absolute_field(sa as i64, 8)? as u8,
            R_SPARC_5 | R_SPARC_6 | R_SPARC_7 | R_SPARC_10 | R_SPARC_11 | R_SPARC_13 | R_SPARC_22 => {
                let n = match rtype {
                    R_SPARC_5 => 5,
                    R_SPARC_6 => 6,
                    R_SPARC_7 => 7,
                    R_SPARC_10 => 10,
                    R_SPARC_11 => 11,
                    R_SPARC_13 => 13,
                    _ => 22,
                };
                let v = field(sa as i64, n)?;
                patch(dst, off, (1 << n) - 1, bits(v as u64, n - 1, 0));
            }
            R_SPARC_DISP8 => dst[off] = signed(pc as i64, 8)? as u8,
            R_SPARC_DISP16 => {
                let v = signed(pc as i64, 16)?;
                dst[off..off + 2].copy_from_slice(&(v as u16).to_be_bytes());
            }
            R_SPARC_PCPLT32 => {
                let v = via_plt().wrapping_sub(p) as i64;
                Be::put_at::<u32>(dst, off, signed(v, 32)? as u32);
            }
            R_SPARC_DISP32 => Be::put_at::<u32>(dst, off, signed(pc as i64, 32)? as u32),
            R_SPARC_DISP64 => dst[off..off + 8].copy_from_slice(&pc.to_be_bytes()),
            // A 16-bit word displacement split around the register fields
            // (bits 21:20 and 13:0), as GNU ld places it.
            R_SPARC_WDISP10 => {
                let v = signed(via_plt().wrapping_sub(p) as i64, 12)? as u64;
                if v & 3 != 0 {
                    return Err(err("targets a misaligned address"));
                }
                patch(dst, off, 0x0018_1fe0, (bits(v, 11, 10) << 19) | (bits(v, 9, 2) << 5));
            }
            R_SPARC_WDISP16 => {
                let v = signed(via_plt().wrapping_sub(p) as i64, 18)? as u64;
                patch(dst, off, 0x0030_3fff, (bits(v, 17, 16) << 20) | bits(v, 15, 2));
            }
            R_SPARC_WDISP19 => {
                let v = signed(via_plt().wrapping_sub(p) as i64, 21)? as u64;
                patch(dst, off, 0x7_ffff, bits(v, 20, 2));
            }
            R_SPARC_WDISP22 => {
                let v = signed(via_plt().wrapping_sub(p) as i64, 24)? as u64;
                patch(dst, off, 0x3f_ffff, bits(v, 23, 2));
            }
            // A call: 30 bits of words, so all of a 32-bit address space
            // either way. A weak function nothing defines is never called.
            R_SPARC_WDISP30 | R_SPARC_WPLT30 => {
                let target = via_plt();
                let v = target.wrapping_sub(p) as i64;
                if !fits_signed(v, 32) && (target != 0 || !weak_undef()) {
                    return Err(err("is out of branch range"));
                }
                patch(dst, off, 0x3fff_ffff, bits(v as u64, 31, 2));
            }
            // `%hi` names a 32-bit address; `%lm` is the middle of a longer one.
            R_SPARC_HI22 => {
                patch(dst, off, 0x3f_ffff, bits(check(sa as i64, sa >> 32 == 0 || loader_field())? as u64, 31, 10))
            }
            R_SPARC_LM22 => patch(dst, off, 0x3f_ffff, bits(sa, 31, 10)),
            R_SPARC_LO10 => patch(dst, off, 0x3ff, bits(sa, 9, 0)),
            R_SPARC_HIPLT22 => {
                let v = via_plt();
                patch(dst, off, 0x3f_ffff, bits(check(v as i64, v >> 32 == 0)? as u64, 31, 10));
            }
            R_SPARC_LOPLT10 => patch(dst, off, 0x3ff, bits(via_plt(), 9, 0)),
            R_SPARC_PC10 => patch(dst, off, 0x3ff, bits(pc, 9, 0)),
            // `%pc22` holds bits 31:10 of a 32-bit distance, GNU ld's
            // "bitfield" check; `%pc_lm22` is the middle of a longer one.
            R_SPARC_PC22 => patch(dst, off, 0x3f_ffff, bits(field(pc as i64, 32)? as u64, 31, 10)),
            R_SPARC_PC_LM22 => patch(dst, off, 0x3f_ffff, bits(pc, 31, 10)),
            R_SPARC_PCPLT10 => patch(dst, off, 0x3ff, bits(via_plt().wrapping_sub(p), 9, 0)),
            R_SPARC_PCPLT22 => {
                let v = field(via_plt().wrapping_sub(p) as i64, 32)?;
                patch(dst, off, 0x3f_ffff, bits(v as u64, 31, 10));
            }
            // `or`'s 13-bit immediate: the low ten bits of the address, plus
            // the second addend carried in the type word.
            R_SPARC_OLO10 => {
                let low = bits(sa, 9, 0);
                let v = if word == R_SPARC_OLO10 {
                    low
                } else {
                    let v = i64::from(low) + i64::from(type_data(word));
                    bits(signed(v, 13)? as u64, 12, 0)
                };
                patch(dst, off, 0x1fff, v);
            }
            R_SPARC_HH22 => patch(dst, off, 0x3f_ffff, bits(sa, 63, 42)),
            R_SPARC_HM10 => patch(dst, off, 0x3ff, bits(sa, 41, 32)),
            R_SPARC_PC_HH22 => patch(dst, off, 0x3f_ffff, bits(pc, 63, 42)),
            R_SPARC_PC_HM10 => patch(dst, off, 0x3ff, bits(pc, 41, 32)),
            R_SPARC_HIX22 => patch(dst, off, 0x3f_ffff, bits(!sa, 31, 10)),
            R_SPARC_LOX10 => patch(dst, off, 0x1fff, bits(sa, 9, 0) | LOX_SIGN),
            // The medium/low code model's 44-bit address space.
            R_SPARC_H34 => {
                patch(dst, off, 0x3f_ffff, bits(check(sa as i64, sa < 1 << 34 || loader_field())? as u64, 33, 12))
            }
            R_SPARC_H44 => {
                patch(dst, off, 0x3f_ffff, bits(check(sa as i64, sa < 1 << 44 || loader_field())? as u64, 43, 22))
            }
            R_SPARC_M44 => patch(dst, off, 0x3ff, bits(sa, 21, 12)),
            R_SPARC_L44 => patch(dst, off, 0xfff, bits(sa, 11, 0)),
            // GOT-relative slot offsets (the psABI's G, with no addend).
            R_SPARC_GOT10 | R_SPARC_GOT13 | R_SPARC_GOT22 => {
                let g = s.address_slot(sym)?.wrapping_sub(got);
                match rtype {
                    R_SPARC_GOT10 => patch(dst, off, 0x3ff, bits(g, 9, 0)),
                    R_SPARC_GOT13 => {
                        let g = check(g as i64, g < 1 << 12)? as u64;
                        patch(dst, off, 0x1fff, bits(g, 12, 0));
                    }
                    _ => patch(dst, off, 0x3f_ffff, bits(g, 31, 10)),
                }
            }
            // An address relative to the GOT, as a `%hix`/`%lox` pair.
            R_SPARC_GOTDATA_HIX22 | R_SPARC_GOTDATA_LOX10 => {
                let v = sa.wrapping_sub(got);
                let v = check(v as i64, fits_signed(v as i64, 33))? as u64;
                if rtype == R_SPARC_GOTDATA_HIX22 {
                    patch(dst, off, 0x3f_ffff, hix22(v));
                } else {
                    patch(dst, off, 0x1fff, lox10(v));
                }
            }
            R_SPARC_GOTDATA_OP_HIX22 | R_SPARC_GOTDATA_OP_LOX10 | R_SPARC_GOTDATA_OP => {
                let id = InputSymbolId::new(job.section.file(), SymbolId::from_usize_unchecked(sym));
                let resolver = !layout.iplt.resolver_words.is_empty()
                    && bald_output_apply_routing::ifunc_address_slot(obj, resolution, layout, id)?.is_some();
                let mut form = gotdata_form(s.interposable(sym) || resolver, s.absolute(sym));
                let base = if form == GotData::GotRelative { got } else { 0 };
                // The `%hix`/`%lox` pair reaches [-2^32, 2^32). A value
                // beyond keeps its GOT load, as GNU ld keeps it; the
                // decision is the symbol's, so the three relocations of
                // one sequence agree.
                if form != GotData::Slot && !fits_signed(sa.wrapping_sub_signed(a).wrapping_sub(base) as i64, 33) {
                    if a != 0 {
                        return Err(err("is out of range"));
                    }
                    form = GotData::Slot;
                }
                let value = match form {
                    GotData::Slot => s.address_slot(sym)?.wrapping_sub(got),
                    GotData::Absolute | GotData::GotRelative => {
                        check(sa.wrapping_sub(base) as i64, fits_signed(sa.wrapping_sub(base) as i64, 33))? as u64
                    }
                };
                match (rtype, form) {
                    (R_SPARC_GOTDATA_OP_HIX22, GotData::Slot) => patch(dst, off, 0x3f_ffff, bits(value, 31, 10)),
                    (R_SPARC_GOTDATA_OP_HIX22, _) => patch(dst, off, 0x3f_ffff, hix22(value)),
                    (R_SPARC_GOTDATA_OP_LOX10, GotData::Slot) => patch(dst, off, 0x1fff, bits(value, 9, 0)),
                    (R_SPARC_GOTDATA_OP_LOX10, _) => patch(dst, off, 0x1fff, lox10(value)),
                    (_, GotData::Slot) => {}
                    // ldx [%rs1 + %rs2], %rd  ->  mov %rs2, %rd
                    (_, GotData::Absolute) => Be::put_at::<u32>(dst, off, 0x8010_0000 | rs2(insn) | rd(insn)),
                    // ldx [%rs1 + %rs2], %rd  ->  add %rs1, %rs2, %rd
                    (_, GotData::GotRelative) => {
                        Be::put_at::<u32>(dst, off, 0x8000_0000 | rs1(insn) | rs2(insn) | rd(insn))
                    }
                }
            }
            R_SPARC_TLS_GD_HI22 | R_SPARC_TLS_GD_LO10 | R_SPARC_TLS_GD_ADD | R_SPARC_TLS_GD_CALL => {
                general_dynamic(&s, dst, rela, sym, sa, p, insn)?;
            }
            R_SPARC_TLS_LDM_HI22 | R_SPARC_TLS_LDM_LO10 => {
                let v = if layout.shared {
                    (layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?)
                        .wrapping_add_signed(a)
                        .wrapping_sub(got)
                } else {
                    tp.wrapping_sub(dtp)
                };
                if rtype == R_SPARC_TLS_LDM_HI22 {
                    patch(dst, off, 0x3f_ffff, bits(v, 31, 10));
                } else {
                    patch(dst, off, 0x3ff, bits(v, 9, 0));
                }
            }
            // add %rs1, %rs2, %rd  ->  sub %g7, %rs2, %rd: the block's start
            // is TP minus its size, which the HI22/LO10 pair now loads.
            R_SPARC_TLS_LDM_ADD if !layout.shared => Be::put_at::<u32>(dst, off, 0x8021_c000 | rs2(insn) | rd(insn)),
            R_SPARC_TLS_LDM_CALL => {
                if layout.shared {
                    let v = s.tls_get_addr()?.wrapping_add_signed(a).wrapping_sub(p);
                    patch(dst, off, 0x3fff_ffff, bits(v, 31, 2));
                } else {
                    Be::put_at::<u32>(dst, off, NOP);
                }
            }
            R_SPARC_TLS_LDO_HIX22 => patch(dst, off, 0x3f_ffff, bits(sa.wrapping_sub(dtp), 31, 10)),
            R_SPARC_TLS_LDO_LOX10 => patch(dst, off, 0x1fff, bits(sa.wrapping_sub(dtp), 9, 0)),
            R_SPARC_TLS_IE_HI22 | R_SPARC_TLS_IE_LO10 if !layout.lld && !layout.shared && !s.interposable(sym) => {
                let value = sa.wrapping_sub(tp);
                if rtype == R_SPARC_TLS_IE_HI22 {
                    patch(dst, off, 0x3f_ffff, bits(!value, 31, 10));
                } else {
                    Be::put_at::<u32>(dst, off, 0x8018_2000 | rs1(insn) | rd(insn) | lox10_tp(value));
                }
            }
            R_SPARC_TLS_IE_LD | R_SPARC_TLS_IE_LDX if !layout.lld && !layout.shared && !s.interposable(sym) => {
                Be::put_at::<u32>(
                    dst,
                    off,
                    if rs2(insn) << 25 == rd(insn) { NOP } else { 0x8010_0000 | rs2(insn) | rd(insn) },
                );
            }
            R_SPARC_TLS_IE_HI22 | R_SPARC_TLS_IE_LO10 => {
                let v = s.slot(sym, GotEntry::TpOff)?.wrapping_add_signed(a).wrapping_sub(got);
                if rtype == R_SPARC_TLS_IE_HI22 {
                    patch(dst, off, 0x3f_ffff, bits(v, 31, 10));
                } else {
                    patch(dst, off, 0x3ff, bits(v, 9, 0));
                }
            }
            R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 if !layout.lld && layout.shared => {
                patch(dst, off, if rtype == R_SPARC_TLS_LE_HIX22 { 0x3f_ffff } else { 0x1fff }, 0);
            }
            R_SPARC_TLS_LE_HIX22 => patch(dst, off, 0x3f_ffff, bits(!sa.wrapping_sub(tp), 31, 10)),
            R_SPARC_TLS_LE_LOX10 => patch(dst, off, 0x1fff, lox10_tp(sa.wrapping_sub(tp))),
            // A discarded variable's tombstone is written as is.
            R_SPARC_TLS_DTPOFF32 | R_SPARC_TLS_DTPOFF64 => {
                let v = sa.wrapping_sub(tls::dtp_base(layout, symbol_flags[sym], dtp as i64, 0) as u64);
                if rtype == R_SPARC_TLS_DTPOFF32 {
                    Be::put_at::<u32>(dst, off, v as u32);
                } else {
                    dst[off..off + 8].copy_from_slice(&v.to_be_bytes());
                }
            }
            R_SPARC_SIZE32 => Be::put_at::<u32>(dst, off, symbol_size(&s, sym).wrapping_add_signed(a) as u32),
            R_SPARC_SIZE64 => {
                dst[off..off + 8].copy_from_slice(&symbol_size(&s, sym).wrapping_add_signed(a).to_be_bytes())
            }
            // Markers of sequences whose other members do the work.
            R_SPARC_TLS_LDM_ADD | R_SPARC_TLS_LDO_ADD | R_SPARC_TLS_IE_LD | R_SPARC_TLS_IE_LDX | R_SPARC_TLS_IE_ADD => {
            }
            _ => {
                return Err(bald_error::unsupported(err("is not supported for sparc64").to_string()));
            }
        }
    }
    Ok(())
}

/// `%hix(v)`: `sethi` of the complement for a negative value.
#[inline]
fn hix22(v: u64) -> u32 {
    let v = v as i64;
    bits(if v < 0 { !v } else { v } as u64, 31, 10)
}

/// `%lox(v)`: the low ten bits, sign bits set for a negative value.
#[inline]
fn lox10(v: u64) -> u32 {
    bits(v, 9, 0) | if (v as i64) < 0 { LOX_SIGN } else { 0 }
}

/// `%tle_lox10`: a TP offset is always negative in variant 2.
#[inline]
fn lox10_tp(v: u64) -> u32 {
    bits(v, 9, 0) | LOX_SIGN
}

/// The size of the symbol's definition, for `R_SPARC_SIZE32`: wherever it
/// is defined (another object, a common symbol, or a shared library's
/// `.dynsym`), as mold writes it statically.
fn symbol_size(s: &Section<'_, '_>, sym: usize) -> u64 {
    bald_reloc::symbol_size(
        s.layout.files,
        s.obj,
        s.resolution,
        InputSymbolId::new(s.job.section.file(), SymbolId::from_usize_unchecked(sym)),
        Some(s.layout.deletions),
    )
}

/// One member of a general-dynamic sequence:
///
/// ```text
/// sethi %tgd_hi22(x), %l1
/// add   %l1, %tgd_lo10(x), %l1
/// add   %l7, %l1, %o0, %tgd_add(x)
/// call  __tls_get_addr, %tgd_call(x)
/// ```
///
/// kept in a library, or rewritten to load the TP offset from its GOT slot
/// (initial-exec) or to compute the address from TP itself (local-exec).
fn general_dynamic(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &bald_elf_abi::Rela,
    sym: usize,
    sa: u64,
    p: u64,
    insn: u32,
) -> Result<()> {
    let rtype = r_type(rela.rtype());
    let off = rela.r_offset as usize;
    let a = rela.r_addend;
    let layout = s.layout;
    let got = layout.got_base;
    let tpoff = sa.wrapping_sub(layout.tp_addr);
    let form = tls_form(layout.shared, s.interposable(sym));
    let slot = |kind| -> Result<u64> { Ok(s.slot(sym, kind)?.wrapping_add_signed(a).wrapping_sub(got)) };
    match (rtype, form) {
        (R_SPARC_TLS_GD_HI22, TlsForm::GeneralDynamic) => {
            patch(dst, off, 0x3f_ffff, bits(slot(GotEntry::TlsIndex)?, 31, 10))
        }
        (R_SPARC_TLS_GD_HI22, TlsForm::InitialExec) => patch(dst, off, 0x3f_ffff, bits(slot(GotEntry::TpOff)?, 31, 10)),
        (R_SPARC_TLS_GD_HI22, TlsForm::LocalExec) => patch(dst, off, 0x3f_ffff, bits(!tpoff, 31, 10)),
        (R_SPARC_TLS_GD_LO10, TlsForm::GeneralDynamic) => patch(dst, off, 0x3ff, bits(slot(GotEntry::TlsIndex)?, 9, 0)),
        // add %rs1, %rs2, %rd  ->  or %rs1, slot, %rd
        (R_SPARC_TLS_GD_LO10, TlsForm::InitialExec) => {
            Be::put_at::<u32>(dst, off, 0x8010_2000 | rs1(insn) | rd(insn) | bits(slot(GotEntry::TpOff)?, 9, 0))
        }
        // add %rs1, %rs2, %rd  ->  xor %rs1, %lox(offset), %rd
        (R_SPARC_TLS_GD_LO10, TlsForm::LocalExec) => {
            Be::put_at::<u32>(dst, off, 0x8018_2000 | rs1(insn) | rd(insn) | lox10_tp(tpoff))
        }
        (R_SPARC_TLS_GD_ADD, TlsForm::GeneralDynamic) => {}
        // add %rs1, %rs2, %rd  ->  ldx [%rs1 + %rs2], %rd
        (R_SPARC_TLS_GD_ADD, TlsForm::InitialExec) => {
            Be::put_at::<u32>(dst, off, 0xc058_0000 | rs1(insn) | rs2(insn) | rd(insn))
        }
        // add %rs1, %rs2, %rd  ->  add %g7, %rs2, %rd
        (R_SPARC_TLS_GD_ADD, TlsForm::LocalExec) => Be::put_at::<u32>(dst, off, 0x8001_c000 | rs2(insn) | rd(insn)),
        (R_SPARC_TLS_GD_CALL, TlsForm::GeneralDynamic) => {
            let v = s.tls_get_addr()?.wrapping_add_signed(a).wrapping_sub(p);
            patch(dst, off, 0x3fff_ffff, bits(v, 31, 2));
        }
        // The call becomes the instruction from its delay slot (the load,
        // already rewritten: relocations apply backwards), and the delay
        // slot adds TP, keeping the order the branch's delay gave them.
        (R_SPARC_TLS_GD_CALL, TlsForm::InitialExec) => {
            let delayed = Be::get_at::<u32>(dst, off + 4);
            Be::put_at::<u32>(dst, off, delayed);
            Be::put_at::<u32>(dst, off + 4, ADD_G7_O0_O0);
        }
        (R_SPARC_TLS_GD_CALL, TlsForm::LocalExec) => Be::put_at::<u32>(dst, off, NOP),
        _ => unreachable!("not a general-dynamic relocation"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_helpers() {
        assert_eq!(bits(0x1234_5678, 31, 10), 0x1234_5678 >> 10);
        assert_eq!(bits(0x1234_5678, 9, 0), 0x278);
        // -8: sethi %hix(-8) loads the complement's high bits, and the
        // xor's immediate carries the sign.
        let v = (-8i64) as u64;
        assert_eq!(hix22(v), 0);
        assert_eq!(lox10(v), 0x3f8 | LOX_SIGN);
        assert_eq!(lox10(8), 8);
        assert!(fits_field(-1, 8) && fits_field(255, 8) && !fits_field(256, 8));
        assert!(fits_signed(-128, 8) && !fits_signed(128, 8));
    }
}
