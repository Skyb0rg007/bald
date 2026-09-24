//! ppc64 (ELFv2) relocation application.
//!
//! A section is applied as a unit, like riscv64's: the TLS rewrites decided
//! by the scan depend on whether the section carries its sequence markers,
//! and a relaxed `bl __tls_get_addr` carries two relocations — its marker
//! and the call — of which only the marker may act.
//!
//! Calls are where ppc64 differs most from the other targets. A direct `bl`
//! to a function in this module enters at its *local* entry point, past the
//! two instructions that derive r2 from r12, because the caller's r2 is
//! already right. A `bl` that reaches another module goes through a stub
//! that saves r2 in the caller's frame, and the `nop` the compiler left after
//! the call becomes the `ld r2, 24(r1)` that restores it.

mod tls;

use anyhow::{Result, bail};
use bald_elf::{STT_GNU_IFUNC, STT_SECTION};
use bald_elf_abi::Rela;
use bald_elf_ppc64::*;
use bald_input_types::{InputSymbolId, ObjectFile, SectionId, SymbolId};
use bald_layout_types::{GotEntry, GotTarget};
use bald_output_apply_types::{Job, RelocationLayout};
use bald_reloc::got_target;
use bald_reloc_scan::{GF_IFUNC, GF_INTERPOSABLE};
use bald_reloc_scan_ppc64::{
    TlsForm, gd_form, ie_form, ld_form, marker_insn, section_has_tls_markers,
};
use bald_resolve_types::Resolution;

pub(crate) fn read16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub(crate) fn write16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn read32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub(crate) fn write32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
/// Store a DS-form displacement, keeping the two low bits that select the
/// instruction.
fn write_ds(b: &mut [u8], o: usize, v: u64) {
    write16(b, o, (read16(b, o) & 3) | (v as u16 & 0xfffc));
}

/// How many bytes a relocation touches at its offset, for the bounds check
/// ahead of it. The TLS markers rewrite the call and the `nop` after it.
fn width(rtype: u32) -> usize {
    match rtype {
        R_PPC64_ADDR64 | R_PPC64_REL64 | R_PPC64_DTPREL64 | R_PPC64_TPREL64 => 8,
        R_PPC64_PCREL34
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

/// Per-section facts every relocation reads.
pub(crate) struct Section<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub toc: i64,
    pub tp: i64,
    pub dtp: i64,
}

impl Section<'_, '_> {
    pub(crate) fn err(&self, rtype: u32, sym: usize, what: &str) -> anyhow::Error {
        let name = rtype_name(rtype).map_or_else(|| format!("type {rtype}"), str::to_owned);
        anyhow::anyhow!(
            "{}: relocation {name} against `{}` {what}",
            self.obj.name,
            String::from_utf8_lossy(self.obj.sym_name(&self.obj.symbols[sym]))
        )
    }

    fn global(&self, sym: usize) -> Option<bald_input_types::GlobalId> {
        (sym >= self.obj.first_global).then(|| {
            self.resolution.file_globals[self.job.section.file().index()]
                [sym - self.obj.first_global]
        })
    }

    fn flags(&self, sym: usize) -> u8 {
        self.global(sym)
            .map_or(0, |g| self.layout.global_flags[g.index()])
    }

    pub(crate) fn interposable(&self, sym: usize) -> bool {
        self.flags(sym) & GF_INTERPOSABLE != 0
    }

    /// S + A, with a section symbol in a merged section mapped through the
    /// fragment its addend selects.
    pub(crate) fn value_of(&self, rela: &Rela, sym: usize) -> Result<i64> {
        let file = self.job.section.file().index();
        if self.layout.merge_sym[file]
            .get(sym)
            .copied()
            .unwrap_or(false)
        {
            let shndx = SectionId::from_u32(self.obj.sym_shndx(sym));
            let placement = &self.layout.placements[file][shndx.index()];
            let map = &self.layout.merge[placement.merge_map().index()];
            let base = self.layout.outsecs[map.outsec.index()].addr;
            let offset = self.obj.symbols[sym]
                .st_value
                .wrapping_add(rela.r_addend as u64);
            let mapped = map
                .map_offset(offset)
                .map_err(|e| anyhow::anyhow!("{}: {e}", self.obj.name))?;
            return Ok((base + mapped) as i64);
        }
        let Some(value) = self.layout.values[file][sym].get() else {
            bail!(
                "{}: undefined symbol {}",
                self.obj.name,
                String::from_utf8_lossy(self.obj.sym_name(&self.obj.symbols[sym]))
            );
        };
        Ok(value as i64 + rela.r_addend)
    }

    /// The address of this symbol's GOT slot of the given kind.
    pub(crate) fn slot(&self, sym: usize, kind: fn(GotTarget) -> GotEntry) -> Result<i64> {
        let target = got_target(
            self.obj,
            self.resolution,
            InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym)),
        )?;
        Ok((self.layout.got_addr + self.layout.got.offset_of(kind(target))) as i64)
    }

    pub(crate) fn tld_slot(&self) -> i64 {
        (self.layout.got_addr + self.layout.got.offset_of(GotEntry::TlsLdIndex)) as i64
    }

    /// Where a call to `sym` goes, and whether it goes through a stub that
    /// parks r2 in the caller's frame (so the caller must reload it). A
    /// Power10 caller, which keeps no TOC pointer, takes the stub's
    /// PC-relative twin instead, which saves nothing.
    fn call_target(&self, rela: &Rela, sym: usize) -> Result<(i64, bool)> {
        let notoc = rela.rtype() == R_PPC64_REL24_NOTOC;
        let flags = self.flags(sym);
        if flags & GF_INTERPOSABLE != 0
            && let Some(global) = self.global(sym)
            && let Some(dynamic) = self.layout.dynamic.as_ref()
            && let Some(stub) = dynamic.plt_addr(self.layout.outsecs, global)
        {
            if notoc {
                let twin = stub + plt_notoc_shift(dynamic.plt_map.len() as u64);
                return Ok((twin as i64 + rela.r_addend, false));
            }
            return Ok((stub as i64 + rela.r_addend, true));
        }
        let symbol = &self.obj.symbols[sym];
        let (ifunc, st_other) = if sym >= self.obj.first_global {
            (flags & GF_IFUNC != 0, flags)
        } else {
            (symbol.sym_type() == STT_GNU_IFUNC, symbol.st_other)
        };
        let value = self.value_of(rela, sym)?;
        if ifunc {
            // The symbol's value is its `.iplt` address stub; a direct call
            // takes the faster call stub for its kind of caller.
            let count = self
                .layout
                .outsecs
                .iter()
                .find(|section| &*section.name == b".iplt")
                .map_or(0, |section| iplt_count(section.size));
            if notoc {
                return Ok((value + iplt_notoc_shift(count) as i64, false));
            }
            return Ok((value + iplt_toc_shift(count) as i64, true));
        }
        if symbol.sym_type() == STT_SECTION {
            return Ok((value, false));
        }
        let Some(local) = local_entry_offset(st_other) else {
            bail!(self.err(
                rela.rtype(),
                sym,
                "names a function whose local entry is reserved (7)"
            ));
        };
        Ok((value + local as i64, false))
    }
}

/// Apply every relocation of one input section.
pub fn apply_section<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    _src: &'link [u8],
) -> Result<()> {
    let shndx = job.section.section().index();
    let relas = obj.relas_for(shndx)?;
    let s = Section {
        job,
        obj,
        resolution,
        layout,
        toc: (layout.got_addr + TOC_BIAS) as i64,
        tp: layout.tp_addr as i64,
        dtp: (layout.tls_vaddr + DTP_OFFSET) as i64,
    };
    let mut has_markers: Option<bool> = None;
    let mut relaxed_call = None;
    for rela in relas {
        let rtype = rela.rtype();
        if rtype == R_PPC64_NONE {
            continue;
        }
        let sym = SymbolId::from_u32(rela.sym()).index();
        if sym >= obj.symbols.len() {
            bail!("{}: relocation references bad symbol index {sym}", obj.name);
        }
        let off = rela.r_offset as usize;
        // Markers at an odd offset name the instruction a byte before them.
        let insn = marker_insn(rela.r_offset) as usize;
        if insn
            .checked_add(width(rtype))
            .is_none_or(|end| end > dst.len())
        {
            return Err(s.err(rtype, sym, "has out-of-bounds offset"));
        }
        let p = (job.addr + rela.r_offset) as i64;
        let mut markers = || *has_markers.get_or_insert_with(|| section_has_tls_markers(relas));
        let check16 = |v: i64| -> Result<()> {
            if !(-0x8000..0x8000).contains(&v) {
                return Err(s.err(rtype, sym, &format!("is out of range: {v:#x}")));
            }
            Ok(())
        };
        match rtype {
            R_PPC64_ADDR64 => {
                let v = s.value_of(rela, sym)?;
                dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
            }
            R_PPC64_ADDR32 => {
                let v = s.value_of(rela, sym)?;
                if u32::try_from(v).is_err() && i32::try_from(v).is_err() {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                write32(dst, off, v as u32);
            }
            R_PPC64_REL32 => {
                let v = s.value_of(rela, sym)? - p;
                if i32::try_from(v).is_err() {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                write32(dst, off, v as u32);
            }
            R_PPC64_REL64 => {
                let v = s.value_of(rela, sym)? - p;
                dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
            }
            R_PPC64_DTPREL64 => {
                let v = s.value_of(rela, sym)? - s.dtp;
                dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
            }
            R_PPC64_TPREL64 => {
                let v = s.value_of(rela, sym)? - s.tp;
                dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
            }
            R_PPC64_REL24 | R_PPC64_REL24_NOTOC => {
                if relaxed_call == Some(rela.r_offset) {
                    continue;
                }
                apply_call(&s, dst, rela, sym, p)?;
            }
            R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => {
                let v = s.value_of(rela, sym)? - p;
                if !(-0x8000..0x8000).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "branch is out of range"));
                }
                let insn = read32(dst, off);
                write32(dst, off, (insn & !0xfffc) | (v as u32 & 0xfffc));
            }
            R_PPC64_ADDR14 | R_PPC64_ADDR14_BRTAKEN | R_PPC64_ADDR14_BRNTAKEN => {
                let v = s.value_of(rela, sym)?;
                if !(-0x8000..0x8000).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                let insn = read32(dst, off);
                write32(dst, off, (insn & !0xfffc) | (v as u32 & 0xfffc));
            }
            R_PPC64_ADDR24 => {
                let v = s.value_of(rela, sym)?;
                if !(-(1 << 25)..(1 << 25)).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                let insn = read32(dst, off);
                write32(dst, off, (insn & !0x03ff_fffc) | (v as u32 & 0x03ff_fffc));
            }
            R_PPC64_ENTRY
            | R_PPC64_PLTSEQ
            | R_PPC64_PLTSEQ_NOTOC
            | R_PPC64_PLTCALL
            | R_PPC64_PLTCALL_NOTOC
            | R_PPC64_PCREL_OPT => {}
            // 34-bit PC-relative and TP/DTP-relative forms (Power10).
            R_PPC64_PCREL34 => {
                let v = s.value_of(rela, sym)? - p;
                put34(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_GOT_PCREL34 | R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC => {
                let v = s.slot(sym, GotEntry::Addr)? + rela.r_addend - p;
                put34(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_TPREL34 => {
                let v = s.value_of(rela, sym)? - s.tp;
                put34(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_DTPREL34 => {
                let v = s.value_of(rela, sym)? - s.dtp;
                put34(&s, dst, off, v, rtype, sym)?;
            }
            // TLS: the forms the scan chose, rewritten or relocated.
            R_PPC64_GOT_TLSGD16
            | R_PPC64_GOT_TLSGD16_LO
            | R_PPC64_GOT_TLSGD16_HI
            | R_PPC64_GOT_TLSGD16_HA
            | R_PPC64_GOT_TLSGD_PCREL34 => {
                let form = gd_form(layout.shared, s.interposable(sym), markers());
                tls::general_dynamic(&s, dst, rela, sym, p, form)?;
            }
            R_PPC64_GOT_TLSLD16
            | R_PPC64_GOT_TLSLD16_LO
            | R_PPC64_GOT_TLSLD16_HI
            | R_PPC64_GOT_TLSLD16_HA
            | R_PPC64_GOT_TLSLD_PCREL34 => {
                let form = ld_form(layout.shared, markers());
                tls::local_dynamic(&s, dst, rela, sym, p, form)?;
            }
            R_PPC64_TLSGD => {
                let form = gd_form(layout.shared, s.interposable(sym), markers());
                if form != TlsForm::Keep {
                    relaxed_call = Some(insn as u64);
                    tls::gd_call(&s, dst, rela, sym, form)?;
                }
            }
            R_PPC64_TLSLD => {
                if ld_form(layout.shared, markers()) != TlsForm::Keep {
                    relaxed_call = Some(insn as u64);
                    tls::ld_call(dst, rela);
                }
            }
            R_PPC64_GOT_TPREL16_HA
            | R_PPC64_GOT_TPREL16_LO_DS
            | R_PPC64_GOT_TPREL16_DS
            | R_PPC64_GOT_TPREL16_HI
            | R_PPC64_GOT_TPREL_PCREL34
            | R_PPC64_TLS => {
                let form = if rtype == R_PPC64_GOT_TPREL16_HI {
                    TlsForm::Keep
                } else {
                    ie_form(layout.shared, s.interposable(sym))
                };
                tls::initial_exec(&s, dst, rela, sym, p, form)?;
            }
            _ => {
                // The 16-bit halves: a value, then the half the type names.
                let v = match rtype {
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
                    | R_PPC64_ADDR16_DS
                    | R_PPC64_ADDR16_LO_DS => s.value_of(rela, sym)?,
                    R_PPC64_TOC16 | R_PPC64_TOC16_LO | R_PPC64_TOC16_HI | R_PPC64_TOC16_HA
                    | R_PPC64_TOC16_DS | R_PPC64_TOC16_LO_DS => s.value_of(rela, sym)? - s.toc,
                    R_PPC64_REL16 | R_PPC64_REL16_LO | R_PPC64_REL16_HI | R_PPC64_REL16_HA => {
                        s.value_of(rela, sym)? - p
                    }
                    R_PPC64_GOT16 | R_PPC64_GOT16_LO | R_PPC64_GOT16_HI | R_PPC64_GOT16_HA
                    | R_PPC64_GOT16_DS | R_PPC64_GOT16_LO_DS | R_PPC64_PLT16_LO
                    | R_PPC64_PLT16_HI | R_PPC64_PLT16_HA | R_PPC64_PLT16_LO_DS => {
                        s.slot(sym, GotEntry::Addr)? + rela.r_addend - s.toc
                    }
                    R_PPC64_TPREL16
                    | R_PPC64_TPREL16_LO
                    | R_PPC64_TPREL16_HI
                    | R_PPC64_TPREL16_HA
                    | R_PPC64_TPREL16_DS
                    | R_PPC64_TPREL16_LO_DS
                    | R_PPC64_TPREL16_HIGH
                    | R_PPC64_TPREL16_HIGHA
                    | R_PPC64_TPREL16_HIGHER
                    | R_PPC64_TPREL16_HIGHERA
                    | R_PPC64_TPREL16_HIGHEST
                    | R_PPC64_TPREL16_HIGHESTA => s.value_of(rela, sym)? - s.tp,
                    R_PPC64_DTPREL16
                    | R_PPC64_DTPREL16_LO
                    | R_PPC64_DTPREL16_HI
                    | R_PPC64_DTPREL16_HA
                    | R_PPC64_DTPREL16_DS
                    | R_PPC64_DTPREL16_LO_DS
                    | R_PPC64_DTPREL16_HIGH
                    | R_PPC64_DTPREL16_HIGHA
                    | R_PPC64_DTPREL16_HIGHER
                    | R_PPC64_DTPREL16_HIGHERA
                    | R_PPC64_DTPREL16_HIGHEST
                    | R_PPC64_DTPREL16_HIGHESTA => s.value_of(rela, sym)? - s.dtp,
                    other => {
                        return Err(bald_error::unsupported(
                            s.err(other, sym, "is not supported for ppc64").to_string(),
                        ));
                    }
                };
                let u = v as u64;
                match rtype {
                    // Unadjusted, full-width halves: the value must fit.
                    R_PPC64_ADDR16 | R_PPC64_TOC16 | R_PPC64_REL16 | R_PPC64_GOT16
                    | R_PPC64_TPREL16 | R_PPC64_DTPREL16 => {
                        check16(v)?;
                        write16(dst, off, lo(u));
                    }
                    R_PPC64_ADDR16_DS | R_PPC64_TOC16_DS | R_PPC64_GOT16_DS
                    | R_PPC64_TPREL16_DS | R_PPC64_DTPREL16_DS => {
                        check16(v)?;
                        if v & 3 != 0 {
                            return Err(s.err(rtype, sym, "is not 4-byte aligned"));
                        }
                        write_ds(dst, off, u);
                    }
                    R_PPC64_ADDR16_LO_DS
                    | R_PPC64_TOC16_LO_DS
                    | R_PPC64_GOT16_LO_DS
                    | R_PPC64_PLT16_LO_DS
                    | R_PPC64_TPREL16_LO_DS
                    | R_PPC64_DTPREL16_LO_DS => {
                        if v & 3 != 0 {
                            return Err(s.err(rtype, sym, "is not 4-byte aligned"));
                        }
                        write_ds(dst, off, u);
                    }
                    R_PPC64_ADDR16_LO | R_PPC64_TOC16_LO | R_PPC64_REL16_LO | R_PPC64_GOT16_LO
                    | R_PPC64_PLT16_LO | R_PPC64_TPREL16_LO | R_PPC64_DTPREL16_LO => {
                        write16(dst, off, lo(u))
                    }
                    R_PPC64_ADDR16_HI
                    | R_PPC64_TOC16_HI
                    | R_PPC64_REL16_HI
                    | R_PPC64_GOT16_HI
                    | R_PPC64_PLT16_HI
                    | R_PPC64_TPREL16_HI
                    | R_PPC64_DTPREL16_HI
                    | R_PPC64_ADDR16_HIGH
                    | R_PPC64_TPREL16_HIGH
                    | R_PPC64_DTPREL16_HIGH => write16(dst, off, hi(u)),
                    R_PPC64_ADDR16_HA
                    | R_PPC64_TOC16_HA
                    | R_PPC64_REL16_HA
                    | R_PPC64_GOT16_HA
                    | R_PPC64_PLT16_HA
                    | R_PPC64_TPREL16_HA
                    | R_PPC64_DTPREL16_HA
                    | R_PPC64_ADDR16_HIGHA
                    | R_PPC64_TPREL16_HIGHA
                    | R_PPC64_DTPREL16_HIGHA => write16(dst, off, ha(u)),
                    R_PPC64_ADDR16_HIGHER | R_PPC64_TPREL16_HIGHER | R_PPC64_DTPREL16_HIGHER => {
                        write16(dst, off, higher(u))
                    }
                    R_PPC64_ADDR16_HIGHERA | R_PPC64_TPREL16_HIGHERA | R_PPC64_DTPREL16_HIGHERA => {
                        write16(dst, off, highera(u))
                    }
                    R_PPC64_ADDR16_HIGHEST | R_PPC64_TPREL16_HIGHEST | R_PPC64_DTPREL16_HIGHEST => {
                        write16(dst, off, highest(u))
                    }
                    _ => write16(dst, off, highesta(u)),
                }
            }
        }
    }
    Ok(())
}

/// Patch a prefixed instruction's 34-bit field after its range check.
pub(crate) fn put34(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    off: usize,
    v: i64,
    rtype: u32,
    sym: usize,
) -> Result<()> {
    if !fits34(v) {
        return Err(s.err(rtype, sym, &format!("is out of range: {v:#x}")));
    }
    patch34(&mut dst[off..off + 8], v as u64);
    Ok(())
}

/// A `bl`: to the target's local entry point in this module, or to a stub
/// that saves r2 — whose caller then reloads it where the `nop` was.
fn apply_call(s: &Section<'_, '_>, dst: &mut [u8], rela: &Rela, sym: usize, p: i64) -> Result<()> {
    let rtype = rela.rtype();
    let off = rela.r_offset as usize;
    let (target, stub) = s.call_target(rela, sym)?;
    // A weak function nobody defined: the call is guarded and never runs,
    // so branch to the call itself rather than fail a range check.
    let v = if target == 0 && s.obj.symbols[sym].is_undef() {
        0
    } else {
        target - p
    };
    if !(-(1 << 25)..(1 << 25)).contains(&v) || v & 3 != 0 {
        return Err(s.err(rtype, sym, &format!("branch is out of range: {v:#x}")));
    }
    let insn = read32(dst, off);
    write32(dst, off, (insn & !0x03ff_fffc) | (v as u32 & 0x03ff_fffc));
    // A tail call (`b`) has no slot and needs none: the stub saved the r2
    // its caller's caller will reload.
    if stub && off + 8 <= dst.len() && read32(dst, off + 4) == NOP {
        write32(dst, off + 4, LD_R2_24_R1);
    }
    Ok(())
}
