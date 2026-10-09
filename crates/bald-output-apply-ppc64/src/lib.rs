//! ppc64 relocation application, for ELFv2 (little-endian) and ELFv1
//! (big-endian), monomorphized on the ABI.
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
//! the call becomes the `ld r2, 24(r1)` that restores it. ELFv1 has no local
//! entry points; its calls name the callee's descriptor, branch to the code
//! the descriptor points at, and restore r2 from `40(r1)`.

mod tls;

use anyhow::{Result, bail};
use bald_elf::Arch;
use bald_elf_abi::Rela;
use bald_elf_ppc64::{
    Abi, DTP_OFFSET, NOP, R_PPC64_ADDR14, R_PPC64_ADDR14_BRNTAKEN, R_PPC64_ADDR14_BRTAKEN,
    R_PPC64_ADDR16, R_PPC64_ADDR16_DS, R_PPC64_ADDR16_HA, R_PPC64_ADDR16_HI, R_PPC64_ADDR16_HIGH,
    R_PPC64_ADDR16_HIGHA, R_PPC64_ADDR16_HIGHER, R_PPC64_ADDR16_HIGHERA, R_PPC64_ADDR16_HIGHEST,
    R_PPC64_ADDR16_HIGHESTA, R_PPC64_ADDR16_LO, R_PPC64_ADDR16_LO_DS, R_PPC64_ADDR24,
    R_PPC64_ADDR32, R_PPC64_DTPREL16, R_PPC64_DTPREL16_DS, R_PPC64_DTPREL16_HA,
    R_PPC64_DTPREL16_HI, R_PPC64_DTPREL16_HIGH, R_PPC64_DTPREL16_HIGHA, R_PPC64_DTPREL16_HIGHER,
    R_PPC64_DTPREL16_HIGHERA, R_PPC64_DTPREL16_HIGHEST, R_PPC64_DTPREL16_HIGHESTA,
    R_PPC64_DTPREL16_LO, R_PPC64_DTPREL16_LO_DS, R_PPC64_DTPREL34, R_PPC64_DTPREL64, R_PPC64_ENTRY,
    R_PPC64_GOT_PCREL34, R_PPC64_GOT_TLSGD_PCREL34, R_PPC64_GOT_TLSGD16, R_PPC64_GOT_TLSGD16_HA,
    R_PPC64_GOT_TLSGD16_HI, R_PPC64_GOT_TLSGD16_LO, R_PPC64_GOT_TLSLD_PCREL34, R_PPC64_GOT_TLSLD16,
    R_PPC64_GOT_TLSLD16_HA, R_PPC64_GOT_TLSLD16_HI, R_PPC64_GOT_TLSLD16_LO,
    R_PPC64_GOT_TPREL_PCREL34, R_PPC64_GOT_TPREL16_DS, R_PPC64_GOT_TPREL16_HA,
    R_PPC64_GOT_TPREL16_HI, R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_GOT16, R_PPC64_GOT16_DS,
    R_PPC64_GOT16_HA, R_PPC64_GOT16_HI, R_PPC64_GOT16_LO, R_PPC64_GOT16_LO_DS, R_PPC64_NONE,
    R_PPC64_PCREL_OPT, R_PPC64_PCREL34, R_PPC64_PLT_PCREL34, R_PPC64_PLT_PCREL34_NOTOC,
    R_PPC64_PLT16_HA, R_PPC64_PLT16_HI, R_PPC64_PLT16_LO, R_PPC64_PLT16_LO_DS, R_PPC64_PLTCALL,
    R_PPC64_PLTCALL_NOTOC, R_PPC64_PLTSEQ, R_PPC64_PLTSEQ_NOTOC, R_PPC64_REL14,
    R_PPC64_REL14_BRNTAKEN, R_PPC64_REL14_BRTAKEN, R_PPC64_REL16, R_PPC64_REL16_HA,
    R_PPC64_REL16_HI, R_PPC64_REL16_LO, R_PPC64_REL24, R_PPC64_REL24_NOTOC, R_PPC64_REL32,
    R_PPC64_REL64, R_PPC64_TLS, R_PPC64_TLSGD, R_PPC64_TLSLD, R_PPC64_TOC16, R_PPC64_TOC16_DS,
    R_PPC64_TOC16_HA, R_PPC64_TOC16_HI, R_PPC64_TOC16_LO, R_PPC64_TOC16_LO_DS, R_PPC64_TPREL16,
    R_PPC64_TPREL16_DS, R_PPC64_TPREL16_HA, R_PPC64_TPREL16_HI, R_PPC64_TPREL16_HIGH,
    R_PPC64_TPREL16_HIGHA, R_PPC64_TPREL16_HIGHER, R_PPC64_TPREL16_HIGHERA,
    R_PPC64_TPREL16_HIGHEST, R_PPC64_TPREL16_HIGHESTA, R_PPC64_TPREL16_LO, R_PPC64_TPREL16_LO_DS,
    R_PPC64_TPREL34, R_PPC64_TPREL64, TOC_BIAS, V1, V2, fits34, ha, halfword_field, hi, higher,
    highera, highest, highesta, lo, patch34, reloc_width, rtype_name, toc_relative16,
};
use bald_elf_ppc64_abi::{R_PPC64_ADDR64, R_PPC64_TOC};
use bald_input_types::{InputSymbolId, ObjectFile, SectionId, SymbolId};
use bald_layout_types::{GotEntry, GotTarget};
use bald_output_apply_types::{Job, RelocationLayout};
use bald_ppc64_calls::Calls;
use bald_reloc::got_target;
use bald_reloc_scan::GF_INTERPOSABLE;
use bald_reloc_scan_ppc64::{
    TlsForm, gd_form, ie_form, ld_form, marker_insn, pcrel_marker, section_has_tls_markers,
};
use bald_resolve_types::{Definition, Resolution};

// Fields in the ABI's byte order. A 16-bit field's relocation names the
// halfword itself — the instruction's first in little-endian, its second in
// big-endian — so a rewrite of the whole instruction starts at `insn(off)`.
#[inline(always)]
fn read16<A: Abi>(b: &[u8], o: usize) -> u16 {
    A::get16(&b[o..o + 2])
}
#[inline(always)]
pub(crate) fn write16<A: Abi>(b: &mut [u8], o: usize, v: u16) {
    A::put16(&mut b[o..o + 2], v);
}
#[inline(always)]
pub(crate) fn read32<A: Abi>(b: &[u8], o: usize) -> u32 {
    A::get32(&b[o..o + 4])
}
#[inline(always)]
pub(crate) fn write32<A: Abi>(b: &mut [u8], o: usize, v: u32) {
    A::put32(&mut b[o..o + 4], v);
}
#[inline(always)]
fn write64<A: Abi>(b: &mut [u8], o: usize, v: i64) {
    A::put64(&mut b[o..o + 8], v as u64);
}
/// Replace the bits of the instruction at `o` that `mask` selects.
fn patch<A: Abi>(b: &mut [u8], o: usize, mask: u32, v: u32) {
    write32::<A>(b, o, (read32::<A>(b, o) & !mask) | (v & mask));
}
/// The instruction a 16-bit field at `off` belongs to.
#[inline(always)]
pub(crate) const fn insn(off: usize) -> usize {
    off & !3
}
/// Store a DS-form displacement, keeping the two low bits that select the
/// instruction.
pub(crate) fn write_ds<A: Abi>(b: &mut [u8], o: usize, v: u64) {
    write16::<A>(b, o, (read16::<A>(b, o) & 3) | (v as u16 & 0xfffc));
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
    pub calls: Calls<'a, 'link>,
}

impl Section<'_, '_> {
    fn err(&self, rtype: u32, sym: usize, what: &str) -> anyhow::Error {
        let name = rtype_name(rtype).map_or_else(|| format!("type {rtype}"), str::to_owned);
        anyhow::anyhow!(
            "{}: relocation {name} against {} {what}",
            self.obj.name,
            self.describe(sym)
        )
    }

    /// A symbol as an error names it: a section symbol, which has no name
    /// of its own, by its section.
    fn describe(&self, sym: usize) -> String {
        let name = self.obj.sym_name(&self.obj.symbols[sym]);
        match self.obj.sym_real_section(sym) {
            Some(shndx) if name.is_empty() => {
                let section = self
                    .obj
                    .sections
                    .get(shndx.index())
                    .map_or(&[][..], |shdr| self.obj.section_name(shdr));
                format!("section `{}`", String::from_utf8_lossy(section))
            }
            _ => format!("`{}`", String::from_utf8_lossy(name)),
        }
    }

    /// The error for `v`, shifted by `bias`, outside `range`: the field's
    /// reach.
    #[cold]
    #[inline(never)]
    fn range_err(
        &self,
        rtype: u32,
        sym: usize,
        v: i64,
        bias: i64,
        range: std::ops::RangeInclusive<i64>,
    ) -> anyhow::Error {
        let (lo, hi) = (range.start() - bias, range.end() - bias);
        // A small-model TOC-relative access reaches 32 KiB either side of
        // the TOC pointer, and a large TOC or GOT is what leaves it.
        let hint = if toc_relative16(rtype) {
            "; the TOC is too large for -mcmodel=small code: recompile it with \
             -mcmodel=medium"
        } else {
            ""
        };
        self.err(
            rtype,
            sym,
            &format!("is out of range: {v} is not in [{lo}, {hi}]{hint}"),
        )
    }

    #[inline]
    fn check_biased(
        &self,
        rtype: u32,
        sym: usize,
        v: i64,
        bias: i64,
        range: std::ops::RangeInclusive<i64>,
    ) -> Result<()> {
        if range.contains(&v.wrapping_add(bias)) {
            return Ok(());
        }
        Err(self.range_err(rtype, sym, v, bias, range))
    }

    /// Fail unless `v` is in `range`.
    #[inline]
    pub(crate) fn check(
        &self,
        rtype: u32,
        sym: usize,
        v: i64,
        range: std::ops::RangeInclusive<i64>,
    ) -> Result<()> {
        self.check_biased(rtype, sym, v, 0, range)
    }

    /// A signed 16-bit field.
    #[inline]
    pub(crate) fn check16(&self, rtype: u32, sym: usize, v: i64) -> Result<()> {
        self.check(rtype, sym, v, -0x8000..=0x7fff)
    }

    /// An `@h` half: the value must be a signed 32-bit one, as GNU ld and
    /// lld require of it.
    #[inline]
    pub(crate) fn check_hi(&self, rtype: u32, sym: usize, v: i64) -> Result<()> {
        self.check(rtype, sym, v, i64::from(i32::MIN)..=i64::from(i32::MAX))
    }

    /// An `@ha` half: the value plus the carry its `@l` partner takes back
    /// must be a signed 32-bit one.
    #[inline]
    pub(crate) fn check_ha(&self, rtype: u32, sym: usize, v: i64) -> Result<()> {
        self.check_biased(
            rtype,
            sym,
            v,
            0x8000,
            i64::from(i32::MIN)..=i64::from(i32::MAX),
        )
    }

    fn global(&self, sym: usize) -> Option<bald_input_types::GlobalId> {
        (sym >= self.obj.first_global).then(|| {
            self.resolution.file_globals[self.job.section.file().index()]
                [sym - self.obj.first_global]
        })
    }

    /// Is `sym` defined in the file this section belongs to?
    fn defined_here(&self, sym: usize) -> bool {
        match self.global(sym) {
            None => true,
            Some(g) => matches!(
                self.resolution.globals[g.index()].def,
                Definition::Section(r) if r.file == self.job.section.file()
            ),
        }
    }

    fn flags(&self, sym: usize) -> u8 {
        self.global(sym)
            .map_or(0, |g| self.layout.global_flags[g.index()])
    }

    fn interposable(&self, sym: usize) -> bool {
        self.flags(sym) & GF_INTERPOSABLE != 0
    }

    /// S + A, with a section symbol in a merged section mapped through the
    /// fragment its addend selects.
    fn value_of(&self, rela: &Rela, sym: usize) -> Result<i64> {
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
    fn slot(&self, sym: usize, kind: fn(GotTarget) -> GotEntry) -> Result<i64> {
        let target = got_target(
            self.obj,
            self.resolution,
            InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym)),
        )?;
        Ok((self.layout.got_addr + self.layout.got.offset_of(kind(target))?) as i64)
    }

    fn tld_slot(&self) -> Result<i64> {
        Ok((self.layout.got_addr + self.layout.got.offset_of(GotEntry::TlsLdIndex)?) as i64)
    }
}

/// Apply every relocation of one input section, in the link's ABI.
pub fn apply_section<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    _src: &'link [u8],
) -> Result<()> {
    if layout.arch == Arch::Ppc64V1 {
        apply_in::<V1>(job, dst, obj, resolution, layout)
    } else {
        apply_in::<V2>(job, dst, obj, resolution, layout)
    }
}

fn apply_in<'link, A: Abi>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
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
        calls: Calls::new(
            resolution,
            layout.values,
            layout.global_flags,
            layout.shared,
            layout.outsecs,
            layout.dynamic.as_ref().and_then(|dynamic| {
                let plt = &layout.outsecs[dynamic.plt_sec?.index()];
                Some((plt.addr + dynamic.plt_header_size, dynamic.plt_map))
            }),
            A::V1,
        )
        .with_files(layout.files),
    };
    let mut has_markers: Option<bool> = None;
    let mut relaxed_call = None;
    for (index, rela) in relas.iter().enumerate() {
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
        // A plain 16-bit field touches its halfword alone, which may be
        // data (`.short sym`) at the end of a section rather than half an
        // instruction: asked only when the instruction is out of bounds.
        if insn
            .checked_add(reloc_width(rtype))
            .is_none_or(|end| end > dst.len())
            && !(halfword_field(rtype) && off.checked_add(2).is_some_and(|end| end <= dst.len()))
        {
            return Err(s.err(rtype, sym, "has out-of-bounds offset"));
        }
        let p = (job.addr + rela.r_offset) as i64;
        let mut markers = || *has_markers.get_or_insert_with(|| section_has_tls_markers(relas));
        match rtype {
            // `R_PPC64_TOC` is an ELFv1 descriptor's TOC word, which names
            // `.TOC.` since the object was read.
            R_PPC64_ADDR64 | R_PPC64_TOC => {
                let v = s.value_of(rela, sym)?;
                write64::<A>(dst, off, v);
            }
            R_PPC64_ADDR32 => {
                let v = s.value_of(rela, sym)?;
                if u32::try_from(v).is_err() && i32::try_from(v).is_err() {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                write32::<A>(dst, off, v as u32);
            }
            R_PPC64_REL32 => {
                let v = s.value_of(rela, sym)? - p;
                if i32::try_from(v).is_err() {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                write32::<A>(dst, off, v as u32);
            }
            R_PPC64_REL64 => {
                let v = s.value_of(rela, sym)? - p;
                write64::<A>(dst, off, v);
            }
            R_PPC64_DTPREL64 => {
                let v = s.value_of(rela, sym)? - s.dtp;
                write64::<A>(dst, off, v);
            }
            R_PPC64_TPREL64 => {
                let v = s.value_of(rela, sym)? - s.tp;
                write64::<A>(dst, off, v);
            }
            R_PPC64_REL24 | R_PPC64_REL24_NOTOC => {
                if relaxed_call == Some(rela.r_offset) {
                    continue;
                }
                apply_call::<A>(&s, dst, rela, sym, p)?;
            }
            R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => {
                let v = s.value_of(rela, sym)? - p;
                if !(-0x8000..0x8000).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "branch is out of range"));
                }
                patch::<A>(dst, off, 0xfffc, v as u32);
            }
            R_PPC64_ADDR14 | R_PPC64_ADDR14_BRTAKEN | R_PPC64_ADDR14_BRNTAKEN => {
                let v = s.value_of(rela, sym)?;
                if !(-0x8000..0x8000).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                patch::<A>(dst, off, 0xfffc, v as u32);
            }
            R_PPC64_ADDR24 => {
                let v = s.value_of(rela, sym)?;
                if !(-(1 << 25)..(1 << 25)).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                patch::<A>(dst, off, 0x03ff_fffc, v as u32);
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
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_GOT_PCREL34 | R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC => {
                let v = s.slot(sym, GotEntry::Addr)? + rela.r_addend - p;
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_TPREL34 => {
                let v = s.value_of(rela, sym)? - s.tp;
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_DTPREL34 => {
                let v = s.value_of(rela, sym)? - s.dtp;
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            // TLS: the forms the scan chose, rewritten or relocated.
            R_PPC64_GOT_TLSGD16
            | R_PPC64_GOT_TLSGD16_LO
            | R_PPC64_GOT_TLSGD16_HI
            | R_PPC64_GOT_TLSGD16_HA
            | R_PPC64_GOT_TLSGD_PCREL34 => {
                let form = gd_form(layout.shared, s.interposable(sym), markers());
                tls::general_dynamic::<A>(&s, dst, rela, sym, p, form)?;
            }
            R_PPC64_GOT_TLSLD16
            | R_PPC64_GOT_TLSLD16_LO
            | R_PPC64_GOT_TLSLD16_HI
            | R_PPC64_GOT_TLSLD16_HA
            | R_PPC64_GOT_TLSLD_PCREL34 => {
                let form = ld_form(layout.shared, markers());
                tls::local_dynamic::<A>(&s, dst, rela, sym, p, form)?;
            }
            R_PPC64_TLSGD => {
                let form = gd_form(layout.shared, s.interposable(sym), markers());
                if form != TlsForm::Keep {
                    relaxed_call = Some(insn as u64);
                    tls::gd_call::<A>(&s, dst, rela, sym, form, pcrel_marker(relas, index))?;
                }
            }
            R_PPC64_TLSLD => {
                if ld_form(layout.shared, markers()) != TlsForm::Keep {
                    relaxed_call = Some(insn as u64);
                    tls::ld_call::<A>(dst, rela, pcrel_marker(relas, index));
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
                tls::initial_exec::<A>(&s, dst, rela, sym, p, form)?;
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
                    // Unadjusted, full-width halves: the value must fit. An
                    // address may be either signed or unsigned (`.short sym`),
                    // as both GNU ld and lld accept.
                    R_PPC64_ADDR16 => {
                        s.check(rtype, sym, v, -0x8000..=0xffff)?;
                        write16::<A>(dst, off, lo(u));
                    }
                    R_PPC64_TOC16 | R_PPC64_REL16 | R_PPC64_GOT16 | R_PPC64_TPREL16
                    | R_PPC64_DTPREL16 => {
                        s.check16(rtype, sym, v)?;
                        write16::<A>(dst, off, lo(u));
                    }
                    R_PPC64_ADDR16_DS | R_PPC64_TOC16_DS | R_PPC64_GOT16_DS
                    | R_PPC64_TPREL16_DS | R_PPC64_DTPREL16_DS => {
                        s.check16(rtype, sym, v)?;
                        if v & 3 != 0 {
                            return Err(s.err(rtype, sym, "is not 4-byte aligned"));
                        }
                        write_ds::<A>(dst, off, u);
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
                        write_ds::<A>(dst, off, u);
                    }
                    R_PPC64_ADDR16_LO | R_PPC64_TOC16_LO | R_PPC64_REL16_LO | R_PPC64_GOT16_LO
                    | R_PPC64_PLT16_LO | R_PPC64_TPREL16_LO | R_PPC64_DTPREL16_LO => {
                        write16::<A>(dst, off, lo(u))
                    }
                    R_PPC64_ADDR16_HI | R_PPC64_TOC16_HI | R_PPC64_REL16_HI | R_PPC64_GOT16_HI
                    | R_PPC64_PLT16_HI | R_PPC64_TPREL16_HI | R_PPC64_DTPREL16_HI => {
                        s.check_hi(rtype, sym, v)?;
                        write16::<A>(dst, off, hi(u));
                    }
                    R_PPC64_ADDR16_HA | R_PPC64_TOC16_HA | R_PPC64_REL16_HA | R_PPC64_GOT16_HA
                    | R_PPC64_PLT16_HA | R_PPC64_TPREL16_HA | R_PPC64_DTPREL16_HA => {
                        s.check_ha(rtype, sym, v)?;
                        write16::<A>(dst, off, ha(u));
                    }
                    // The `_HIGH` forms are bits 16-31 of a wider value,
                    // whose other halves other relocations supply.
                    R_PPC64_ADDR16_HIGH | R_PPC64_TPREL16_HIGH | R_PPC64_DTPREL16_HIGH => {
                        write16::<A>(dst, off, hi(u))
                    }
                    R_PPC64_ADDR16_HIGHA | R_PPC64_TPREL16_HIGHA | R_PPC64_DTPREL16_HIGHA => {
                        write16::<A>(dst, off, ha(u))
                    }
                    R_PPC64_ADDR16_HIGHER | R_PPC64_TPREL16_HIGHER | R_PPC64_DTPREL16_HIGHER => {
                        write16::<A>(dst, off, higher(u))
                    }
                    R_PPC64_ADDR16_HIGHERA | R_PPC64_TPREL16_HIGHERA | R_PPC64_DTPREL16_HIGHERA => {
                        write16::<A>(dst, off, highera(u))
                    }
                    R_PPC64_ADDR16_HIGHEST | R_PPC64_TPREL16_HIGHEST | R_PPC64_DTPREL16_HIGHEST => {
                        write16::<A>(dst, off, highest(u))
                    }
                    _ => write16::<A>(dst, off, highesta(u)),
                }
            }
        }
    }
    Ok(())
}

/// Patch a prefixed instruction's 34-bit field after its range check.
pub(crate) fn put34<A: Abi>(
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
    patch34::<A>(&mut dst[off..off + 8], v as u64);
    Ok(())
}

/// A `bl`: to the target's local entry point in this module, or to a stub
/// that saves r2 — whose caller then reloads it where the `nop` was.
fn apply_call<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    p: i64,
) -> Result<()> {
    let rtype = rela.rtype();
    let off = rela.r_offset as usize;
    let file = s.job.section.file().index();
    let mut value = s.value_of(rela, sym)? as u64;
    // ELFv1: the symbol is the callee's descriptor; branch to its code.
    if A::V1
        && let Some(code) = s.calls.code_address(file, s.obj, sym, rela.r_addend)?
    {
        value = code;
    }
    let Some(plan) = s.calls.plan(file, s.obj, rela, sym, value) else {
        return Err(s.err(
            rtype,
            sym,
            "names a function whose local entry is reserved (7)",
        ));
    };
    // A weak function nobody defined: the call is guarded and never runs,
    // so branch to the call itself rather than fail a range check.
    let v = if plan.target == 0 && s.obj.symbols[sym].is_undef() {
        0
    } else if let Some(thunk) = s.layout.veneer_route.get(p as u64) {
        thunk as i64 - p
    } else if plan.forced.is_some() {
        return Err(bald_error::internal(
            s.err(rtype, sym, "needs a thunk the layout did not plan")
                .to_string(),
        ));
    } else {
        plan.target as i64 - p
    };
    if !(-(1 << 25)..(1 << 25)).contains(&v) || v & 3 != 0 {
        return Err(s.err(rtype, sym, &format!("branch is out of range: {v:#x}")));
    }
    patch::<A>(dst, off, 0x03ff_fffc, v as u32);
    if !plan.restore_r2 {
        return Ok(());
    }
    let next = (off + 8 <= dst.len()).then(|| read32::<A>(dst, off + 4));
    match next {
        // The `nop` compilers leave, and the `cror`s older ones did.
        Some(NOP | CROR_15 | CROR_31) => write32::<A>(dst, off + 4, A::RESTORE_R2),
        Some(next) if next == A::RESTORE_R2 => {}
        // A tail call (`b`) has no slot and needs none: the stub saved the
        // r2 its caller's caller will reload.
        _ if read32::<A>(dst, off) & 1 == 0 => {}
        // Older GCCs call a function recursively without a `nop` even when
        // it is preemptible; like lld, allow it in the file defining it.
        _ if s.defined_here(sym) => {}
        _ => {
            return Err(s.err(
                rtype,
                sym,
                "is a call that lacks a `nop` after it, so can't restore the TOC \
                 pointer (r2) the call's stub saves",
            ));
        }
    }
    Ok(())
}

/// `cror 15, 15, 15` and `cror 31, 31, 31`, which GCC once emitted in place
/// of a call's `nop`.
const CROR_15: u32 = 0x4def_7b82;
const CROR_31: u32 = 0x4fff_fb82;
