//! PowerPC64 relocation application for both byte orders and ELFv1/v2.
use bald_elf_ppc64::{
    R_PPC64_ADDR16_HIGHER34, R_PPC64_ADDR16_HIGHESTA34, R_PPC64_D34, R_PPC64_D34_HA30, R_PPC64_D34_LO,
    R_PPC64_REL16DX_HA, field34, patch34, rel16dx_ha,
};
use bald_got_types::{GotEntry, GotTarget};
use bald_output_apply_util::ppc64::put34;
mod tls;
use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_ppc64::field::{branch14, ds_alignment, patch, put_ds, write16, write32, write64};
use bald_elf_ppc64::{
    Abi, DTP_OFFSET, R_PPC64_ADDR14, R_PPC64_ADDR14_BRNTAKEN, R_PPC64_ADDR14_BRTAKEN, R_PPC64_ADDR16,
    R_PPC64_ADDR16_DS, R_PPC64_ADDR16_HA, R_PPC64_ADDR16_HI, R_PPC64_ADDR16_HIGH, R_PPC64_ADDR16_HIGHA,
    R_PPC64_ADDR16_HIGHER, R_PPC64_ADDR16_HIGHERA, R_PPC64_ADDR16_HIGHEST, R_PPC64_ADDR16_HIGHESTA, R_PPC64_ADDR16_LO,
    R_PPC64_ADDR16_LO_DS, R_PPC64_ADDR24, R_PPC64_ADDR32, R_PPC64_DTPMOD64, R_PPC64_DTPREL16, R_PPC64_DTPREL16_DS,
    R_PPC64_DTPREL16_HA, R_PPC64_DTPREL16_HI, R_PPC64_DTPREL16_HIGH, R_PPC64_DTPREL16_HIGHA, R_PPC64_DTPREL16_HIGHER,
    R_PPC64_DTPREL16_HIGHERA, R_PPC64_DTPREL16_HIGHEST, R_PPC64_DTPREL16_HIGHESTA, R_PPC64_DTPREL16_LO,
    R_PPC64_DTPREL16_LO_DS, R_PPC64_DTPREL34, R_PPC64_DTPREL64, R_PPC64_ENTRY, R_PPC64_GOT_DTPREL16_DS,
    R_PPC64_GOT_DTPREL16_HA, R_PPC64_GOT_DTPREL16_HI, R_PPC64_GOT_DTPREL16_LO_DS, R_PPC64_GOT_PCREL34,
    R_PPC64_GOT_TLSGD_PCREL34, R_PPC64_GOT_TLSGD16, R_PPC64_GOT_TLSGD16_HA, R_PPC64_GOT_TLSGD16_HI,
    R_PPC64_GOT_TLSGD16_LO, R_PPC64_GOT_TLSLD_PCREL34, R_PPC64_GOT_TLSLD16, R_PPC64_GOT_TLSLD16_HA,
    R_PPC64_GOT_TLSLD16_HI, R_PPC64_GOT_TLSLD16_LO, R_PPC64_GOT_TPREL_PCREL34, R_PPC64_GOT_TPREL16_DS,
    R_PPC64_GOT_TPREL16_HA, R_PPC64_GOT_TPREL16_HI, R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_GOT16, R_PPC64_GOT16_DS,
    R_PPC64_GOT16_HA, R_PPC64_GOT16_HI, R_PPC64_GOT16_LO, R_PPC64_GOT16_LO_DS, R_PPC64_NONE, R_PPC64_PCREL_OPT,
    R_PPC64_PCREL34, R_PPC64_PLT_PCREL34, R_PPC64_PLT_PCREL34_NOTOC, R_PPC64_PLT16_HA, R_PPC64_PLT16_HI,
    R_PPC64_PLT16_LO, R_PPC64_PLT16_LO_DS, R_PPC64_PLTCALL, R_PPC64_PLTCALL_NOTOC, R_PPC64_PLTSEQ,
    R_PPC64_PLTSEQ_NOTOC, R_PPC64_REL14, R_PPC64_REL14_BRNTAKEN, R_PPC64_REL14_BRTAKEN, R_PPC64_REL16,
    R_PPC64_REL16_HA, R_PPC64_REL16_HI, R_PPC64_REL16_LO, R_PPC64_REL24, R_PPC64_REL24_NOTOC, R_PPC64_REL24_P9NOTOC,
    R_PPC64_REL32, R_PPC64_REL64, R_PPC64_TLS, R_PPC64_TLSGD, R_PPC64_TLSLD, R_PPC64_TOC16, R_PPC64_TOC16_DS,
    R_PPC64_TOC16_HA, R_PPC64_TOC16_HI, R_PPC64_TOC16_LO, R_PPC64_TOC16_LO_DS, R_PPC64_TPREL16, R_PPC64_TPREL16_DS,
    R_PPC64_TPREL16_HA, R_PPC64_TPREL16_HI, R_PPC64_TPREL16_HIGH, R_PPC64_TPREL16_HIGHA, R_PPC64_TPREL16_HIGHER,
    R_PPC64_TPREL16_HIGHERA, R_PPC64_TPREL16_HIGHEST, R_PPC64_TPREL16_HIGHESTA, R_PPC64_TPREL16_LO,
    R_PPC64_TPREL16_LO_DS, R_PPC64_TPREL34, R_PPC64_TPREL64, V1, V2, V2Be, ha, halfword_field, hi, higher, highera,
    highest, highesta, lo, pld_to_paddi, rtype_name, toc_relative16,
};
use bald_elf_ppc64_abi::{R_PPC64_ADDR64, R_PPC64_TOC};
use bald_elf_types::Arch;
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_output_apply_routing::{discarded, tls::dtp_base};
use bald_output_apply_types::{Job, RelocationLayout};
use bald_ppc64_calls::Calls;
use bald_reloc::got_target;
use bald_reloc_scan::GF_INTERPOSABLE;
use bald_reloc_scan_ppc64::{
    TlsForm, gd_form, ie_form, ld_form, marker_insn, section_has_ie_markers, section_has_tls_markers,
};
use bald_resolve_types::Resolution;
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
        anyhow::anyhow!("{}: relocation {name} against {} {what}", self.obj.name, self.describe(sym))
    }
    fn describe(&self, sym: usize) -> String {
        format!("`{}`", self.obj.sym_display_name(sym))
    }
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
        let hint = if toc_relative16(rtype) {
            "; the TOC is too large for -mcmodel=small code: recompile it with \
             -mcmodel=medium"
        } else {
            ""
        };
        self.err(rtype, sym, &format!("is out of range: {v} is not in [{lo}, {hi}]{hint}"))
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
    #[inline]
    pub(crate) fn check(&self, rtype: u32, sym: usize, v: i64, range: std::ops::RangeInclusive<i64>) -> Result<()> {
        self.check_biased(rtype, sym, v, 0, range)
    }
    #[inline]
    pub(crate) fn check16(&self, rtype: u32, sym: usize, v: i64) -> Result<()> {
        self.check(rtype, sym, v, -0x8000..=0x7fff)
    }
    #[inline]
    pub(crate) fn check_hi(&self, rtype: u32, sym: usize, v: i64) -> Result<()> {
        self.check(rtype, sym, v, i64::from(i32::MIN)..=i64::from(i32::MAX))
    }
    #[inline]
    pub(crate) fn check_ha(&self, rtype: u32, sym: usize, v: i64) -> Result<()> {
        self.check_biased(rtype, sym, v, 0x8000, i64::from(i32::MIN)..=i64::from(i32::MAX))
    }
    fn global(&self, sym: usize) -> Option<bald_input_types::GlobalId> {
        (sym >= self.obj.first_global)
            .then(|| self.resolution.file_globals[self.job.section.file().index()][sym - self.obj.first_global])
    }
    fn flags(&self, sym: usize) -> u8 {
        self.global(sym).map_or(0, |g| self.layout.global_flags[g.index()])
    }
    fn interposable(&self, sym: usize) -> bool {
        self.flags(sym) & GF_INTERPOSABLE != 0
    }
    /// An unbound weak TLS symbol is at TP offset zero, as its GOT slot is:
    /// `0 - TP` depends on the layout and overflows once TP passes 2 GiB.
    fn tpoff(&self, rela: &Rela, sym: usize) -> Result<i64> {
        let value = self.value_of(rela, sym)?;
        let id = InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym));
        let zero = value == rela.r_addend && self.layout.weak_tls(self.obj, self.resolution, id);
        Ok(if zero { rela.r_addend } else { value.wrapping_sub(self.tp) })
    }
    fn value_of(&self, rela: &Rela, sym: usize) -> Result<i64> {
        use bald_input_types::symbol_flags::{DISCARDED, MERGE};
        let file = self.job.section.file().index();
        let flags = self.layout.symbol_flags[file].get(sym).copied().unwrap_or(0);
        if flags & (DISCARDED | MERGE) != 0 {
            if flags & DISCARDED != 0 {
                return Ok(bald_output_apply_routing::discarded::nonalloc_value(
                    self.job,
                    self.obj,
                    self.layout,
                    sym,
                    rela.r_offset,
                    rela.r_addend,
                )? as i64);
            }
            return bald_output_apply_merge::merge_value(self.job, self.obj, self.layout, sym, rela.r_addend)
                .map(|value| value as i64);
        }
        let Some(value) = self.layout.values[file][sym].get(self.layout.symbol_flags[file][sym]) else {
            bail!(
                "{}: undefined symbol {}",
                self.obj.name,
                String::from_utf8_lossy(self.obj.sym_name(&self.obj.symbols[sym]))
            );
        };
        Ok((value as i64).wrapping_add(rela.r_addend))
    }
    fn slot(&self, sym: usize, kind: fn(GotTarget) -> GotEntry) -> Result<i64> {
        if self.layout.symbol_flags[self.job.section.file().index()][sym] & bald_input_types::symbol_flags::DISCARDED
            != 0
        {
            discarded::value(self.job, self.obj, self.layout, sym, 0, 0)?;
        }
        let target = got_target(
            self.obj,
            self.resolution,
            InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym)),
        )?;
        let entry = kind(target);
        if let Some(offset) = self.layout.got.get(&entry) {
            return Ok((self.layout.got_addr + offset) as i64);
        }
        if matches!(entry, GotEntry::Addr(_))
            && let Some(slot) = bald_output_apply_routing::ifunc_address_slot(
                self.obj,
                self.resolution,
                self.layout,
                InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym)),
            )?
        {
            return Ok(slot as i64);
        }
        Ok((self.layout.got_addr + self.layout.got.offset_of(entry)?) as i64)
    }
    fn inline_plt_slot(&self, sym: usize) -> Result<i64> {
        if let Some(global) = self.global(sym)
            && let Some(dynamic) = self.layout.dynamic
            && let Some(slot) = dynamic.plt_map.get(&global)
        {
            return Ok((dynamic.plt_got_addr
                + (self.layout.arch.got_plt_reserved() + u64::from(slot.get())) * self.layout.arch.word_size())
                as i64);
        }
        self.slot(sym, GotEntry::Addr)
    }
    fn address_slot(&self, sym: usize, addend: i64) -> Result<i64> {
        if self.layout.lld || addend == 0 {
            return Ok(self.slot(sym, GotEntry::Addr)?.wrapping_add(addend));
        }
        let target = got_target(
            self.obj,
            self.resolution,
            InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym)),
        )?;
        Ok((self.layout.got_addr + self.layout.got.address_offset(target, addend)?) as i64)
    }
    fn tls_offset_slot(&self, sym: usize, addend: i64, tp: bool) -> Result<i64> {
        let target = got_target(
            self.obj,
            self.resolution,
            InputSymbolId::new(self.job.section.file(), SymbolId::from_usize_unchecked(sym)),
        )?;
        let offset = if tp {
            let policy = if self.layout.lld {
                bald_got_types::tls::Addend::Reject
            } else {
                bald_got_types::tls::Addend::ThreadOffset
            };
            self.layout.got.tls_offset(target, GotEntry::TpOff, addend, policy)?
        } else if self.layout.lld {
            self.layout.got.offset_of(GotEntry::DtpOff(target))?.wrapping_add_signed(addend)
        } else {
            self.layout.got.dtpoff_offset(target, addend)?
        };
        Ok(self.layout.got_addr.wrapping_add(offset) as i64)
    }
    fn tld_slot(&self) -> Result<i64> {
        Ok((self.layout.got_addr + self.layout.got.offset_of(GotEntry::TlsLdIndex)?) as i64)
    }
}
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
    } else if layout.arch == Arch::Ppc64Be {
        apply_in::<V2Be>(job, dst, obj, resolution, layout)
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
    let debug_tombstones = bald_output_debug_relocs::Tombstones::new(obj, layout, job);
    let relas = obj.relas_for(shndx)?;
    let s = Section {
        job,
        obj,
        resolution,
        layout,
        toc: layout.ppc64_toc as i64,
        tp: layout.tp_addr as i64,
        dtp: (layout.tls_vaddr + DTP_OFFSET) as i64,
        calls: Calls::new(
            resolution,
            (layout.values, layout.symbol_flags),
            layout.global_flags,
            layout.shared,
            (!layout.iplt.keys.is_empty()).then_some((
                layout.iplt_addr,
                layout.iplt.keys.len() as u64,
                layout.igot_addr,
            )),
            layout.dynamic.as_ref().and_then(|dynamic| {
                let plt = &layout.outsecs[dynamic.plt_sec?];
                Some((plt.addr + dynamic.plt_header_size, dynamic.plt_map))
            }),
            A::V1,
        )
        .with_files(layout.files),
    };
    let mut has_markers: Option<bool> = None;
    let mut has_ie_markers = None;
    let mut relaxed_call = None;
    for (index, rela) in relas.iter().enumerate() {
        let rela = &rela;
        let rtype = rela.rtype();
        if rtype == R_PPC64_NONE {
            continue;
        }
        let sym = SymbolId::from_u32(rela.sym()).index();
        if sym >= obj.symbols.len() {
            bail!("{}: relocation references bad symbol index {sym}", obj.name);
        }
        let off = rela.r_offset as usize;
        let insn = marker_insn(rela.r_offset) as usize;
        if dst.len() < off.saturating_add(8)
            && bald_elf_ppc64::relocation_end(rtype, off).is_none_or(|end| end > dst.len())
            && !(halfword_field(rtype) && off.checked_add(2).is_some_and(|end| end <= dst.len()))
        {
            return Err(s.err(rtype, sym, "has out-of-bounds offset"));
        }
        if let Some(debug) = &debug_tombstones
            && let Some(value) = debug.value(obj, layout, resolution, job, sym)
            && debug.write(rtype, dst, off, value)?
        {
            continue;
        }
        let p = (job.addr + rela.r_offset) as i64;
        if !layout.lld
            && (layout.pie || layout.shared)
            && obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC != 0
            && bald_elf_ppc64::absolute_field(rtype)
            && (s.interposable(sym)
                || bald_reloc::base_relative_site(
                    obj,
                    resolution,
                    (layout.global_flags, Some(layout.iplt)),
                    InputSymbolId::new(job.section.file(), SymbolId::from_usize_unchecked(sym)),
                    layout.arch,
                    (rtype, rela.r_addend),
                ))
        {
            continue;
        }
        let mut markers = || *has_markers.get_or_insert_with(|| section_has_tls_markers(obj, relas));
        match rtype {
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
            R_PPC64_REL32 | R_PPC64_REL64
                if !layout.lld
                    && obj.sections[shndx].sh_flags & bald_elf_types::SHF_WRITE != 0
                    && s.flags(sym) & (GF_INTERPOSABLE | bald_reloc_scan::GF_RELAXABLE) == GF_INTERPOSABLE
                    && (layout.pie
                        || layout.shared
                        || s.global(sym).is_some_and(|id| {
                            matches!(resolution.globals[id.index()].def,
                            bald_resolve_types::Definition::Dynamic { source, .. } if source.dso().is_some())
                                && !bald_reloc_scan::dynamic_pc32(resolution, id)
                        })) =>
            {
                if rtype == R_PPC64_REL32 {
                    write32::<A>(dst, off, 0);
                } else {
                    write64::<A>(dst, off, 0);
                }
            }
            R_PPC64_REL32 => {
                let v = s.value_of(rela, sym)?.wrapping_sub(p);
                if i32::try_from(v).is_err() {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                write32::<A>(dst, off, v as u32);
            }
            R_PPC64_REL64 => {
                let v = s.value_of(rela, sym)?.wrapping_sub(p);
                write64::<A>(dst, off, v);
            }
            R_PPC64_DTPREL64
                if layout.shared
                    && !layout.lld
                    && obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC != 0
                    && s.interposable(sym) =>
            {
                write64::<A>(dst, off, 0);
            }
            R_PPC64_DTPREL64 => {
                let flags = s.layout.symbol_flags[s.job.section.file().index()][sym];
                let base = dtp_base(s.layout, flags, s.dtp, DTP_OFFSET as i64);
                let v = s.value_of(rela, sym)?.wrapping_sub(base);
                write64::<A>(dst, off, v);
            }
            R_PPC64_TPREL64 => {
                let v = s.tpoff(rela, sym)?;
                write64::<A>(dst, off, v);
            }
            R_PPC64_DTPMOD64 => write64::<A>(dst, off, 1),
            R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC => {
                if relaxed_call == Some(rela.r_offset) {
                    continue;
                }
                apply_call::<A>(&s, dst, rela, sym, p)?;
            }
            R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => {
                let target =
                    s.calls.local_branch(job.section.file().index(), obj, rela, sym, s.value_of(rela, sym)? as u64)?;
                let v = if target == 0 && obj.symbols[sym].is_undef() {
                    0
                } else {
                    let destination = s
                        .layout
                        .veneer_route
                        .get_at(p as u64, || (s.job.output.start() + off) as u64)
                        .unwrap_or(target);
                    (destination as i64).wrapping_sub(p)
                };
                if !(-0x8000..0x8000).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "branch is out of range or improperly aligned"));
                }
                if let Some(plan) =
                    s.calls.plan(job.section.file().index(), obj, rela, sym, s.value_of(rela, sym)? as u64)
                    && plan.restore_r2
                {
                    bald_output_apply_routing::ppc64::restore_r2::<A>(
                        dst,
                        off,
                        || bald_output_apply_routing::ppc64::same_file_call(obj, s.resolution, job, sym),
                        |message| s.err(rtype, sym, message),
                    )?;
                }
                branch14::<A>(dst, off, v, (rtype != R_PPC64_REL14).then_some(rtype == R_PPC64_REL14_BRTAKEN));
            }
            R_PPC64_ADDR14 | R_PPC64_ADDR14_BRTAKEN | R_PPC64_ADDR14_BRNTAKEN => {
                let v = s.value_of(rela, sym)?;
                if !(-0x8000..0x8000).contains(&v) || v & 3 != 0 {
                    return Err(s.err(rtype, sym, "is out of range"));
                }
                branch14::<A>(dst, off, v, (rtype != R_PPC64_ADDR14).then_some(rtype == R_PPC64_ADDR14_BRTAKEN));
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
            R_PPC64_REL16DX_HA => {
                let v = s.value_of(rela, sym)?.wrapping_sub(p);
                s.check_ha(rtype, sym, v)?;
                patch::<A>(dst, off, 0x001f_ffc1, rel16dx_ha(v as u64));
            }
            R_PPC64_D34 => put34::<A>(&s, dst, off, s.value_of(rela, sym)?, rtype, sym)?,
            R_PPC64_D34_LO..=R_PPC64_D34_HA30 => {
                patch34::<A>(&mut dst[off..off + 8], field34(rtype, s.value_of(rela, sym)? as u64));
            }
            R_PPC64_ADDR16_HIGHER34..=R_PPC64_ADDR16_HIGHESTA34 => {
                write16::<A>(dst, off, field34(rtype, s.value_of(rela, sym)? as u64) as u16);
            }
            R_PPC64_PCREL34 => {
                let v = s.value_of(rela, sym)?.wrapping_sub(p);
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_PLT16_HA
            | R_PPC64_PLT16_HI
            | R_PPC64_PLT16_LO
            | R_PPC64_PLT16_LO_DS
            | R_PPC64_PLT_PCREL34
            | R_PPC64_PLT_PCREL34_NOTOC
                if relaxed_call == Some(insn as u64) => {}
            R_PPC64_GOT_PCREL34
                if rela.r_addend != 0 && !s.interposable(sym) && pld_to_paddi::<A>(&mut dst[off..off + 8]) =>
            {
                let v = s.value_of(rela, sym)?.wrapping_sub(p);
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC => {
                let v = s.inline_plt_slot(sym)?.wrapping_add(rela.r_addend).wrapping_sub(p);
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_GOT_PCREL34 => {
                let v = s.address_slot(sym, rela.r_addend)?;
                put34::<A>(&s, dst, off, v.wrapping_sub(p), rtype, sym)?;
            }
            R_PPC64_TPREL34 => {
                let v = s.tpoff(rela, sym)?;
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
            R_PPC64_DTPREL34 => {
                let v = s.value_of(rela, sym)?.wrapping_sub(s.dtp);
                put34::<A>(&s, dst, off, v, rtype, sym)?;
            }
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
                    tls::marker::<A>(&s, dst, relas, index, sym, Some(form))?;
                }
            }
            R_PPC64_TLSLD => {
                if ld_form(layout.shared, markers()) != TlsForm::Keep {
                    relaxed_call = Some(insn as u64);
                    tls::marker::<A>(&s, dst, relas, index, sym, None)?;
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
                    ie_form(
                        layout.shared,
                        s.interposable(sym),
                        layout.shared
                            || s.interposable(sym)
                            || layout.lld
                            || *has_ie_markers.get_or_insert_with(|| section_has_ie_markers(relas)),
                    )
                };
                tls::initial_exec::<A>(&s, dst, rela, sym, p, form)?;
            }
            _ => {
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
                    R_PPC64_TOC16 | R_PPC64_TOC16_LO | R_PPC64_TOC16_HI | R_PPC64_TOC16_HA | R_PPC64_TOC16_DS
                    | R_PPC64_TOC16_LO_DS => s.value_of(rela, sym)?.wrapping_sub(s.toc),
                    R_PPC64_REL16 | R_PPC64_REL16_LO | R_PPC64_REL16_HI | R_PPC64_REL16_HA => {
                        // GNU: use absolute setup only when lis/addi can reach the TOC.
                        let toc =
                            |at: u32| s.obj.symbols.get(at as usize).is_some_and(|t| s.obj.sym_name(t) == b".TOC.");
                        if !(s.layout.lld || s.layout.pie || s.layout.shared || A::V1)
                            && i32::try_from(s.toc.wrapping_add(0x8000)).is_ok()
                            && bald_ppc64_toc_setup::absolute_pair::<A>(dst, *relas, index, toc)
                        {
                            s.value_of(rela, sym)?.wrapping_sub(rela.r_addend)
                        } else {
                            s.value_of(rela, sym)?.wrapping_sub(p)
                        }
                    }
                    R_PPC64_GOT16 | R_PPC64_GOT16_LO | R_PPC64_GOT16_HI | R_PPC64_GOT16_HA | R_PPC64_GOT16_DS
                    | R_PPC64_GOT16_LO_DS => s.address_slot(sym, rela.r_addend)?.wrapping_sub(s.toc),
                    R_PPC64_PLT16_LO | R_PPC64_PLT16_HI | R_PPC64_PLT16_HA | R_PPC64_PLT16_LO_DS => {
                        s.inline_plt_slot(sym)?.wrapping_add(rela.r_addend).wrapping_sub(s.toc)
                    }
                    R_PPC64_GOT_DTPREL16_DS
                    | R_PPC64_GOT_DTPREL16_LO_DS
                    | R_PPC64_GOT_DTPREL16_HI
                    | R_PPC64_GOT_DTPREL16_HA => s.tls_offset_slot(sym, rela.r_addend, false)?.wrapping_sub(s.toc),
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
                    | R_PPC64_TPREL16_HIGHESTA => s.tpoff(rela, sym)?,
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
                    | R_PPC64_DTPREL16_HIGHESTA => s.value_of(rela, sym)?.wrapping_sub(s.dtp),
                    other => {
                        return Err(bald_error::unsupported(
                            s.err(other, sym, "is not supported for ppc64").to_string(),
                        ));
                    }
                };
                let u = v as u64;
                match rtype {
                    R_PPC64_ADDR16 => {
                        s.check(rtype, sym, v, -0x8000..=0xffff)?;
                        write16::<A>(dst, off, lo(u));
                    }
                    R_PPC64_TOC16 | R_PPC64_REL16 | R_PPC64_GOT16 | R_PPC64_TPREL16 | R_PPC64_DTPREL16 => {
                        s.check16(rtype, sym, v)?;
                        write16::<A>(dst, off, lo(u));
                    }
                    R_PPC64_ADDR16_DS
                    | R_PPC64_TOC16_DS
                    | R_PPC64_GOT16_DS
                    | R_PPC64_TPREL16_DS
                    | R_PPC64_DTPREL16_DS
                    | R_PPC64_GOT_DTPREL16_DS => {
                        s.check16(rtype, sym, v)?;
                        let alignment = ds_alignment::<A>(dst, off);
                        if u & (alignment - 1) != 0 {
                            return Err(s.err(rtype, sym, &format!("is not {alignment}-byte aligned")));
                        }
                        put_ds::<A>(dst, off, u, alignment);
                    }
                    R_PPC64_ADDR16_LO_DS
                    | R_PPC64_TOC16_LO_DS
                    | R_PPC64_GOT16_LO_DS
                    | R_PPC64_PLT16_LO_DS
                    | R_PPC64_TPREL16_LO_DS
                    | R_PPC64_DTPREL16_LO_DS
                    | R_PPC64_GOT_DTPREL16_LO_DS => {
                        let alignment = ds_alignment::<A>(dst, off);
                        if u & (alignment - 1) != 0 {
                            return Err(s.err(rtype, sym, &format!("is not {alignment}-byte aligned")));
                        }
                        put_ds::<A>(dst, off, u, alignment);
                    }
                    R_PPC64_ADDR16_LO | R_PPC64_TOC16_LO | R_PPC64_REL16_LO | R_PPC64_GOT16_LO | R_PPC64_PLT16_LO
                    | R_PPC64_TPREL16_LO | R_PPC64_DTPREL16_LO => write16::<A>(dst, off, lo(u)),
                    R_PPC64_ADDR16_HI
                    | R_PPC64_TOC16_HI
                    | R_PPC64_REL16_HI
                    | R_PPC64_GOT16_HI
                    | R_PPC64_PLT16_HI
                    | R_PPC64_TPREL16_HI
                    | R_PPC64_DTPREL16_HI
                    | R_PPC64_GOT_DTPREL16_HI => {
                        s.check_hi(rtype, sym, v)?;
                        write16::<A>(dst, off, hi(u));
                    }
                    R_PPC64_ADDR16_HA
                    | R_PPC64_TOC16_HA
                    | R_PPC64_REL16_HA
                    | R_PPC64_GOT16_HA
                    | R_PPC64_PLT16_HA
                    | R_PPC64_TPREL16_HA
                    | R_PPC64_DTPREL16_HA
                    | R_PPC64_GOT_DTPREL16_HA => {
                        s.check_ha(rtype, sym, v)?;
                        write16::<A>(dst, off, ha(u));
                    }
                    // The `_HIGH` forms are bits 16-31 of a wider value,
                    // whose other halves other relocations supply.
                    R_PPC64_ADDR16_HIGH | R_PPC64_TPREL16_HIGH | R_PPC64_DTPREL16_HIGH => write16::<A>(dst, off, hi(u)),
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
impl bald_output_apply_util::ppc64::RelocationError for Section<'_, '_> {
    fn relocation_error(&self, rtype: u32, symbol: usize, message: &str) -> anyhow::Error {
        self.err(rtype, symbol, message)
    }
}
/// A call through its local entry, descriptor, or TOC interworking stub.
fn apply_call<A: Abi>(s: &Section<'_, '_>, dst: &mut [u8], rela: &Rela, sym: usize, p: i64) -> Result<()> {
    bald_output_apply_routing::ppc64::Call { obj: s.obj, job: s.job, layout: s.layout, calls: &s.calls }.apply::<A>(
        dst,
        rela,
        sym,
        (s.value_of(rela, sym)?, p),
        || bald_output_apply_routing::ppc64::same_file_call(s.obj, s.resolution, s.job, sym),
        |message| s.err(rela.rtype(), sym, message),
    )
}
