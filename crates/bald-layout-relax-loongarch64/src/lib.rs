//! LoongArch linker relaxation: the section-shrinking rewrites mold performs.
//!
//! GCC and LLVM emit the longest form of every address computation and call
//! and mark the pieces the linker may shorten with `R_LARCH_RELAX`; once
//! addresses are known, the planner deletes the instructions a target in
//! range no longer needs:
//!
//! * `pcalau12i` + `addi.d` (`R_LARCH_PCALA_*`) becomes one `pcaddi` when the
//!   target is within ±2 MiB;
//! * `pcalau12i` + `ld.d` from the GOT (`R_LARCH_GOT_PC_*`) of an address
//!   known at link time becomes a `pcaddi` of the address, or — out of
//!   `pcaddi`'s reach but within ±2 GiB — keeps its length and computes the
//!   address with `addi.d` instead of loading it;
//! * `pcaddu18i` + `jirl` (`R_LARCH_CALL36`) becomes `b`/`bl` within ±128 MiB;
//! * a local-exec `lu12i.w`/`add.d $tp` pair disappears for a variable within
//!   2 KiB of the thread pointer;
//! * a TLS descriptor sequence loses its first instruction (kept descriptor,
//!   now `pcaddi`), its first two (initial-exec, or local-exec needing
//!   `lu12i.w`) or its first three (a small local-exec offset built by `ori`).
//!
//! `R_LARCH_ALIGN` is different: it marks `2^n - 4` bytes of `nop`s the
//! assembler put in front of an instruction that must be `2^n`-aligned, and
//! the linker *must* delete the surplus — relaxation enabled or not, as mold
//! does — since only the linker knows the final address.
//!
//! Every deletion sits at the offset of the relocation that asked for it,
//! which is also mold's convention: the instruction that follows moves into
//! its place, and the relocation writer recognises the rewrite by a deletion
//! starting exactly at the relocation's offset. The plan is taken once, on
//! the unrelaxed layout, as mold takes it: every range decision holds back
//! the margin bald-layout-relax-drift proves a distance can grow by, and the
//! relocation writer refuses a relaxed instruction whose target the final
//! layout put out of reach.

use anyhow::{Result, bail};
use bald_got_types::{GotEntry, GotTable};
use bald_reloc_records::Relocations;
use rayon::prelude::*;

use bald_elf_loongarch::{
    R_LARCH_ALIGN, R_LARCH_CALL36, R_LARCH_GOT_PC_HI20, R_LARCH_PCALA_HI20, R_LARCH_TLS_DESC_LD,
    R_LARCH_TLS_DESC_PC_HI20, R_LARCH_TLS_DESC_PC_LO12, R_LARCH_TLS_LE_ADD_R,
    R_LARCH_TLS_LE_HI20_R, rd,
};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SymbolId, SymbolValue,
};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement, SectionDels};
use bald_layout_relax_drift::{Drift, reaches};
use bald_layout_types::{GlobalSet, Layout};
use bald_reloc_scan_loongarch64::{
    REBASE_GOT_TO_ADDI, TlsDescForm, pcrel_linktime_const, relaxable, relaxable_got_load,
    relaxable_pcala, tlsdesc_form,
};
use bald_resolve_types::{Definition, Resolution};

/// Distances a `pcalau12i` pair surely reaches whatever the page offsets
/// of both ends: its page delta is 20 bits signed, of the target plus
/// 0x800 (the low part's sign extension).
const PCALA_REACH: (i64, i64) = (-(1 << 31) + 0x800, (1 << 31) - 0x1800);

/// Everything a planning pass reads.
#[derive(Clone, Copy)]
pub struct RelaxInputs<'a, 'link> {
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    preemptible: Option<&'a GlobalSet>,
    shared: bool,
    /// Whether the optional relaxations run; `R_LARCH_ALIGN` always does.
    relax: bool,
    outsecs: &'a [OutputSection],
    placements: &'a [&'link mut [Placement]],
    values: &'a [&'link [SymbolValue]],
    symbol_flags: &'a [&'link [u8]],
    got: &'a GotTable,
    got_addr: u64,
    tp_addr: u64,
    drift: &'a Drift,
}

impl<'a, 'link> RelaxInputs<'a, 'link> {
    fn from_layout(
        files: &'a [FileRef<'link>],
        resolution: &'a Resolution<'link>,
        layout: &'a Layout<'link>,
        relax: bool,
        drift: &'a Drift,
    ) -> Self {
        Self {
            files,
            resolution,
            preemptible: layout
                .dynamic
                .info
                .as_ref()
                .map(|info| &info.metadata.preemptible),
            shared: layout.dynamic.shared,
            relax,
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            values: &layout.symbols.values,
            symbol_flags: &layout.symbols.symbol_flags,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            tp_addr: layout.synthetic.tp_addr,
            drift,
        }
    }
}

#[inline]
fn fits(value: i64, bits: u32) -> bool {
    let half = 1i64 << (bits - 1);
    (-half..half).contains(&value)
}

/// One section's planning context.
struct Section<'s, 'a, 'link> {
    inputs: &'s RelaxInputs<'a, 'link>,
    file: FileId,
    obj: &'s FileRef<'link>,
    values: &'s [SymbolValue],
    symbol_flags: &'s [u8],
}

impl Section<'_, '_, '_> {
    fn global_id(&self, sym: usize) -> Option<GlobalId> {
        let slot = sym.checked_sub(self.obj.first_global)?;
        Some(self.inputs.resolution.file_globals[self.file.index()][slot])
    }

    fn global(&self, sym: usize) -> Option<Definition> {
        self.global_id(sym)
            .map(|g| self.inputs.resolution.globals[g.index()].def)
    }

    fn interposable(&self, sym: usize) -> bool {
        self.global_id(sym).is_some_and(|g| {
            matches!(
                self.inputs.resolution.globals[g.index()].def,
                Definition::Dynamic { .. }
            ) || self.inputs.preemptible.is_some_and(|p| p.contains(&g))
        })
    }

    /// The symbol's address, when it is one relaxation may measure a
    /// distance to: placed in this output (a canonical PLT entry or copy
    /// counts, in an executable), not absolute — shrinking text moves code
    /// relative to an absolute address — and not linker-defined, whose value
    /// the layout finalizes after this plan.
    fn address(&self, sym: usize) -> Option<u64> {
        let s = self.obj.symbols.get(sym)?;
        if self
            .symbol_flags
            .get(sym)
            .is_none_or(|flags| flags & bald_input_types::symbol_flags::MERGE != 0)
        {
            return None;
        }
        // A section symbol's offset into code moves as that code shrinks;
        // gas names code by labels, so leave the rare exception unrelaxed.
        if s.sym_type() == bald_elf_types::STT_SECTION
            && self
                .obj
                .sym_real_section(sym)
                .and_then(|section| self.obj.sections.get(section.index()))
                .is_some_and(|shdr| shdr.sh_flags & SHF_EXECINSTR != 0)
        {
            return None;
        }
        let placed = match self.global(sym) {
            None => !s.is_undef() && !s.is_abs(),
            Some(Definition::Section(r)) => {
                !self.inputs.files[r.file.index()].symbols[r.sym.index()].is_abs()
            }
            Some(Definition::Common { .. }) => true,
            Some(Definition::Dynamic { .. }) => !self.inputs.shared,
            Some(_) => false,
        };
        if !placed || (self.inputs.shared && self.interposable(sym)) {
            return None;
        }
        self.values.get(sym)?.get(self.symbol_flags[sym])
    }

    fn tp_offset(&self, sym: usize, addend: i64) -> Option<i64> {
        let v = self.values.get(sym)?.get(self.symbol_flags[sym])?;
        Some(
            v.wrapping_add_signed(addend)
                .wrapping_sub(self.inputs.tp_addr) as i64,
        )
    }
}

/// Plan one executable section, in output section `osec` at the unrelaxed
/// address `base`.
fn plan_section(
    cx: &Section<'_, '_, '_>,
    shndx: usize,
    relas: &Relocations<'_>,
    bytes: &[u8],
    (osec, base): (usize, u64),
) -> Result<Option<SectionDels>> {
    let inputs = cx.inputs;
    let mut sorted = Vec::new();
    let relas = &if cx.obj.section_features.relocations_are_ordered()
        && cx.obj.sections[shndx].sh_flags & SHF_ALLOC != 0
    {
        *relas
    } else {
        relas.in_offset_order(&mut sorted)
    };
    let mut dels: Vec<(u32, u32)> = Vec::new();
    let mut rebase: Vec<(u32, u8)> = Vec::new();
    let mut deleted = 0u64;
    let mut padding_end = 0u64;
    for (i, r) in relas.iter().enumerate() {
        let off = r.r_offset;
        let addend = r.r_addend;
        let rtype = r.rtype();
        let mut remove = |n: u64, deleted: &mut u64| {
            dels.push((off as u32, n as u32));
            *deleted += n;
        };
        if rtype == R_LARCH_ALIGN {
            // With a symbol the low byte of the addend is log2 of the
            // alignment and the rest the most padding to keep (0: no limit;
            // past it, none is kept, as in lld); without one it is the
            // padding, 2^n - 4 bytes.
            let max_skip = if r.sym() != 0 {
                (addend as u64) >> 8
            } else {
                0
            };
            let alignment = if r.sym() != 0 {
                let addend = addend & 0xff;
                if !(2..64).contains(&addend) {
                    bail!(
                        "{}: section {shndx}: R_LARCH_ALIGN with invalid alignment 2^{addend}",
                        cx.obj.name
                    );
                }
                1u64 << addend
            } else {
                let a = (addend as u64).wrapping_add(4);
                if !a.is_power_of_two() || a < 4 {
                    bail!(
                        "{}: section {shndx}: R_LARCH_ALIGN with invalid padding {:#x}",
                        cx.obj.name,
                        addend
                    );
                }
                a
            };
            // The padding, alignment - 4 bytes, must lie in the section
            // after the previous run.
            let end = off.checked_add(alignment - 4);
            if off < padding_end || end.is_none_or(|end| end > bytes.len() as u64) {
                bail!(
                    "{}: section {shndx}: R_LARCH_ALIGN at {off:#x} claims padding past the \
                     section or overlapping other padding",
                    cx.obj.name
                );
            }
            padding_end = end.unwrap_or(u64::MAX);
            // Where the padding starts once the deletions before it are
            // gone. The section keeps its address modulo its own alignment,
            // which covers this one, so the choice stands in the final
            // layout (see bald-layout-relax-drift).
            let p = base + off - deleted;
            let desired = p.next_multiple_of(alignment);
            let actual = p + alignment - 4;
            if desired > actual {
                bail!(
                    "{}: section {shndx}: misaligned R_LARCH_ALIGN padding",
                    cx.obj.name
                );
            }
            if max_skip != 0 && desired - p > max_skip {
                remove(alignment - 4, &mut deleted);
            } else if desired != actual {
                remove(actual - desired, &mut deleted);
            }
            continue;
        }
        if !inputs.relax || !relaxable(relas, i) {
            continue;
        }
        let sym = SymbolId::from_u32(r.sym()).index();
        // The distance to `target` on the unrelaxed layout — both ends
        // where it has them, since the target has not moved back by the
        // bytes deleted before it either — and how much it may grow by.
        let p = base + off;
        let measure = |target: u64| {
            let margin = inputs.drift.margin(inputs.outsecs, osec, target)?;
            Some((target.wrapping_sub(p) as i64, margin))
        };
        let dist = |cx: &Section| measure(cx.address(sym)?.wrapping_add_signed(addend));
        match rtype {
            R_LARCH_TLS_LE_HI20_R | R_LARCH_TLS_LE_ADD_R
                if !matches!(cx.global(sym), Some(Definition::LinkerDefined))
                    && cx.tp_offset(sym, addend).is_some_and(|v| fits(v, 12)) =>
            {
                remove(4, &mut deleted);
            }
            R_LARCH_PCALA_HI20
                if relaxable_pcala(relas, i, bytes)
                    && dist(cx)
                        .is_some_and(|(d, m)| d & 3 == 0 && reaches(d, m, -(1 << 21), 1 << 21)) =>
            {
                remove(4, &mut deleted);
            }
            R_LARCH_CALL36 => {
                let jirl = bytes
                    .get(off as usize + 4..off as usize + 8)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
                if jirl.is_some_and(|j| rd(j) <= 1)
                    && dist(cx).is_some_and(|(d, m)| reaches(d, m, -(1 << 27), 1 << 27))
                {
                    remove(4, &mut deleted);
                }
            }
            R_LARCH_GOT_PC_HI20 => {
                if relaxable_got_load(relas, i, bytes)
                    && pcrel_linktime_const(
                        inputs.files,
                        cx.obj,
                        cx.file,
                        inputs.resolution,
                        inputs.preemptible,
                        sym,
                    )
                    && let Some(target) = cx.address(sym)
                {
                    let distance = measure(target.wrapping_add_signed(addend));
                    if distance
                        .is_some_and(|(d, m)| d & 3 == 0 && reaches(d, m, -(1 << 21), 1 << 21))
                    {
                        remove(4, &mut deleted);
                    } else if distance
                        .is_none_or(|(d, m)| reaches(d, m, PCALA_REACH.0, PCALA_REACH.1))
                    {
                        rebase.push((off as u32, REBASE_GOT_TO_ADDI));
                    }
                }
            }
            R_LARCH_TLS_DESC_PC_HI20 => match tlsdesc_form(inputs.shared, cx.interposable(sym)) {
                TlsDescForm::Descriptor => {
                    let target = bald_reloc_scan::target_of(
                        cx.global_id(sym),
                        InputSymbolId::new(cx.file, SymbolId::from_usize_unchecked(sym)),
                    );
                    let slot = inputs.got_addr + inputs.got.offset_of(GotEntry::TlsDesc(target))?;
                    if measure(slot.wrapping_add_signed(addend))
                        .is_some_and(|(d, m)| reaches(d, m, -(1 << 21), 1 << 21))
                    {
                        remove(4, &mut deleted);
                    }
                }
                TlsDescForm::InitialExec | TlsDescForm::LocalExec => remove(4, &mut deleted),
            },
            R_LARCH_TLS_DESC_PC_LO12
                if tlsdesc_form(inputs.shared, cx.interposable(sym)) != TlsDescForm::Descriptor =>
            {
                remove(4, &mut deleted);
            }
            R_LARCH_TLS_DESC_LD
                if tlsdesc_form(inputs.shared, cx.interposable(sym)) == TlsDescForm::LocalExec
                    && cx
                        .tp_offset(sym, addend)
                        .is_some_and(|v| (0..0x1000).contains(&v)) =>
            {
                remove(4, &mut deleted);
            }
            _ => {}
        }
    }
    if dels.is_empty() && rebase.is_empty() {
        return Ok(None);
    }
    if dels
        .iter()
        .any(|&(off, size)| u64::from(off) + u64::from(size) > bytes.len() as u64)
    {
        bail!(
            "{}: section {shndx}: relaxation deletion exceeds section size",
            cx.obj.name
        );
    }
    match sorted_plan(dels, rebase) {
        Some(dels) => Ok(Some(dels)),
        None => bail!(
            "{}: section {shndx}: overlapping or overflowing relaxation deletions",
            cx.obj.name
        ),
    }
}

/// A section's plan from its deletions and rebases in relocation order,
/// which need not be offset order: the plan's lookups binary-search both.
fn sorted_plan(mut dels: Vec<(u32, u32)>, mut rebase: Vec<(u32, u8)>) -> Option<SectionDels> {
    dels.sort_unstable();
    rebase.sort_unstable();
    rebase.dedup();
    SectionDels::try_with_rebase(dels, rebase)
}

/// `plan` against the unrelaxed layout. `pinned`: a script or an address
/// option fixes where some sections go (see `Drift`).
pub fn plan_layout<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &Layout<'link>,
    relax: bool,
    pinned: bool,
) -> Result<Deletions> {
    let drift = Drift::of(layout, pinned);
    plan(RelaxInputs::from_layout(
        files, resolution, layout, relax, &drift,
    ))
}

/// Plan every executable section of the link, once, on the unrelaxed layout.
fn plan(inputs: RelaxInputs<'_, '_>) -> Result<Deletions> {
    let per_file: Vec<Result<Vec<(InputSectionId, SectionDels)>>> = inputs
        .files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let file = FileId::from_usize_unchecked(fi);
            let cx = Section {
                inputs: &inputs,
                file,
                obj,
                values: inputs.values[fi],
                symbol_flags: inputs.symbol_flags[fi],
            };
            let mut out = Vec::new();
            for (shndx, placement) in inputs.placements[fi].iter().enumerate() {
                if placement.out_sec == DROPPED
                    || placement.out_sec == MERGE_SEC
                    || placement.out_sec == EH_FRAME_SEC
                {
                    continue;
                }
                let osec = &inputs.outsecs[placement.out_sec.output_index()];
                if osec.flags & SHF_EXECINSTR == 0 {
                    continue;
                }
                let relas = obj.relas_for(shndx)?;
                if relas.is_empty() {
                    continue;
                }
                let bytes = obj.section_bytes(shndx)?;
                let at = (
                    placement.out_sec.output_index(),
                    osec.addr + placement.offset,
                );
                if let Some(d) = plan_section(&cx, shndx, relas, bytes, at)? {
                    out.push((InputSectionId::from_usize_unchecked(fi, shndx), d));
                }
            }
            Ok(out)
        })
        .collect();
    let per_file = per_file.into_iter().collect::<Result<_>>()?;
    Ok(Deletions::from_files(per_file))
}

#[cfg(test)]
mod tests {
    use super::sorted_plan;

    #[test]
    fn relocations_out_of_offset_order_still_plan() {
        let plan = sorted_plan(vec![(8, 4), (0, 4)], vec![(24, 1), (16, 1)]).unwrap();
        assert_eq!(plan.remap(12), 4);
        assert_eq!(plan.rebased(16), Some(1));
        assert_eq!(plan.rebased(24), Some(1));
        assert!(sorted_plan(vec![(0, 8), (4, 4)], Vec::new()).is_none());
    }
}
