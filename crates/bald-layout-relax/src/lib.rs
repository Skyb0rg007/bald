//! RISC-V relaxation removes unnecessary bytes: auipc+jalr becomes jal when
//! within ±1 MB, and `R_RISCV_ALIGN` padding shrinks to the minimum the
//! (now closer) alignment boundary needs. Only relocations the assembler
//! marked with a paired `R_RISCV_RELAX` may be touched.
//!
//! Address relaxations use `tp` or a defined `__global_pointer$` when the
//! target is within 2 KB. GP relaxation requires that symbol because startup
//! code must initialize the register; its absence is distinct from address 0.
//!
use anyhow::{Result, anyhow};
use bald_elf_abi::{Rela, Sym};
use bald_elf_types::{
    R_RISCV_ALIGN, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_HI20, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_PCREL_HI20,
    R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX, R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20,
    R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS,
};
use bald_input_types::{FileRef, InputSectionId, SectionFold, SymbolId, SymbolValue};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement, SectionDels};
use bald_layout_relax_drift::{Drift, reaches, tp_reachable};
use bald_layout_types::Layout;
use bald_ragged_table::dense::DenseRange;
use bald_reloc_records::Relocations;
use bald_resolve_types::{Definition, Resolution};
use bald_riscv_encoding::{absolute_or_tls, is_pcrel_hi20, padding_alignment};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;
/// Is `relas[i]` immediately followed by an `R_RISCV_RELAX` at the same
/// offset — i.e. did the assembler bless this relocation as relaxable?
fn relaxable(relas: &Relocations<'_>, i: usize) -> bool {
    relas.get(i + 1).is_some_and(|n| n.rtype() == R_RISCV_RELAX && n.r_offset == relas.at(i).r_offset)
}
#[cold]
fn padding_error(name: &str, offset: u64, reason: &str) -> anyhow::Error {
    anyhow!("{name}: R_RISCV_ALIGN at {offset:#x} has {reason} padding")
}
fn pcrel_low_label(rela: &Rela, (symbols, extended): (&[Sym], &[u32]), shndx: usize) -> Option<u64> {
    if !matches!(rela.rtype(), R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S) {
        return None;
    }
    symbols
        .get(rela.sym() as usize)
        .filter(|label| {
            let index = if label.st_shndx == bald_elf_types::SHN_XINDEX {
                extended.get(rela.sym() as usize).copied().map(|index| index as usize)
            } else {
                Some(label.st_shndx as usize)
            };
            index == Some(shndx)
        })
        .map(|label| label.st_value)
}
/// Section-local lookup for PC-relative gp relaxation. A low part names a
/// label at its high instruction, rather than the high part's target symbol.
/// Build this lazily: most sections have no gp-reachable PC-relative pairs.
/// Store the usual single low part directly in the offset index. Only aliases
/// need a secondary buffer, avoiding an extra pointer chase for ordinary pairs.
#[derive(Default)]
struct PcRelPairs {
    lows: LabelIndex<u32>,
    extras: FxHashMap<u64, Vec<u32>>,
}
enum LabelIndex<T> {
    // Odd instruction labels must not alias a halfword-normalized key.
    Dense(DenseRange<T>),
    Sparse(FxHashMap<u64, T>),
}
impl<T> Default for LabelIndex<T> {
    fn default() -> Self {
        Self::Sparse(FxHashMap::default())
    }
}
impl<T: Copy> LabelIndex<T> {
    fn with_bounds(first: u64, last: u64, aligned: bool, count: usize) -> Self {
        // Bound direct storage by membership, even for arbitrary input offsets.
        aligned
            .then(|| DenseRange::with_bounds(first / 2, last / 2, count.saturating_mul(8)))
            .flatten()
            .map_or_else(|| Self::Sparse(FxHashMap::with_capacity_and_hasher(count, Default::default())), Self::Dense)
    }
    fn insert_first(&mut self, offset: u64, low: T) -> bool {
        match self {
            Self::Dense(entries) => {
                let key = offset / 2;
                if entries.get(key).is_some() {
                    false
                } else {
                    entries.insert(key, low);
                    true
                }
            }
            Self::Sparse(entries) => match entries.entry(offset) {
                Entry::Vacant(entry) => {
                    entry.insert(low);
                    true
                }
                Entry::Occupied(_) => false,
            },
        }
    }
    #[inline]
    fn get(&self, offset: u64) -> Option<T> {
        match self {
            Self::Dense(entries) if offset.is_multiple_of(2) => entries.get(offset / 2).copied(),
            Self::Dense(_) => None,
            Self::Sparse(entries) => entries.get(&offset).copied(),
        }
    }
    fn remove(&mut self, offset: u64) {
        match self {
            Self::Dense(entries) if offset.is_multiple_of(2) => {
                entries.remove(offset / 2);
            }
            Self::Dense(_) => {}
            Self::Sparse(entries) => {
                entries.remove(&offset);
            }
        }
    }
}
impl PcRelPairs {
    fn new(relas: &Relocations<'_>, symbols: (&[Sym], &[u32]), shndx: usize) -> Self {
        let mut lows = 0usize;
        let mut first = u64::MAX;
        let mut last = 0u64;
        let mut aligned = true;
        for rela in relas {
            if let Some(label) = pcrel_low_label(&rela, symbols, shndx) {
                lows += 1;
                first = first.min(label);
                last = last.max(label);
                aligned &= label.is_multiple_of(2);
            }
        }
        // Reuse Wasm's bounded direct slots for dense labels. Mixed-width
        // instruction sequences can span more than four halfwords per low.
        // Sparse/odd labels retain hashing; arbitrary offsets cannot grow
        // the membership-based slot budget.
        let mut index =
            Self { lows: LabelIndex::with_bounds(first, last, aligned, lows), extras: FxHashMap::default() };
        for rela in relas {
            if let Some(label) = pcrel_low_label(&rela, symbols, shndx)
                && !index.lows.insert_first(label, rela.r_offset as u32)
            {
                index.extras.entry(label).or_default().push(rela.r_offset as u32);
            }
        }
        // Preserve the planner's conservative policy for adjacent high parts.
        // Remove their labels directly without a second index or a scan of holes.
        // Apply pairs by input offset even when other deletions collapse labels.
        for rela in relas {
            if is_pcrel_hi20(rela.rtype()) {
                let label = rela.r_offset.wrapping_sub(4);
                index.lows.remove(label);
                index.extras.remove(&label);
            }
        }
        index
    }
    fn lows_at(&self, offset: u64) -> impl Iterator<Item = u32> + '_ {
        self.lows.get(offset).into_iter().chain(self.extras.get(&offset).into_iter().flatten().copied())
    }
}
// One or two pairs do not repay heap allocations for a hash index.
// Both paths share the same high-kind and low-label rules; larger sections
// retain the indexed lookup to avoid quadratic scans.
fn collect_pcrel_rebases(
    relas: &Relocations<'_>,
    symbols: (&[Sym], &[u32]),
    shndx: usize,
    offset: u64,
    cache: &mut Option<PcRelPairs>,
    rebase: &mut Vec<(u32, u8)>,
) -> bool {
    let start = rebase.len();
    if relas.len() <= 8 {
        if !relas.iter().any(|rela| rela.r_offset == offset + 4 && is_pcrel_hi20(rela.rtype())) {
            rebase.extend(
                relas
                    .iter()
                    .filter(|rela| pcrel_low_label(rela, symbols, shndx) == Some(offset))
                    .map(|rela| (rela.r_offset as u32, GP_REG)),
            );
        }
    } else {
        let pairs = cache.get_or_insert_with(|| PcRelPairs::new(relas, symbols, shndx));
        rebase.extend(pairs.lows_at(offset).map(|low| (low, GP_REG)));
    }
    rebase.len() > start
}
/// `gp` and `tp` as register numbers: the two bases a relaxed low part can
/// end up reading from.
const GP_REG: u8 = 3;
const TP_REG: u8 = 4;
/// Is a thread-local within the 2 KB an access off `tp` can reach? Unlike
/// the gp window this needs no margin: a variable's offset inside the TLS
/// block does not move when text shrinks.
/// Where a gp-relative access may point: the sections near `gp`, each with
/// the margin its distance to gp can drift by.
struct GpWindow {
    gp: Option<i64>,
    /// (start, end, margin) per allocated non-executable section near gp,
    /// in address order.
    secs: Vec<(u64, u64, i64)>,
}
/// Identify the expression's section source, not the address at gp-0x800.
/// A default GNU anchor may follow BSS's end; script expressions retain
/// their typed output owner, and absolute/unknown expressions are conservative.
fn gp_owner(layout: &RelaxLayout<'_, '_>, gp: u64) -> Option<usize> {
    if let Some(global) = layout.resolution.lookup_idx(b"__global_pointer$")
        && let Some(owner) = layout.resolution.script_sections.as_ref().and_then(|s| s.get(&global))
    {
        return ((*owner as usize) < layout.outsecs.len()).then_some(*owner as usize);
    }
    if layout.drift.pinned() {
        return None;
    }
    // An empty section (`as` always emits .data) owns no address to anchor gp.
    let named = |name: &[u8]| layout.outsecs.iter().position(|s| s.name.as_ref() == name && s.size != 0);
    let sdata = named(b".sdata");
    if !layout.pcrel_gp {
        return sdata;
    }
    let data = named(b".data");
    let end = layout
        .outsecs
        .iter()
        .enumerate()
        .filter(|(_, s)| s.flags & SHF_ALLOC != 0 && !(s.flags & SHF_TLS != 0 && s.is_nobits()))
        .max_by_key(|(_, s)| s.addr + s.size)
        .map(|(i, _)| i);
    let word = if layout.files.first().is_some_and(|file| file.elf32) { 4 } else { 8 };
    let candidates = [
        sdata.map(|i| (i, layout.outsecs[i].addr.wrapping_add(0x800))),
        data.map(|i| (i, layout.outsecs[i].addr.wrapping_add(0x800))),
        end.map(|i| {
            let s = &layout.outsecs[i];
            (i, (s.addr + s.size).next_multiple_of(word).saturating_sub(0x800))
        }),
    ];
    let mut owner = None;
    for (candidate, value) in candidates.into_iter().flatten() {
        if value == gp {
            if owner.is_some_and(|prior| prior != candidate) {
                return None;
            }
            owner = Some(candidate);
        }
    }
    // Without .sdata and .data GNU's anchor is __SDATA_BEGIN__, the end of
    // file-backed data: the section that starts there (.sbss, .bss) owns gp.
    owner.or_else(|| {
        let begin = gp.wrapping_sub(0x800);
        let starts =
            |s: &OutputSection| s.flags & SHF_ALLOC != 0 && s.flags & SHF_TLS == 0 && s.size != 0 && s.addr == begin;
        layout.outsecs.iter().position(starts)
    })
}
impl GpWindow {
    /// Where a gp-relative access may point, and how much of the ±2 KB reach
    /// to leave unspent there.
    ///
    /// Deleting text bytes moves everything after the text down, and the
    /// alignment padding between two sections can then absorb a different
    /// number of bytes than it did before — so a symbol's distance to gp is
    /// only fixed if nothing realignable sits between the two. Inside the
    /// section gp is anchored to, that distance cannot move at all and the
    /// whole window is usable, which matters: the anchor is deliberately
    /// 2 KB past the section's start, so its own contents sit at the very
    /// edge of the reach. Across a boundary, the sections in between can each
    /// give or take up to their alignment, and that much is held back. A
    /// page boundary — another segment, or the end of RELRO — can drift by
    /// more than the window, and so can anything a script or an address
    /// option pins; sections past one take no part.
    ///
    /// Only allocated, non-executable sections near gp take part. Code moves
    /// relative to gp by however many bytes were deleted in between, which
    /// is not a bounded margin at all.
    fn new(layout: &RelaxLayout<'_, '_>) -> Self {
        let Some(gp) = layout.gp_addr else {
            return Self { gp: None, secs: Vec::new() };
        };
        let outsecs = layout.outsecs;
        let owner = gp_owner(layout, gp);
        let anchor = owner.map_or(gp, |index| outsecs[index].addr);
        let mut near: Vec<usize> = (0..outsecs.len())
            .filter(|&i| {
                let s = &outsecs[i];
                // `.tbss` takes no address space: its range overlaps the
                // sections after it, which would then be found in it.
                s.flags & SHF_ALLOC != 0
                    && s.flags & SHF_EXECINSTR == 0
                    && !(s.flags & SHF_TLS != 0 && s.is_nobits())
                    && s.addr < gp + 4096
                    && s.addr + s.size + 4096 > gp
            })
            .collect();
        near.sort_by_key(|&i| outsecs[i].addr);
        let anchor_pos = near.iter().position(|&i| Some(i) == owner);
        // A default GNU gp derived from the aligned BSS end can drift by
        // that final alignment. Keep the typed owner proof and its margin;
        // coincident candidate owners remain conservative in gp_owner.
        let bss_anchor = anchor_pos.filter(|&k| {
            let s = &outsecs[near[k]];
            layout.pcrel_gp && s.name.as_ref() == b".bss" && s.addr + s.size == gp + 0x800
        });
        let drift = layout.drift;
        let segment = anchor_pos.and_then(|k| drift.segment_of(near[k]));
        let secs = near
            .iter()
            .enumerate()
            .filter_map(|(k, &i)| {
                let s = &outsecs[i];
                let margin = match anchor_pos {
                    Some(a) if a == k => {
                        if bss_anchor.is_some() {
                            s.align
                        } else {
                            0
                        }
                    }
                    // Only the anchor itself follows gp wherever it is put.
                    _ if drift.pinned() => return None,
                    Some(a) => {
                        let crosses_relro = layout.relro_end.is_some_and(|end| (s.addr < end) != (anchor < end));
                        if segment.is_none() || drift.segment_of(i) != segment || crosses_relro {
                            return None;
                        }
                        let (lo, hi) = (k.min(a), k.max(a));
                        near[lo..=hi].iter().skip(1).map(|&j| outsecs[j].align).max().unwrap_or(0)
                    }
                    // gp names no section start: hold back every boundary
                    // the segment has.
                    None => drift.segment_of(i).map(|seg| drift.segment_align(seg))?,
                };
                Some((s.addr, s.addr + s.size, margin as i64))
            })
            .collect();
        Self { gp: Some(gp as i64), secs }
    }
    /// Is `values[sym] + addend` within reach of `gp` — the whole symbol,
    /// not just its first byte, and with its section's margin held back?
    fn reaches(&self, obj: &FileRef, values: &[SymbolValue], flags: &[u8], sym: u32, addend: i64) -> bool {
        let Some(gp) = self.gp else { return false };
        let i = sym as usize;
        let Some(addr) = values.get(i).and_then(|value| value.get(*flags.get(i)?)) else {
            return false;
        };
        let Some(&(_, _, margin)) = self.secs.iter().find(|&&(lo, hi, _)| addr >= lo && addr < hi) else {
            return false;
        };
        let size = obj.symbols.get(i).map_or(0, |s| s.st_size) as i64;
        let v = (addr as i64).wrapping_add(addend).wrapping_sub(gp);
        v.saturating_sub(margin) >= -2048 && v.saturating_add(size + margin) <= 2047
    }
}
/// The unrelaxed layout the plan is measured on.
#[derive(Clone, Copy)]
pub struct RelaxLayout<'a, 'link> {
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    outsecs: &'a [OutputSection],
    placements: &'a [&'link mut [Placement]],
    values: &'a [&'link [SymbolValue]],
    symbol_flags: &'a [&'link [u8]],
    /// Off: plan only the mandatory `R_RISCV_ALIGN` deletions.
    relax: bool,
    incremental: bool,
    gp_addr: Option<u64>,
    /// GNU ld also points PC-relative accesses at gp; ld.lld only absolute.
    pcrel_gp: bool,
    tp_addr: u64,
    /// Where RELRO ends, when the link has any: a page boundary.
    relro_end: Option<u64>,
    drift: &'a Drift,
    /// A shared library's PLT entry for (file, global offset): where a call
    /// to a preemptible export lands, as the relocation writer resolves it.
    plt: Option<&'a (dyn Fn(usize, usize) -> Option<u64> + Sync)>,
    /// Each file's sections ICF folded away or kept as a representative.
    icf: &'a [Vec<usize>],
}

/// Whether each global's address moves with the section it lies in, so that
/// the drift bounds hold for it. An absolute symbol stays put, and a
/// linker-defined one is only finalized with the relaxed layout; mold leaves
/// both unrelaxed too. Settled once per global: asking per relocation chased
/// the definition into another file's symbol table for every call.
fn movable_globals(layout: &RelaxLayout<'_, '_>) -> Vec<bool> {
    layout
        .resolution
        .globals
        .par_iter()
        .map(|global| match global.def {
            Definition::Section(r) => !layout.files[r.file.index()].symbols[r.sym.index()].is_abs(),
            Definition::Common { .. } | Definition::Dynamic { .. } => true,
            Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::DiscardedCommon { .. } => false,
        })
        .collect()
}

/// `plan` against the unrelaxed layout. `pinned`: a script or an address
/// option fixes where some sections go (see `Drift`). Without `relax`
/// (--no-relax) only `R_RISCV_ALIGN` padding shrinks.
pub fn plan_layout<'link>(
    (files, resolution): (&[FileRef<'link>], &Resolution<'link>),
    layout: &Layout<'link>,
    (pinned, relax): (bool, bool),
    plt: Option<&(dyn Fn(usize, usize) -> Option<u64> + Sync)>,
    folds: &[SectionFold],
) -> anyhow::Result<Deletions> {
    let drift = Drift::of(layout, pinned);
    let mut icf = vec![Vec::new(); if folds.is_empty() { 0 } else { files.len() }];
    for fold in folds {
        for id in [fold.removed(), fold.representative()] {
            if let Some(sections) = icf.get_mut(id.file().index()) {
                sections.push(id.section().index());
            }
        }
    }
    plan(RelaxLayout {
        files,
        resolution,
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        symbol_flags: &layout.symbols.symbol_flags,
        relax,
        incremental: layout.image.slots,
        gp_addr: layout.synthetic.gp_addr.filter(|_| relax),
        pcrel_gp: !layout.target.lld,
        tp_addr: layout.synthetic.tp_addr,
        relro_end: (layout.dynamic.relro_size != 0).then(|| layout.dynamic.relro_addr + layout.dynamic.relro_size),
        drift: &drift,
        plt,
        icf: &icf,
    })
}

/// Plan every executable section's deletions once, on the unrelaxed layout
/// (see the module comment).
fn plan(layout: RelaxLayout<'_, '_>) -> anyhow::Result<Deletions> {
    let files = layout.files;
    let gp = GpWindow::new(&layout);
    let movable = if layout.relax { movable_globals(&layout) } else { Vec::new() };
    // A page or less of surviving code cannot repay parallel planning.
    // Keep tiny post-GC plans and small input sets in one task. A startup
    // object beside one substantial code object supplies no useful split.
    let code_bytes: u64 =
        layout.outsecs.iter().filter(|section| section.flags & SHF_EXECINSTR != 0).map(|section| section.size).sum();
    let files_per_task = if code_bytes <= 4096 || files.len() <= 4 {
        files.len().max(1)
    } else {
        // Match symbol assignment: batch small files without leaving
        // available workers idle solely because of a fixed batch size.
        (files.len() / rayon::current_num_threads()).clamp(1, 4)
    };
    let per_file: Vec<anyhow::Result<Vec<_>>> = files
        .par_iter()
        .with_min_len(files_per_task)
        .enumerate()
        .map(|(file_idx, obj)| {
            let mut sections = Vec::new();
            for (shndx, placement) in layout.placements[file_idx].iter().enumerate() {
                if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC || placement.out_sec == EH_FRAME_SEC {
                    continue;
                }
                let osec = &layout.outsecs[placement.out_sec.output_index()];
                if osec.flags & SHF_EXECINSTR == 0 {
                    continue;
                }
                let relas = obj.relas_for(shndx)?;
                if relas.is_empty() {
                    continue;
                }
                let section = Section {
                    layout: &layout,
                    gp: &gp,
                    movable: &movable,
                    file_idx,
                    obj,
                    shndx,
                    osec: placement.out_sec.output_index(),
                    base: osec.addr + placement.offset,
                };
                sections.push((section, relas));
            }
            let mut agree = Agreement::default();
            for (section, relas) in &sections {
                agree.tally(section, relas);
            }
            // Code ICF folded runs as another file's copy, which decides
            // its own relaxations: keep every part those copies touch.
            for &shndx in layout.icf.get(file_idx).map_or(&[][..], Vec::as_slice) {
                agree.veto(obj.relas_for(shndx)?);
            }
            let mut out = Vec::new();
            for (section, relas) in &sections {
                if let Some(deletions) = section.plan(relas, &agree)? {
                    out.push((InputSectionId::from_usize_unchecked(file_idx, section.shndx), deletions));
                }
            }
            Ok(out)
        })
        .collect();
    // Preserve input-order errors and publication independently of scheduling.
    let per_file = per_file.into_iter().collect::<anyhow::Result<_>>()?;
    Ok(Deletions::from_files(per_file))
}

/// Agreement across every executable section of a file for absolute and TLS
/// relaxation. A high part may feed lows in hot/cold sections: removing it
/// requires rewriting every low, or an access would read a dead register.
#[derive(Default)]
struct Agreement {
    /// (all parts relaxable and in range, some HI20 seen).
    gp_syms: FxHashMap<u32, (bool, bool)>,
    /// (all parts relaxable and in range, HI20 count, ADD count). A
    /// scheduler may interleave several symbols' high and add parts, so they
    /// are paired by symbol rather than assuming ADD is HI20+4.
    tls_syms: FxHashMap<u32, (bool, u32, u32)>,
}

impl Agreement {
    fn tally(&mut self, section: &Section<'_, '_, '_>, relas: &Relocations<'_>) {
        let layout = section.layout;
        let values = layout.values[section.file_idx];
        let gp = section.gp;
        if !layout.relax || !relas.iter().any(|rela| absolute_or_tls(rela.rtype())) {
            return;
        }
        for (i, r) in relas.iter().enumerate() {
            if gp.gp.is_some() && matches!(r.rtype(), R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S) {
                let ok = relaxable(relas, i)
                    && section.movable(r.sym() as usize)
                    && gp.reaches(section.obj, values, layout.symbol_flags[section.file_idx], r.sym(), r.r_addend);
                let entry = self.gp_syms.entry(r.sym()).or_insert((true, false));
                entry.0 &= ok;
                entry.1 |= r.rtype() == R_RISCV_HI20;
            }
            let ok = match r.rtype() {
                // TLS local-exec: a `lui`, an `add tp`, and one or more
                // accesses. When the variable sits within 2 KB of the
                // thread pointer — which is where nearly every one of them
                // is — the high/add instructions are dead weight and every
                // access can name `tp` directly.
                R_RISCV_TPREL_HI20 | R_RISCV_TPREL_ADD | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {
                    relaxable(relas, i)
                        && tp_reachable(
                            values,
                            layout.symbol_flags[section.file_idx],
                            layout.tp_addr,
                            r.sym(),
                            r.r_addend,
                        )
                }
                _ => continue,
            };
            let e = self.tls_syms.entry(r.sym()).or_insert((true, 0, 0));
            e.0 &= ok;
            e.1 += u32::from(r.rtype() == R_RISCV_TPREL_HI20);
            e.2 += u32::from(r.rtype() == R_RISCV_TPREL_ADD);
        }
    }

    /// Leave unrelaxed every symbol `relas` accesses through a high or low
    /// part: a folded section and its representative execute one copy, so
    /// their files must agree, and only "unrelaxed" is decided per file.
    fn veto(&mut self, relas: &Relocations<'_>) {
        for r in relas.iter().filter(|r| absolute_or_tls(r.rtype())) {
            self.gp_syms.insert(r.sym(), (false, true));
            self.tls_syms.insert(r.sym(), (false, 0, 0));
        }
    }
}

/// One executable input section being planned.
struct Section<'s, 'a, 'link> {
    layout: &'s RelaxLayout<'a, 'link>,
    gp: &'s GpWindow,
    movable: &'s [bool],
    file_idx: usize,
    obj: &'s FileRef<'link>,
    shndx: usize,
    /// Its output section, and its unrelaxed address.
    osec: usize,
    base: u64,
}

impl Section<'_, '_, '_> {
    /// See `movable_globals`.
    fn movable(&self, sym: usize) -> bool {
        let obj = self.obj;
        match sym.checked_sub(obj.first_global) {
            None => obj.symbols.get(sym).is_some_and(|s| !s.is_abs() && !s.is_undef()),
            Some(global) => {
                let g = self.layout.resolution.file_globals[self.file_idx][global];
                self.movable[g.index()]
            }
        }
    }

    #[inline(never)]
    fn plan(&self, relas: &Relocations<'_>, agree: &Agreement) -> Result<Option<SectionDels>> {
        let layout = self.layout;
        let (obj, base) = (self.obj, self.base);
        let values = layout.values[self.file_idx];
        let gp = self.gp;
        let mut pairs = None;
        let mut sorted = Vec::new();
        let relas =
            &if obj.section_features.relocations_are_ordered() && obj.sections[self.shndx].sh_flags & SHF_ALLOC != 0 {
                *relas
            } else {
                relas.in_offset_order(&mut sorted)
            };
        let mut dels: Vec<(u32, u32)> = Vec::new();
        // Low parts whose base register relaxation changed, with the
        // register: gp (x3) or tp (x4).
        let mut rebase: Vec<(u32, u8)> = Vec::new();
        let mut deleted = 0u64;
        let mut padding_end = 0u64;
        let section_size = obj.section_geometry(self.shndx).0;
        // Repeated accesses often name the same datum; retain one exact
        // symbol/addend result without building another index.
        let mut previous_reach = None;
        let mut gp_reaches = |symbol: u32, addend| {
            if let Some((previous_symbol, previous_addend, reachable)) = previous_reach
                && previous_symbol == symbol
                && previous_addend == addend
            {
                return reachable;
            }
            let reachable = gp.gp.is_some()
                && self.movable(symbol as usize)
                && gp.reaches(obj, values, layout.symbol_flags[self.file_idx], symbol, addend);
            previous_reach = Some((symbol, addend, reachable));
            reachable
        };
        let tls_ok = |sym: u32| agree.tls_syms.get(&sym).is_some_and(|&(ok, hi, add)| ok && hi != 0 && hi == add);
        let gp_ok = |sym: u32| agree.gp_syms.get(&sym) == Some(&(true, true));
        for (i, rela) in relas.iter().enumerate() {
            let off = rela.r_offset;
            match rela.rtype() {
                R_RISCV_CALL | R_RISCV_CALL_PLT if layout.relax && relaxable(relas, i) => {
                    let sym = SymbolId::from_u32(rela.sym()).index();
                    let moving = self.movable(sym);
                    let fixed = !moving
                        && bald_layout_relax_drift::fixed_target(layout.files, layout.resolution, self.file_idx, sym);
                    let plt = layout.plt.filter(|_| sym >= obj.first_global);
                    let Some(value) = plt.and_then(|plt| plt(self.file_idx, sym - obj.first_global)).or_else(|| {
                        (moving || fixed)
                            .then(|| {
                                if sym == 0 {
                                    Some(0)
                                } else {
                                    values.get(sym).and_then(|value| value.get(layout.symbol_flags[self.file_idx][sym]))
                                }
                            })
                            .flatten()
                    }) else {
                        continue;
                    };
                    let target = (value as i64).wrapping_add(rela.r_addend) as u64;
                    let Some(margin) = (if fixed {
                        Some(layout.drift.fixed_margin(layout.outsecs, self.osec, base + off))
                    } else if (base..base + obj.sections[self.shndx].sh_size).contains(&target) {
                        Some(0)
                    } else {
                        layout.drift.margin(layout.outsecs, self.osec, target)
                    }) else {
                        continue;
                    };
                    // Growth slots keep later input bases fixed while this
                    // call moves back by the deletions already planned here.
                    let margin =
                        if layout.incremental && !(base..base + obj.sections[self.shndx].sh_size).contains(&target) {
                            margin.saturating_add(deleted)
                        } else {
                            margin
                        };
                    // Both ends where the unrelaxed layout has them: the
                    // target has not moved back by the bytes deleted before
                    // it either, and the drift bound is from there.
                    let d = (target as i64).wrapping_sub((base + off) as i64);
                    let compressed_tail = obj.e_flags & 1 != 0
                        && d & 1 == 0
                        && reaches(d, margin, -2048, 2048)
                        && obj
                            .section_bytes(self.shndx)?
                            .get(off as usize + 4..off as usize + 8)
                            .is_some_and(|b| u32::from_le_bytes(b.try_into().unwrap()) & 0xfff == 0x67);
                    if compressed_tail {
                        dels.push((off as u32 + 2, 6));
                        deleted += 6;
                    } else if d & 1 == 0 && reaches(d, margin, -(1 << 20), 1 << 20) {
                        dels.push((off as u32 + 4, 4)); // delete the jalr
                        deleted += 4;
                    }
                }
                R_RISCV_TPREL_HI20 | R_RISCV_TPREL_ADD if tls_ok(rela.sym()) => {
                    dels.push((off as u32, 4));
                    deleted += 4;
                }
                R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S if tls_ok(rela.sym()) => {
                    rebase.push((off as u32, TP_REG));
                }
                // An absolute `lui`/`%lo` pair whose symbol sits in the
                // small-data window: the high part goes, and every low part
                R_RISCV_HI20 if gp_ok(rela.sym()) => {
                    dels.push((off as u32, 4));
                    deleted += 4;
                }
                R_RISCV_LO12_I | R_RISCV_LO12_S if gp_ok(rela.sym()) => {
                    rebase.push((off as u32, GP_REG));
                }
                R_RISCV_PCREL_HI20
                    if gp.gp.is_some()
                        && layout.pcrel_gp
                        && relaxable(relas, i)
                        && gp_reaches(rela.sym(), rela.r_addend) =>
                {
                    if collect_pcrel_rebases(
                        relas,
                        (obj.symbols, obj.shndx_ext),
                        self.shndx,
                        off,
                        &mut pairs,
                        &mut rebase,
                    ) {
                        dels.push((off as u32, 4));
                        deleted += 4;
                    }
                }
                R_RISCV_ALIGN => {
                    let n = rela.r_addend as u64;
                    let Some(align) = padding_alignment(rela.r_addend, off, section_size) else {
                        return Err(padding_error(obj.name, off, "invalid"));
                    };
                    if off < padding_end {
                        return Err(padding_error(obj.name, off, "overlapping"));
                    }
                    padding_end = off + n;
                    if layout.outsecs[self.osec].script_input_policy.subalign().is_some() {
                        continue;
                    }
                    // An optional instruction may overlap the start of this
                    // run; only the surviving suffix remains alignment padding.
                    let start = dels.last().map_or(off, |&(start, size)| off.max(u64::from(start) + u64::from(size)));
                    let available = padding_end.saturating_sub(start);
                    let pos = base + start - deleted;
                    let keep = pos.wrapping_neg() & (align - 1);
                    if keep > available {
                        return Err(padding_error(obj.name, off, "insufficient"));
                    }
                    if keep < available {
                        dels.push(((start + keep) as u32, (available - keep) as u32));
                        deleted += available - keep;
                    }
                }
                _ => {}
            }
        }
        if dels.is_empty() && rebase.is_empty() {
            return Ok(None);
        }
        dels.sort_unstable();
        rebase.sort_unstable();
        rebase.dedup();
        if dels.iter().any(|&(off, size)| u64::from(off) + u64::from(size) > section_size) {
            return Err(anyhow!("{}: relaxation deletion exceeds section size", obj.name));
        }
        SectionDels::try_with_rebase(dels, rebase)
            .map(Some)
            .ok_or_else(|| padding_error(obj.name, 0, "overlapping or overflowing"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_types::{R_RISCV_GOT_HI20, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20};

    #[test]
    fn pcrel_index_preserves_aliases_multiple_lows_and_section_boundaries() {
        let symbol = |section, value| Sym {
            st_name: 0,
            st_info: 0,
            st_other: 0,
            st_shndx: section,
            st_value: value,
            st_size: 0,
        };
        let symbols = [symbol(3, 8), symbol(3, 8), symbol(4, 8), symbol(3, 40)];
        let rela = |offset, kind, sym: u32| Rela {
            r_offset: offset,
            r_info: (u64::from(sym) << 32) | u64::from(kind),
            r_addend: 0,
        };
        let mut relas = vec![
            rela(8, R_RISCV_PCREL_HI20, 0),
            rela(64, R_RISCV_GOT_HI20, 0),
            rela(16, R_RISCV_TLS_GOT_HI20, 0),
            rela(20, R_RISCV_TLS_GD_HI20, 0),
            rela(24, R_RISCV_PCREL_LO12_I, 0),
            rela(28, R_RISCV_PCREL_LO12_S, 1),
            rela(32, R_RISCV_PCREL_LO12_I, 2),  // label in another section
            rela(36, R_RISCV_PCREL_LO12_I, 99), // invalid symbol is not indexed
            rela(44, R_RISCV_PCREL_LO12_I, 3),
            rela(48, R_RISCV_LO12_I, 0), // absolute low part is unrelated
        ];
        for _ in 0..relas.len() {
            relas.rotate_left(1);
            let pairs = PcRelPairs::new(&Relocations::Full(&relas), (&symbols, &[]), 3);
            let mut lows: Vec<_> = pairs.lows_at(8).collect();
            lows.sort_unstable();
            assert_eq!(lows, [24, 28]);
            assert_eq!(pairs.lows_at(40).collect::<Vec<_>>(), [44]);
            assert!(pairs.lows_at(0).next().is_none());
            assert!(pairs.lows_at(9).next().is_none());
            assert!(pairs.lows_at(41).next().is_none());
        }
    }
    #[test]
    fn dense_and_sparse_pairs_match_unindexed_lookup_at_boundaries() {
        for labels in [
            [8, 16, 24, 40],
            [2, 12, 22, 32],
            [4, 16, 28, 40],
            [8, 24, 40, 56],
            [9, 17, 25, 41],
            [8, 16, 24, 1 << 40],
            [u64::MAX - 25, u64::MAX - 17, u64::MAX - 9, u64::MAX - 1],
            [u64::MAX - 13, u64::MAX - 1, u64::MAX - 9, u64::MAX - 5],
        ] {
            let symbols: Vec<_> = labels
                .iter()
                .map(|&value| Sym { st_name: 0, st_info: 0, st_other: 0, st_shndx: 3, st_value: value, st_size: 0 })
                .collect();
            let rela = |offset, kind, symbol: u32| Rela {
                r_offset: offset,
                r_info: (u64::from(symbol) << 32) | u64::from(kind),
                r_addend: 0,
            };
            let mut relas = Vec::new();
            for (symbol, &label) in labels.iter().enumerate() {
                relas.push(rela(label, R_RISCV_PCREL_HI20, 0));
                relas.push(rela(label.wrapping_add(4), R_RISCV_PCREL_LO12_I, symbol as u32));
            }
            relas.push(rela(128, R_RISCV_PCREL_LO12_S, 0));
            relas.push(rela(labels[1].wrapping_add(4), R_RISCV_GOT_HI20, 0));
            for _ in 0..relas.len() {
                relas.rotate_left(1);
                let pairs = PcRelPairs::new(&Relocations::Full(&relas), (&symbols, &[]), 3);
                if labels == [8, 24, 40, 56] {
                    assert!(matches!(&pairs.lows, LabelIndex::Dense(_)));
                }
                for query in labels.into_iter().flat_map(|label| [label, label ^ 1]) {
                    let collision =
                        relas.iter().any(|r| r.r_offset == query.wrapping_add(4) && is_pcrel_hi20(r.rtype()));
                    let mut expected: Vec<_> = relas
                        .iter()
                        .filter(|r| !collision && pcrel_low_label(r, (&symbols, &[]), 3) == Some(query))
                        .map(|r| r.r_offset as u32)
                        .collect();
                    let mut actual: Vec<_> = pairs.lows_at(query).collect();
                    expected.sort_unstable();
                    actual.sort_unstable();
                    assert_eq!(actual, expected, "labels={labels:?}, query={query}");
                }
            }
        }
    }

    #[test]
    fn small_and_indexed_pairs_share_alias_and_collision_rules() {
        let symbol = |section, value| Sym {
            st_name: 0,
            st_info: 0,
            st_other: 0,
            st_shndx: section,
            st_value: value,
            st_size: 0,
        };
        let symbols = [symbol(3, 8), symbol(3, 8), symbol(4, 8)];
        let rela = |offset, kind, sym: u32| Rela {
            r_offset: offset,
            r_info: (u64::from(sym) << 32) | u64::from(kind),
            r_addend: 0,
        };
        for length in [8, 9] {
            for collision in [
                None,
                Some(R_RISCV_PCREL_HI20),
                Some(R_RISCV_GOT_HI20),
                Some(R_RISCV_TLS_GOT_HI20),
                Some(R_RISCV_TLS_GD_HI20),
            ] {
                let mut relas = vec![
                    rela(8, R_RISCV_PCREL_HI20, 0),
                    rela(16, R_RISCV_PCREL_LO12_I, 0),
                    rela(20, R_RISCV_PCREL_LO12_S, 1),
                    rela(24, R_RISCV_PCREL_LO12_I, 2),
                    rela(28, R_RISCV_PCREL_LO12_I, 99),
                ];
                if let Some(kind) = collision {
                    relas.push(rela(12, kind, 0));
                }
                relas.resize_with(length, || rela(40, R_RISCV_RELAX, 0));
                let mut cache = None;
                for _ in 0..2 {
                    let mut rebases = Vec::new();
                    assert_eq!(
                        collect_pcrel_rebases(
                            &Relocations::Full(&relas),
                            (&symbols, &[]),
                            3,
                            8,
                            &mut cache,
                            &mut rebases
                        ),
                        collision.is_none()
                    );
                    rebases.sort_unstable();
                    assert_eq!(rebases, if collision.is_some() { vec![] } else { vec![(16, GP_REG), (20, GP_REG)] });
                }
            }
        }
    }
}
