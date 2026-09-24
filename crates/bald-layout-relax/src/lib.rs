//! riscv64 linker relaxation.
//!
//! Relaxation removes now-unnecessary instruction bytes once addresses are
//! known: an `auipc+jalr` call collapses to a single `jal` when the target is
//! within ±1 MB, and `R_RISCV_ALIGN` padding shrinks to the minimum the
//! (now closer) alignment boundary needs. Only relocations the assembler
//! marked with a paired `R_RISCV_RELAX` may be touched.
//!
//! The other two relaxations shorten an address computation rather than a
//! branch, by pointing an access at a register that already holds a nearby
//! base. A thread-local within 2 KB of the thread pointer does not need the
//! `lui`/`add tp` before it: the access names `tp` itself. A symbol within
//! 2 KB of `__global_pointer$` does not need its `lui`/`auipc`: the access
//! names `gp`. The gp form is only sound when the link actually defines
//! `__global_pointer$` — that definition is what makes the startup code load
//! the register — which is why `Layout::synthetic.gp_addr` is an `Option` rather than
//! an address.
//!
//! Both are decided per symbol across a whole input section rather than per
//! instruction pair. The compiler may put the access well after the `lui`
//! that set its register up, and may feed several accesses from one `lui`,
//! so removing a high part is only safe if every low part for that symbol is
//! being rewritten with it. The low parts that were rewritten, and the
//! register each now reads from, are recorded in `SectionDels::rebase`; the
//! relocation apply reads that decision back rather than trying to re-derive
//! it from where the bytes ended up.
//!
//! Deleting bytes shifts every later address, which can bring further targets
//! into range, so the plan is recomputed until it stops changing (monotonic —
//! deletions only ever grow, so it converges). Each pass processes a section's
//! relocations in offset order, tracking the bytes deleted so far so an ALIGN
//! sees its true post-deletion position.

use rayon::prelude::*;

use bald_elf::{
    R_RISCV_ALIGN, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20, R_RISCV_HI20, R_RISCV_LO12_I,
    R_RISCV_LO12_S, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX,
    R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20,
    R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, SHF_ALLOC, SHF_EXECINSTR,
};
use bald_elf_abi::{Rela, Sym};
use bald_input_types::{FileRef, InputSectionId, SymbolValue};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_ragged_table::dense::DenseRange;
use rustc_hash::FxHashMap;

/// Is `relas[i]` immediately followed by an `R_RISCV_RELAX` at the same
/// offset — i.e. did the assembler bless this relocation as relaxable?
fn relaxable(relas: &[Rela], i: usize) -> bool {
    relas
        .get(i + 1)
        .is_some_and(|n| n.rtype() == R_RISCV_RELAX && n.r_offset == relas[i].r_offset)
}

fn pcrel_high(kind: u32) -> bool {
    matches!(
        kind,
        R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20 | R_RISCV_TLS_GD_HI20
    )
}

fn pcrel_low_label(rela: &Rela, symbols: &[Sym], shndx: usize) -> Option<u64> {
    if !matches!(rela.rtype(), R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S) {
        return None;
    }
    symbols
        .get(rela.sym() as usize)
        .filter(|label| label.st_shndx as usize == shndx)
        .map(|label| label.st_value)
}

#[inline]
fn absolute_or_tls(kind: u32) -> bool {
    matches!(
        kind,
        R_RISCV_HI20
            | R_RISCV_LO12_I
            | R_RISCV_LO12_S
            | R_RISCV_TPREL_HI20
            | R_RISCV_TPREL_ADD
            | R_RISCV_TPREL_LO12_I
            | R_RISCV_TPREL_LO12_S
    )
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
    // Instructions can start on either halfword. Odd labels must not alias
    // a different valid key when offsets are normalized to halfwords.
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
            .map_or_else(
                || {
                    Self::Sparse(FxHashMap::with_capacity_and_hasher(
                        count,
                        Default::default(),
                    ))
                },
                Self::Dense,
            )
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
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(low);
                    true
                }
                std::collections::hash_map::Entry::Occupied(_) => false,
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
    fn new(relas: &[Rela], symbols: &[Sym], shndx: usize) -> Self {
        let mut lows = 0usize;
        let mut first = u64::MAX;
        let mut last = 0u64;
        let mut aligned = true;
        for rela in relas {
            if let Some(label) = pcrel_low_label(rela, symbols, shndx) {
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
        let mut index = Self {
            lows: LabelIndex::with_bounds(first, last, aligned, lows),
            extras: FxHashMap::default(),
        };
        for rela in relas {
            if let Some(label) = pcrel_low_label(rela, symbols, shndx)
                && !index.lows.insert_first(label, rela.r_offset as u32)
            {
                index
                    .extras
                    .entry(label)
                    .or_default()
                    .push(rela.r_offset as u32);
            }
        }
        // A high at H collides with deleting the high at H - 4. Remove
        // those labels directly from the existing low index. This preserves
        // the wrapping offset rule without a second index or a scan of holes.
        for rela in relas {
            if pcrel_high(rela.rtype()) {
                let label = rela.r_offset.wrapping_sub(4);
                index.lows.remove(label);
                index.extras.remove(&label);
            }
        }
        index
    }

    fn lows_at(&self, offset: u64) -> impl Iterator<Item = u32> + '_ {
        self.lows
            .get(offset)
            .into_iter()
            .chain(self.extras.get(&offset).into_iter().flatten().copied())
    }
}

// One or two pairs do not repay heap allocations for a hash index.
// Both paths share the same high-kind and low-label rules; larger sections
// retain the indexed lookup to avoid quadratic scans.
fn collect_pcrel_rebases(
    relas: &[Rela],
    symbols: &[Sym],
    shndx: usize,
    offset: u64,
    cache: &mut Option<PcRelPairs>,
    rebase: &mut Vec<(u32, u8)>,
) -> bool {
    let start = rebase.len();
    if relas.len() <= 8 {
        if !relas
            .iter()
            .any(|rela| rela.r_offset == offset + 4 && pcrel_high(rela.rtype()))
        {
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
pub const GP_REG: u8 = 3;
pub const TP_REG: u8 = 4;

/// Is a thread-local within the 2 KB an access off `tp` can reach? Unlike
/// the gp window this needs no margin: a variable's offset inside the TLS
/// block does not move when text shrinks.
fn tp_reachable(values: &[SymbolValue], tp_addr: u64, sym: u32, addend: i64) -> bool {
    let i = sym as usize;
    let Some(value) = values.get(i).and_then(|value| value.get()) else {
        return false;
    };
    let tprel = value as i64 + addend - tp_addr as i64;
    (-2048..2048).contains(&tprel)
}

/// Where a gp-relative access may point: the sections near `gp`, each with
/// the margin its distance to gp can drift by.
struct GpWindow {
    gp: Option<i64>,
    /// (start, end, margin) per allocated non-executable section near gp,
    /// in address order.
    secs: Vec<(u64, u64, i64)>,
}

impl GpWindow {
    /// Is `values[sym] + addend` within reach of `gp` — the whole symbol,
    /// not just its first byte, and with its section's margin held back?
    fn reaches(&self, obj: &FileRef, values: &[SymbolValue], sym: u32, addend: i64) -> bool {
        let Some(gp) = self.gp else { return false };
        let i = sym as usize;
        let Some(addr) = values.get(i).and_then(|value| value.get()) else {
            return false;
        };
        let Some(&(_, _, margin)) = self
            .secs
            .iter()
            .find(|&&(lo, hi, _)| addr >= lo && addr < hi)
        else {
            return false;
        };
        let size = obj.symbols.get(i).map_or(0, |s| s.st_size) as i64;
        let v = addr as i64 + addend - gp;
        v - margin >= -2048 && v + size + margin <= 2047
    }
}

/// Compute the deletions for every relaxable section given the current layout
/// (whose addresses reflect the previous pass's deletions).
#[derive(Clone, Copy)]
pub struct RelaxLayout<'a, 'link> {
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub values: &'a [&'link [SymbolValue]],
    pub gp_addr: Option<u64>,
    pub tp_addr: u64,
    /// A shared library's PLT entry for (file, global offset): where a call
    /// to a preemptible export lands, as the relocation writer resolves it.
    pub plt: Option<&'a (dyn Fn(usize, usize) -> Option<u64> + Sync)>,
}

#[derive(Default)]
struct SectionCache {
    pairs: Option<PcRelPairs>,
    has_absolute_or_tls: bool,
    gp_targets: Option<Vec<(u32, i64)>>,
    previous_gp_plan: Option<CachedGpPlan>,
}

struct CachedGpPlan {
    reaches: Vec<bool>,
    deletions: Option<bald_layout_placement::SectionDels>,
}

impl SectionCache {
    fn new(relas: &[Rela]) -> Self {
        let mut cache = Self::default();
        let mut targets = Vec::new();
        let mut high_count = 0;
        for (i, rela) in relas.iter().enumerate() {
            if absolute_or_tls(rela.rtype()) {
                cache.has_absolute_or_tls = true;
                return cache;
            }
            // These decisions also depend on PCs, alignment or TLS. Leave
            // their sections on the general planner path.
            if matches!(
                rela.rtype(),
                R_RISCV_CALL | R_RISCV_CALL_PLT | R_RISCV_ALIGN
            ) {
                // GP plan reuse is ruled out, but later absolute/TLS entries
                // still need their ordinary planning pass. Do not rescan the
                // prefix already classified above.
                cache.has_absolute_or_tls = relas[i + 1..]
                    .iter()
                    .any(|rela| absolute_or_tls(rela.rtype()));
                return cache;
            }
            if rela.rtype() == R_RISCV_PCREL_HI20 && relaxable(relas, i) {
                high_count += 1;
                let target = (rela.sym(), rela.r_addend);
                if targets.last() != Some(&target) {
                    targets.push(target);
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        // Rechecking shared targets must be cheaper than walking every high.
        if !targets.is_empty() && targets.len() < high_count {
            cache.gp_targets = Some(targets);
        }
        cache
    }

    fn reusable_plan(
        &self,
        reaches: &[bool],
    ) -> Option<&Option<bald_layout_placement::SectionDels>> {
        self.previous_gp_plan
            .as_ref()
            .filter(|plan| plan.reaches == reaches)
            .map(|plan| &plan.deletions)
    }
}

/// Immutable relocation-pair metadata survives address-assignment retries.
/// Each file owns its index so independent files need no lock while planning.
pub struct Planner<'a, 'link> {
    files: &'a [FileRef<'link>],
    sections: Vec<FxHashMap<usize, SectionCache>>,
}

impl<'a, 'link> Planner<'a, 'link> {
    pub fn new(files: &'a [FileRef<'link>]) -> Self {
        Self {
            files,
            sections: (0..files.len()).map(|_| FxHashMap::default()).collect(),
        }
    }

    pub fn plan(&mut self, layout: RelaxLayout<'_, '_>) -> anyhow::Result<Deletions> {
        let files = self.files;
        // Where a gp-relative access may point, and how much of the ±2 KB reach
        // to leave unspent there.
        //
        // Deleting text bytes moves everything after the text down, and the
        // alignment padding between two sections can then absorb a different
        // number of bytes than it did before — so a symbol's distance to gp is
        // only fixed if nothing realignable sits between the two. Inside the
        // section gp is anchored to, that distance cannot move at all and the
        // whole window is usable, which matters: the anchor is deliberately
        // 2 KB past the section's start, so its own contents sit at the very
        // edge of the reach. Across a boundary, the sections in between can each
        // give or take up to their alignment, and that much is held back.
        //
        // Only allocated, non-executable sections near gp take part. Code moves
        // relative to gp as relaxation proceeds by however many bytes were
        // deleted in between, which is not a bounded margin at all.
        let gp_secs: Vec<(u64, u64, i64)> = match layout.gp_addr {
            None => Vec::new(),
            Some(gp) => {
                let anchor = gp.wrapping_sub(0x800);
                let near: Vec<usize> = (0..layout.outsecs.len())
                    .filter(|&i| {
                        let s = &layout.outsecs[i];
                        s.flags & SHF_ALLOC != 0
                            && s.flags & SHF_EXECINSTR == 0
                            && s.addr < gp + 4096
                            && s.addr + s.size + 4096 > gp
                    })
                    .collect();
                let anchor_pos = near
                    .iter()
                    .position(|&i| {
                        let s = &layout.outsecs[i];
                        anchor >= s.addr && anchor < s.addr + s.size.max(1)
                    })
                    .unwrap_or(0);
                near.iter()
                    .enumerate()
                    .map(|(k, &i)| {
                        let s = &layout.outsecs[i];
                        let (lo, hi) = (k.min(anchor_pos), k.max(anchor_pos));
                        let margin = near[lo..=hi]
                            .iter()
                            .skip(1)
                            .map(|&j| layout.outsecs[j].align)
                            .max()
                            .unwrap_or(0) as i64;
                        (s.addr, s.addr + s.size, margin)
                    })
                    .collect()
            }
        };
        let gp = GpWindow {
            gp: layout.gp_addr.map(|g| g as i64),
            secs: gp_secs,
        };
        // A page or less of surviving code cannot repay parallel planning.
        // Keep tiny post-GC plans and small input sets in one task. A startup
        // object beside one substantial code object supplies no useful split.
        let code_bytes: u64 = layout
            .outsecs
            .iter()
            .filter(|section| section.flags & SHF_EXECINSTR != 0)
            .map(|section| section.size)
            .sum();
        let files_per_task = if code_bytes <= 4096 || files.len() <= 4 {
            files.len().max(1)
        } else {
            // Match symbol assignment: batch small files without leaving
            // available workers idle solely because of a fixed batch size.
            (files.len() / rayon::current_num_threads()).clamp(1, 4)
        };
        let per_file: Vec<anyhow::Result<Vec<_>>> = files
            .par_iter()
            .zip(self.sections.par_iter_mut())
            .with_min_len(files_per_task)
            .enumerate()
            .map(|(file_idx, (obj, pairs_cache))| {
                let mut out = Vec::new();
                let placements = &layout.placements[file_idx];
                let values = &layout.values[file_idx];
                for (shndx, placement) in placements.iter().enumerate() {
                    if placement.out_sec == DROPPED
                        || placement.out_sec == MERGE_SEC
                        || placement.out_sec == EH_FRAME_SEC
                    {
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
                    let mut small_cache = SectionCache::default();
                    let cache = if relas.len() <= 8 || gp.gp.is_none() {
                        small_cache.has_absolute_or_tls =
                            relas.iter().any(|rela| absolute_or_tls(rela.rtype()));
                        &mut small_cache
                    } else {
                        pairs_cache
                            .entry(shndx)
                            .or_insert_with(|| SectionCache::new(relas))
                    };
                    let bytes = obj.section_bytes(shndx)?;
                    let base = osec.addr + placement.offset;
                    // Relocations arrive sorted by offset from the assembler; process
                    // them in that order so `deleted` reflects everything earlier.
                    let mut dels: Vec<(u32, u32)> = Vec::new();
                    // Low parts whose base register relaxation changed, with the
                    // register: gp (x3) or tp (x4).
                    let mut rebase: Vec<(u32, u8)> = Vec::new();
                    let mut deleted = 0u64;
                    // Whether a symbol's absolute (`lui`/`%lo`) accesses in this
                    // section may all become gp-relative: in range everywhere, and
                    // with the `lui` that sets the register up in this section. One
                    // `lui` can feed several `%lo` instructions, so the decision has
                    // to be per symbol and unanimous — relaxing the `lui` away while
                    // some `%lo` still expects the register it loaded would leave
                    // that access reading a dead one.
                    // Repeated accesses often name the same datum. Reachability
                    // is fixed within this layout pass; retain one exact
                    // symbol/addend result without building another index.
                    let mut previous_reach = None;
                    let mut gp_reaches = |symbol, addend| {
                        if let Some((previous_symbol, previous_addend, reachable)) = previous_reach
                            && previous_symbol == symbol
                            && previous_addend == addend
                        {
                            return reachable;
                        }
                        let reachable = gp.reaches(obj, values, symbol, addend);
                        previous_reach = Some((symbol, addend, reachable));
                        reachable
                    };
                    // For GP-only sections, these freshly recomputed booleans
                    // capture every address-dependent planning decision. The
                    // pair/alias/collision metadata is immutable input data.
                    let reaches: Option<Vec<bool>> = cache.gp_targets.as_ref().map(|targets| {
                        targets
                            .iter()
                            .map(|&(symbol, addend)| gp_reaches(symbol, addend))
                            .collect()
                    });
                    if let Some(plan) = reaches
                        .as_deref()
                        .and_then(|reaches| cache.reusable_plan(reaches))
                    {
                        if let Some(plan) = plan {
                            out.push((
                                InputSectionId::from_usize_unchecked(file_idx, shndx),
                                plan.clone(),
                            ));
                        }
                        continue;
                    }
                    let mut gp_syms: FxHashMap<u32, (bool, bool)> = FxHashMap::default();
                    // The same question for thread-locals. The compiler is free to
                    // put the access some distance from the `lui`/`add` that set the
                    // register up, and to feed several accesses from one pair, so
                    // this too is decided per symbol over the whole section rather
                    // than by position.
                    // (all parts relaxable/in range, HI20 count, ADD count). A
                    // scheduler may interleave several symbols' high and add parts,
                    // so pair them by symbol rather than assuming ADD is HI20+4.
                    let mut tls_syms: FxHashMap<u32, (bool, u32, u32)> = FxHashMap::default();
                    if cache.has_absolute_or_tls {
                        for (i, r) in relas.iter().enumerate() {
                            if gp.gp.is_some()
                                && matches!(
                                    r.rtype(),
                                    R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S
                                )
                            {
                                let ok = relaxable(relas, i) && gp_reaches(r.sym(), r.r_addend);
                                let entry = gp_syms.entry(r.sym()).or_insert((true, false));
                                entry.0 &= ok;
                                entry.1 |= r.rtype() == R_RISCV_HI20;
                            }
                            let ok = match r.rtype() {
                                R_RISCV_TPREL_HI20 | R_RISCV_TPREL_ADD | R_RISCV_TPREL_LO12_I
                                | R_RISCV_TPREL_LO12_S => {
                                    relaxable(relas, i)
                                        && tp_reachable(values, layout.tp_addr, r.sym(), r.r_addend)
                                }
                                _ => continue,
                            };
                            let e = tls_syms.entry(r.sym()).or_insert((true, 0, 0));
                            e.0 &= ok;
                            e.1 += u32::from(r.rtype() == R_RISCV_TPREL_HI20);
                            e.2 += u32::from(r.rtype() == R_RISCV_TPREL_ADD);
                        }
                    }
                    for (i, rela) in relas.iter().enumerate() {
                        let off = rela.r_offset;
                        match rela.rtype() {
                            R_RISCV_CALL | R_RISCV_CALL_PLT if relaxable(relas, i) => {
                                let sym = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                                let plt = layout.plt.filter(|_| sym >= obj.first_global);
                                let Some(value) = plt
                                    .and_then(|plt| plt(file_idx, sym - obj.first_global))
                                    .or_else(|| values.get(sym).and_then(|value| value.get()))
                                else {
                                    continue;
                                };
                                let pc = base + off - deleted;
                                let target = (value as i64 + rela.r_addend) as u64;
                                let d = target as i64 - pc as i64;
                                // `jal` reaches ±1 MB and needs an even target.
                                if d & 1 == 0 && (-(1 << 20)..(1 << 20)).contains(&d) {
                                    dels.push((off as u32 + 4, 4)); // delete the jalr
                                    deleted += 4;
                                }
                            }
                            // TLS local-exec: a `lui`, an `add tp`, and one or more
                            // accesses. When the variable sits within 2 KB of the
                            // thread pointer — which is where nearly every one of
                            // them is — the high/add instructions are dead weight
                            // and every access can name `tp` directly.
                            R_RISCV_TPREL_HI20 | R_RISCV_TPREL_ADD
                                if tls_syms
                                    .get(&rela.sym())
                                    .is_some_and(|&(ok, hi, add)| ok && hi != 0 && hi == add) =>
                            {
                                dels.push((off as u32, 4));
                                deleted += 4;
                            }
                            R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S
                                if tls_syms
                                    .get(&rela.sym())
                                    .is_some_and(|&(ok, hi, add)| ok && hi != 0 && hi == add) =>
                            {
                                rebase.push((off as u32, TP_REG));
                            }
                            // An absolute `lui`/`%lo` pair whose symbol sits in the
                            // small-data window: the high part goes, and every low
                            // part for that symbol names gp instead.
                            R_RISCV_HI20 if gp_syms.get(&rela.sym()) == Some(&(true, true)) => {
                                dels.push((off as u32, 4));
                                deleted += 4;
                            }
                            R_RISCV_LO12_I | R_RISCV_LO12_S
                                if gp_syms.get(&rela.sym()) == Some(&(true, true)) =>
                            {
                                rebase.push((off as u32, GP_REG));
                            }
                            // The PC-relative form of the same thing. Here the low
                            // parts name the `auipc` by a label rather than the
                            // symbol, so one decision covers the pair outright and
                            // the low parts are found by that label.
                            R_RISCV_PCREL_HI20
                                if gp.gp.is_some()
                                    && relaxable(relas, i)
                                    && gp_reaches(rela.sym(), rela.r_addend) =>
                            {
                                // The apply keys a pair by the output address of its
                                // `auipc`; if the next instruction is itself a high
                                // part, deleting this one would make the two share a
                                // key. Cheaper to leave this pair alone than to make
                                // that case representable.
                                if collect_pcrel_rebases(
                                    relas,
                                    obj.symbols,
                                    shndx,
                                    off,
                                    &mut cache.pairs,
                                    &mut rebase,
                                ) {
                                    dels.push((off as u32, 4));
                                    deleted += 4;
                                }
                            }
                            R_RISCV_ALIGN => {
                                // r_addend NOP bytes sit at [off, off+n); the alignment
                                // is the next power of two past the addend. Keep only
                                // enough NOPs to align the following instruction.
                                let n = rela.r_addend as u64;
                                let align = (n + 1).next_power_of_two();
                                let pos = base + off - deleted;
                                let keep = pos.next_multiple_of(align) - pos;
                                if keep < n {
                                    dels.push(((off + keep) as u32, (n - keep) as u32));
                                    deleted += n - keep;
                                }
                                let _ = &bytes; // (call rewrite reads bytes in apply)
                            }
                            _ => {}
                        }
                    }
                    let deletions = if !dels.is_empty() {
                        dels.sort_unstable();
                        // `remap` and the image copy both assume the ranges are
                        // disjoint, and `deleted` above counts each byte once.
                        debug_assert!(
                            dels.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0),
                            "relaxation deletions overlap"
                        );
                        rebase.sort_unstable();
                        rebase.dedup();
                        Some(bald_layout_placement::SectionDels::with_rebase(
                            dels, rebase,
                        ))
                    } else {
                        None
                    };
                    if let Some(reaches) = reaches {
                        cache.previous_gp_plan = Some(CachedGpPlan {
                            reaches,
                            deletions: deletions.clone(),
                        });
                    }
                    if let Some(deletions) = deletions {
                        out.push((
                            InputSectionId::from_usize_unchecked(file_idx, shndx),
                            deletions,
                        ));
                    }
                }
                Ok(out)
            })
            .collect();
        // Preserve input-order errors and publication independently of scheduling.
        let per_file = per_file.into_iter().collect::<anyhow::Result<_>>()?;
        Ok(Deletions::from_files(per_file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            rela(32, R_RISCV_PCREL_LO12_I, 2), // label in another section
            rela(36, R_RISCV_PCREL_LO12_I, 99), // invalid symbol is not indexed
            rela(44, R_RISCV_PCREL_LO12_I, 3),
            rela(48, R_RISCV_LO12_I, 0), // absolute low part is unrelated
        ];
        // Relocation order need not match the order of the labels they name.
        for _ in 0..relas.len() {
            relas.rotate_left(1);
            let pairs = PcRelPairs::new(&relas, &symbols, 3);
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
    fn section_cache_tracks_absolute_and_tls_relocations() {
        for kind in [
            R_RISCV_HI20,
            R_RISCV_LO12_I,
            R_RISCV_LO12_S,
            R_RISCV_TPREL_HI20,
            R_RISCV_TPREL_ADD,
            R_RISCV_TPREL_LO12_I,
            R_RISCV_TPREL_LO12_S,
            R_RISCV_PCREL_HI20,
            R_RISCV_RELAX,
        ] {
            let relas = [Rela {
                r_offset: 0,
                r_info: u64::from(kind),
                r_addend: 0,
            }];
            let cache = SectionCache::new(&relas);
            assert_eq!(
                cache.has_absolute_or_tls,
                !matches!(kind, R_RISCV_PCREL_HI20 | R_RISCV_RELAX),
                "kind={kind}"
            );
        }
        assert!(!SectionCache::new(&[]).has_absolute_or_tls);
    }

    #[test]
    fn ineligible_gp_sections_still_find_later_absolute_and_tls_relocations() {
        for first in [R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_ALIGN] {
            for later in [R_RISCV_HI20, R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_S] {
                let relas = [first, R_RISCV_RELAX, later].map(|kind| Rela {
                    r_offset: 0,
                    r_info: u64::from(kind),
                    r_addend: 0,
                });
                let cache = SectionCache::new(&relas);
                assert!(cache.has_absolute_or_tls, "first={first}, later={later}");
                assert!(cache.gp_targets.is_none());
            }
        }
    }

    #[test]
    fn gp_plan_reuse_depends_on_all_targets_and_excludes_other_relaxations() {
        let rela = |offset, kind, symbol: u32, addend| Rela {
            r_offset: offset,
            r_info: (u64::from(symbol) << 32) | u64::from(kind),
            r_addend: addend,
        };
        let relas = vec![
            rela(8, R_RISCV_PCREL_HI20, 3, 0),
            rela(8, R_RISCV_RELAX, 0, 0),
            rela(16, R_RISCV_PCREL_HI20, 4, 8),
            rela(16, R_RISCV_RELAX, 0, 0),
            rela(24, R_RISCV_PCREL_HI20, 3, 0),
            rela(24, R_RISCV_RELAX, 0, 0),
        ];
        let mut cache = SectionCache::new(&relas);
        assert_eq!(cache.gp_targets.as_deref(), Some(&[(3, 0), (4, 8)][..]));
        assert!(cache.reusable_plan(&[true, false]).is_none());
        cache.previous_gp_plan = Some(CachedGpPlan {
            reaches: vec![true, false],
            deletions: Some(bald_layout_placement::SectionDels::new(vec![(8, 4)])),
        });
        assert_eq!(
            cache
                .reusable_plan(&[true, false])
                .unwrap()
                .as_ref()
                .unwrap()
                .ranges(),
            [(8, 4)]
        );
        assert!(cache.reusable_plan(&[false, false]).is_none());
        assert!(cache.reusable_plan(&[true, true]).is_none());
        cache.previous_gp_plan = Some(CachedGpPlan {
            reaches: vec![false, false],
            deletions: None,
        });
        assert!(cache.reusable_plan(&[false, false]).unwrap().is_none());
        assert!(cache.reusable_plan(&[true, false]).is_none());
        for kind in [
            R_RISCV_CALL,
            R_RISCV_CALL_PLT,
            R_RISCV_ALIGN,
            R_RISCV_HI20,
            R_RISCV_LO12_I,
            R_RISCV_LO12_S,
            R_RISCV_TPREL_HI20,
            R_RISCV_TPREL_ADD,
            R_RISCV_TPREL_LO12_I,
            R_RISCV_TPREL_LO12_S,
        ] {
            let mut mixed = relas.clone();
            mixed.push(rela(40, kind, 0, 0));
            assert!(
                SectionCache::new(&mixed).gp_targets.is_none(),
                "kind={kind}"
            );
        }
        assert!(SectionCache::new(&relas[..4]).gp_targets.is_none());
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
                .map(|&value| Sym {
                    st_name: 0,
                    st_info: 0,
                    st_other: 0,
                    st_shndx: 3,
                    st_value: value,
                    st_size: 0,
                })
                .collect();
            let rela = |offset, kind, symbol: u32| Rela {
                r_offset: offset,
                r_info: (u64::from(symbol) << 32) | u64::from(kind),
                r_addend: 0,
            };
            let mut relas = Vec::new();
            for (symbol, &label) in labels.iter().enumerate() {
                relas.push(rela(label, R_RISCV_PCREL_HI20, 0));
                relas.push(rela(
                    label.wrapping_add(4),
                    R_RISCV_PCREL_LO12_I,
                    symbol as u32,
                ));
            }
            relas.push(rela(128, R_RISCV_PCREL_LO12_S, 0));
            relas.push(rela(labels[1].wrapping_add(4), R_RISCV_GOT_HI20, 0));
            for _ in 0..relas.len() {
                relas.rotate_left(1);
                let pairs = PcRelPairs::new(&relas, &symbols, 3);
                if labels == [8, 24, 40, 56] {
                    assert!(matches!(&pairs.lows, LabelIndex::Dense(_)));
                }
                for query in labels.into_iter().flat_map(|label| [label, label ^ 1]) {
                    let collision = relas
                        .iter()
                        .any(|r| r.r_offset == query.wrapping_add(4) && pcrel_high(r.rtype()));
                    let mut expected: Vec<_> = relas
                        .iter()
                        .filter(|r| !collision && pcrel_low_label(r, &symbols, 3) == Some(query))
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
                        collect_pcrel_rebases(&relas, &symbols, 3, 8, &mut cache, &mut rebases),
                        collision.is_none()
                    );
                    rebases.sort_unstable();
                    assert_eq!(
                        rebases,
                        if collision.is_some() {
                            vec![]
                        } else {
                            vec![(16, GP_REG), (20, GP_REG)]
                        }
                    );
                }
            }
        }
    }
}
