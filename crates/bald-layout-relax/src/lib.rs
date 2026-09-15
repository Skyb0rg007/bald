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

use bald_elf::{
    R_RISCV_ALIGN, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20, R_RISCV_HI20, R_RISCV_LO12_I,
    R_RISCV_LO12_S, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX,
    R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20,
    R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, SHF_ALLOC, SHF_EXECINSTR,
};
use bald_elf_abi::{Rela, Sym};
use bald_input_types::{FileRef, InputSectionId, SymbolValue};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use rustc_hash::{FxHashMap, FxHashSet};

/// Is `relas[i]` immediately followed by an `R_RISCV_RELAX` at the same
/// offset — i.e. did the assembler bless this relocation as relaxable?
fn relaxable(relas: &[Rela], i: usize) -> bool {
    relas
        .get(i + 1)
        .is_some_and(|n| n.rtype() == R_RISCV_RELAX && n.r_offset == relas[i].r_offset)
}

/// Section-local lookup for PC-relative gp relaxation. A low part names a
/// label at its high instruction, rather than the high part's target symbol.
/// Build this lazily: most sections have no gp-reachable PC-relative pairs.
/// Offset lookups replace two full relocation scans per pair. Low parts share
/// one flat buffer, including the uncommon case of several lows per label.
#[derive(Default)]
struct PcRelPairs {
    highs: FxHashSet<u64>,
    lows: FxHashMap<u64, usize>,
    links: Vec<(u32, Option<usize>)>,
}

impl PcRelPairs {
    fn new(relas: &[Rela], symbols: &[Sym], shndx: usize) -> Self {
        // This index is already lazy. Once needed, count the two populations
        // so a large section does not repeatedly rehash the same pairs.
        let (highs, lows) = relas
            .iter()
            .fold((0, 0), |(highs, lows), rela| match rela.rtype() {
                R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20
                | R_RISCV_TLS_GD_HI20 => (highs + 1, lows),
                R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => (highs, lows + 1),
                _ => (highs, lows),
            });
        let mut index = Self {
            highs: FxHashSet::with_capacity_and_hasher(highs, Default::default()),
            lows: FxHashMap::with_capacity_and_hasher(lows, Default::default()),
            links: Vec::with_capacity(lows),
        };
        for rela in relas {
            match rela.rtype() {
                R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20
                | R_RISCV_TLS_GD_HI20 => {
                    index.highs.insert(rela.r_offset);
                }
                R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => {
                    if let Some(label) = symbols.get(rela.sym() as usize)
                        && label.st_shndx as usize == shndx
                    {
                        let previous = index.lows.insert(label.st_value, index.links.len());
                        index.links.push((rela.r_offset as u32, previous));
                    }
                }
                _ => {}
            }
        }
        index
    }

    fn has_high(&self, offset: u64) -> bool {
        self.highs.contains(&offset)
    }

    fn lows_at(&self, offset: u64) -> impl Iterator<Item = u32> + '_ {
        let mut next = self.lows.get(&offset).copied();
        std::iter::from_fn(move || {
            let (low, following) = self.links[next?];
            next = following;
            Some(low)
        })
    }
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
}

pub fn plan(files: &[FileRef], layout: RelaxLayout<'_, '_>) -> anyhow::Result<Deletions> {
    let mut out = Deletions::default();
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
    for (file_idx, obj) in files.iter().enumerate() {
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
            let bytes = obj.section_bytes(shndx)?;
            let base = osec.addr + placement.offset;
            // Relocations arrive sorted by offset from the assembler; process
            // them in that order so `deleted` reflects everything earlier.
            let mut dels: Vec<(u32, u32)> = Vec::new();
            // Low parts whose base register relaxation changed, with the
            // register: gp (x3) or tp (x4).
            let mut rebase: Vec<(u32, u8)> = Vec::new();
            let mut deleted = 0u64;
            let mut pcrel_pairs = None;
            // Whether a symbol's absolute (`lui`/`%lo`) accesses in this
            // section may all become gp-relative: in range everywhere, and
            // with the `lui` that sets the register up in this section. One
            // `lui` can feed several `%lo` instructions, so the decision has
            // to be per symbol and unanimous — relaxing the `lui` away while
            // some `%lo` still expects the register it loaded would leave
            // that access reading a dead one.
            let mut gp_syms: FxHashMap<u32, (bool, bool)> = FxHashMap::default();
            if gp.gp.is_some() {
                for (i, r) in relas.iter().enumerate() {
                    if !matches!(r.rtype(), R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S) {
                        continue;
                    }
                    let ok = relaxable(relas, i) && gp.reaches(obj, values, r.sym(), r.r_addend);
                    let e = gp_syms.entry(r.sym()).or_insert((true, false));
                    e.0 &= ok;
                    e.1 |= r.rtype() == R_RISCV_HI20;
                }
            }
            // The same question for thread-locals. The compiler is free to
            // put the access some distance from the `lui`/`add` that set the
            // register up, and to feed several accesses from one pair, so
            // this too is decided per symbol over the whole section rather
            // than by position.
            // (all parts relaxable/in range, HI20 count, ADD count). A
            // scheduler may interleave several symbols' high and add parts,
            // so pair them by symbol rather than assuming ADD is HI20+4.
            let mut tls_syms: FxHashMap<u32, (bool, u32, u32)> = FxHashMap::default();
            for (i, r) in relas.iter().enumerate() {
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
            for (i, rela) in relas.iter().enumerate() {
                let off = rela.r_offset;
                match rela.rtype() {
                    R_RISCV_CALL | R_RISCV_CALL_PLT if relaxable(relas, i) => {
                        let sym = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                        let Some(value) = values.get(sym).and_then(|value| value.get()) else {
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
                        if relaxable(relas, i)
                            && gp.reaches(obj, values, rela.sym(), rela.r_addend) =>
                    {
                        // The apply keys a pair by the output address of its
                        // `auipc`; if the next instruction is itself a high
                        // part, deleting this one would make the two share a
                        // key. Cheaper to leave this pair alone than to make
                        // that case representable.
                        let pairs = pcrel_pairs
                            .get_or_insert_with(|| PcRelPairs::new(relas, obj.symbols, shndx));
                        if !pairs.has_high(off + 4) {
                            let rebase_start = rebase.len();
                            rebase.extend(pairs.lows_at(off).map(|low| (low, GP_REG)));
                            // A high part no low part names is not a pair.
                            if rebase.len() > rebase_start {
                                dels.push((off as u32, 4));
                                deleted += 4;
                            }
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
            if !dels.is_empty() {
                dels.sort_unstable();
                // `remap` and the image copy both assume the ranges are
                // disjoint, and `deleted` above counts each byte once.
                debug_assert!(
                    dels.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0),
                    "relaxation deletions overlap"
                );
                rebase.sort_unstable();
                rebase.dedup();
                out.insert(
                    InputSectionId::from_usize_unchecked(file_idx, shndx),
                    bald_layout_types::SectionDels::with_rebase(dels, rebase),
                );
            }
        }
    }
    Ok(out)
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
            rela(12, R_RISCV_GOT_HI20, 0),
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
            for offset in [8, 12, 16, 20] {
                assert!(pairs.has_high(offset));
            }
            for offset in [0, 4, 24, 40] {
                assert!(!pairs.has_high(offset));
            }
        }
    }
}
