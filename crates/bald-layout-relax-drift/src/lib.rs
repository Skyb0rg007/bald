//! How far a distance measured on the unrelaxed layout can grow in the
//! relaxed one.
//!
//! RISC-V and LoongArch relaxation plans once, like mold: every decision is
//! taken on the addresses of the unrelaxed layout, and the final layout only
//! applies the plan. That is sound because relaxation only deletes bytes, so
//! the final layout is the unrelaxed one with code shrunk:
//!
//! A distance is measured with both of its ends where the unrelaxed layout
//! has them — not from a place already moved back by the deletions planned
//! before it, since the target may have moved back by as many.
//!
//! * Within one input section the deletions between two points are exactly
//!   the planned ones, so a distance there can only shrink. This includes
//!   `R_RISCV_ALIGN`/`R_LARCH_ALIGN`: the padding kept is decided from the
//!   instruction's unrelaxed address minus the bytes deleted before it in
//!   the section, and the section starts on a multiple of its own alignment
//!   in both layouts, which the assembler raised to at least every
//!   alignment requested inside it — so the padding aligns the instruction
//!   in the final layout too. (The relocation writer checks it.)
//! * Every section starts at the next multiple of its alignment after the
//!   previous one ends, and each segment on a page boundary or at a fixed
//!   skew past the previous one. When everything before a point moves down
//!   by `s` bytes, a later boundary of alignment `A` moves down by `s`
//!   rounded down to a multiple of `A` — possibly less than `s`, never more
//!   than the bytes deleted before it. So between two points the drift is
//!   less than the largest alignment of a boundary between them: the
//!   largest section alignment inside one segment, and the page size across
//!   segments. A distance measured with that much held back stays in reach.
//! * Thread-pointer offsets never move (the TLS template holds no code and
//!   starts aligned to its whole alignment), and neither do addresses in a
//!   data section relative to its start.
//!
//! None of this holds where something does not follow the code down: an
//! absolute symbol, or a section a script or an address option pins. Those
//! targets get no margin at all and stay unrelaxed. Linker-defined symbols
//! are resolved after the plan and the planners leave them alone too. Inside
//! the output section being relaxed a script may still align the location
//! counter to more than any input section asks (`. = ALIGN(8);` is common in
//! firmware scripts), so there a pinned link holds back `PINNED_SLACK`,
//! which covers any alignment up to a page — the writer refuses the rare
//! script that moves code by more.
//!
//! Deletions are multiples of the smallest instruction (2 bytes on RISC-V,
//! 4 on LoongArch), and so, by the rounding above, is every drift: whether a
//! distance is suitably aligned does not change either.

use bald_elf_types::{SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_types::Layout;

const NONE: u32 = u32::MAX;

/// What a pinned link holds back within one output section (see the module
/// comment): a page, a thousandth of a `jal`'s reach.
const PINNED_SLACK: u64 = 4096;

/// Distance margins for one unrelaxed layout (see the module comment).
pub struct Drift {
    /// Allocated, non-empty output sections in address order:
    /// (start, end, output section). `.tbss` occupies no address space.
    spans: Vec<(u64, u64, u32)>,
    /// Each output section's segment, `NONE` outside every segment.
    segment: Vec<u32>,
    /// Largest section alignment within each segment.
    segment_align: Vec<u64>,
    /// Largest drift across segments: the page size or any alignment.
    across: u64,
    /// A script or an address option fixes where some sections go.
    pinned: bool,
    before: Vec<u64>,
}

impl Drift {
    /// The margins for relaxation planned on `layout`.
    pub fn of(layout: &Layout<'_>, pinned: bool) -> Self {
        Self::new(
            &layout.sections.outsecs,
            &layout.sections.order,
            &layout.image.segments,
            layout.image.page,
            pinned,
        )
    }

    fn new(
        outsecs: &[OutputSection],
        order: &[OutputSectionId],
        segments: &[Segment],
        page: u64,
        pinned: bool,
    ) -> Self {
        let mut segment = vec![NONE; outsecs.len()];
        let mut segment_align = Vec::with_capacity(segments.len());
        for (index, seg) in segments.iter().enumerate() {
            let mut align = 1;
            for id in order.get(seg.first..=seg.last).unwrap_or_default() {
                segment[id.index()] = index as u32;
                align = align.max(outsecs[*id].align);
            }
            segment_align.push(align);
        }
        let mut spans: Vec<(u64, u64, u32)> = outsecs
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.flags & SHF_ALLOC != 0
                    && s.size != 0
                    && !(s.flags & SHF_TLS != 0 && s.is_nobits())
            })
            .map(|(i, s)| (s.addr, s.addr + s.size, i as u32))
            .collect();
        spans.sort_unstable();
        let across = outsecs
            .iter()
            .filter(|s| s.flags & SHF_ALLOC != 0)
            .map(|s| s.align)
            .fold(page.max(1), u64::max);
        let mut before = vec![0; outsecs.len()];
        let mut code = 0u64;
        for &id in order {
            before[id.index()] = code;
            let section = &outsecs[id];
            if section.flags & bald_elf_types::SHF_EXECINSTR != 0 {
                code = code.saturating_add(section.size);
            }
        }
        Self {
            spans,
            segment,
            segment_align,
            across,
            pinned,
            before,
        }
    }

    /// A fixed target stays put: only deletion before the call can change its distance.
    pub fn fixed_margin(&self, outsecs: &[OutputSection], from: usize, place: u64) -> u64 {
        self.before[from].saturating_add(place.saturating_sub(outsecs[from].addr))
    }

    /// The output section holding `addr`, if any.
    fn section_of(&self, addr: u64) -> Option<usize> {
        let i = self.spans.partition_point(|&(start, _, _)| start <= addr);
        let &(_, end, section) = self.spans.get(i.checked_sub(1)?)?;
        (addr < end).then_some(section as usize)
    }

    /// The segment output section `section` belongs to.
    pub fn segment_of(&self, section: usize) -> Option<u32> {
        self.segment.get(section).copied().filter(|&s| s != NONE)
    }

    /// The largest section alignment in `segment`.
    pub fn segment_align(&self, segment: u32) -> u64 {
        self.segment_align[segment as usize]
    }

    pub fn pinned(&self) -> bool {
        self.pinned
    }

    /// How much a distance measured now, from a place in output section
    /// `from` (a code section being relaxed) to the address `to`, can grow
    /// by the time the plan is applied; `None` when it is unbounded.
    #[inline]
    pub fn margin(&self, outsecs: &[OutputSection], from: usize, to: u64) -> Option<u64> {
        let own = &outsecs[from];
        if to >= own.addr && to < own.addr + own.size {
            let slack = if self.pinned { PINNED_SLACK } else { 1 };
            return Some(own.align.max(slack) - 1);
        }
        if self.pinned {
            return None;
        }
        let target = self.section_of(to)?;
        match (self.segment_of(from), self.segment_of(target)) {
            (Some(a), Some(b)) if a == b => Some(self.segment_align(a) - 1),
            (Some(_), Some(_)) => Some(self.across - 1),
            _ => None,
        }
    }
}

/// Whether `d`, and every distance it may drift to within `margin`, lies
/// in `lo..hi`.
#[inline]
pub fn reaches(d: i64, margin: u64, lo: i64, hi: i64) -> bool {
    let m = margin as i64;
    d.checked_sub(m).is_some_and(|low| low >= lo) && d.checked_add(m).is_some_and(|high| high < hi)
}

/// True address constants, including scripts whose numeric value is invariant.
pub fn fixed_target(
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    file: usize,
    sym: usize,
) -> bool {
    use bald_resolve_types::Definition;
    if sym == 0 {
        return true;
    }
    let obj = files[file];
    let Some(index) = sym.checked_sub(obj.first_global) else {
        return obj.symbols.get(sym).is_some_and(|s| s.is_abs());
    };
    let global = resolution.file_globals[file][index];
    match resolution.globals[global.index()].def {
        Definition::Absolute { .. } => true,
        Definition::Section(r) => files[r.file.index()].symbols[r.sym.index()].is_abs(),
        Definition::LinkerDefined => resolution.fixed_assigned.binary_search(&global).is_ok(),
        Definition::Common { .. }
        | Definition::Dynamic { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::DiscardedCommon { .. } => false,
    }
}

/// Whether the symbol's TLS offset fits a signed 12-bit TP-relative access.
#[inline]
pub fn tp_reachable(
    values: &[bald_input_types::SymbolValue],
    flags: &[u8],
    tp_addr: u64,
    sym: u32,
    addend: i64,
) -> bool {
    let i = sym as usize;
    let Some(value) = values.get(i).and_then(|value| value.get(*flags.get(i)?)) else {
        return false;
    };
    let tprel = (value as i64)
        .wrapping_add(addend)
        .wrapping_sub(tp_addr as i64);
    (-2048..2048).contains(&tprel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_address_domains::FileOffset;
    use bald_address_domains::Lma;

    fn section(name: &str, addr: u64, size: u64, align: u64, flags: u64) -> OutputSection {
        OutputSection {
            mbind_node: 0,
            name: name.as_bytes().into(),
            flags,
            sh_type: bald_elf_types::SHT_PROGBITS,
            align,
            size,
            entsize: 0,
            addr,
            lma: Lma::at_vma(addr),
            offset: FileOffset::new(addr),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::NONE,
            script_command: None,
            script_name_primary: true,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        }
    }

    fn segment(first: usize, last: usize) -> Segment {
        Segment {
            flags: 0,
            first,
            last,
            vaddr: 0,
            paddr: 0,
            offset: 0,
            filesz: 0,
            memsz: 0,
            align: 0,
        }
    }

    #[test]
    fn margins_follow_the_boundaries_between_the_two_places() {
        let x = SHF_ALLOC | bald_elf_types::SHF_EXECINSTR;
        let w = SHF_ALLOC | bald_elf_types::SHF_WRITE;
        let outsecs = vec![
            section(".text", 0x1000, 0x800, 4, x),
            section(".plt", 0x1800, 0x40, 16, x),
            section(".data", 0x3000, 0x100, 8, w),
        ];
        let order: Vec<_> = (0..3).map(OutputSectionId::from_usize_unchecked).collect();
        let segments = [segment(0, 1), segment(2, 2)];
        let drift = Drift::new(&outsecs, &order, &segments, 0x1000, false);
        assert_eq!(drift.margin(&outsecs, 0, 0x1100), Some(3));
        assert_eq!(drift.margin(&outsecs, 0, 0x1810), Some(15));
        assert_eq!(drift.margin(&outsecs, 0, 0x3010), Some(0xfff));
        // Nothing is there: an absolute address does not move with code.
        assert_eq!(drift.margin(&outsecs, 0, 0x2000), None);
        assert_eq!(drift.margin(&outsecs, 0, 0x3100), None);
        let pinned = Drift::new(&outsecs, &order, &segments, 0x1000, true);
        assert_eq!(pinned.margin(&outsecs, 0, 0x1100), Some(PINNED_SLACK - 1));
        assert_eq!(pinned.margin(&outsecs, 0, 0x1810), None);
    }

    #[test]
    fn reach_holds_back_the_margin_on_both_sides() {
        assert!(reaches(-2048, 0, -2048, 2048));
        assert!(!reaches(-2048, 1, -2048, 2048));
        assert!(reaches(2040, 7, -2048, 2048));
        assert!(!reaches(2041, 7, -2048, 2048));
        assert!(!reaches(i64::MAX, 1, i64::MIN, i64::MAX));
    }
}
