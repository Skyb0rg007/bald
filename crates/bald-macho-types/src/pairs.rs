//! A section's relocation stream with its pseudo-entries folded in.
//!
//! An `ARM64_RELOC_ADDEND` is no relocation of its own: it carries the
//! explicit addend of the entry after it, in the field a section-based
//! relocation uses for its section. A `*_RELOC_SUBTRACTOR` is the first
//! half of a symbol difference whose second half, the minuend, is the next
//! entry. Input validation guarantees both partners exist and that an
//! ADDEND is never followed by another.

use crate::{ARM64_RELOC_ADDEND, ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR};

/// Where an entry stands in a symbol-difference pair.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pairing {
    /// An ordinary relocation.
    Single,
    /// A SUBTRACTOR entry, with the minuend after it if there is one.
    Subtrahend(Option<RelocationInfo>),
    /// The entry after a SUBTRACTOR.
    Minuend,
}

/// An explicit `ARM64_RELOC_ADDEND`: where it sits and what it carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExplicitAddend {
    pub index: usize,
    pub value: i64,
}

/// One relocation entry, other than an `ARM64_RELOC_ADDEND`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PairedRelocation {
    /// The entry's position in the section's relocation array.
    pub index: usize,
    pub reloc: RelocationInfo,
    /// The `ARM64_RELOC_ADDEND` just before this entry, if any. An explicit
    /// zero addend is `Some`: callers that care tell it from none.
    pub explicit_addend: Option<ExplicitAddend>,
    pub pairing: Pairing,
}

impl PairedRelocation {
    /// The explicit addend, zero when there is none.
    pub fn addend(&self) -> i64 {
        self.explicit_addend.map_or(0, |addend| addend.value)
    }
}

/// Iterate `relocs` in file order, folding each `ARM64_RELOC_ADDEND` into
/// the entry after it and marking SUBTRACTOR pairs.
pub fn paired_relocations(relocs: &[RelocationInfo], cputype: i32) -> PairedRelocations<'_> {
    let arm64 = cputype != CPU_TYPE_X86_64;
    PairedRelocations {
        relocs,
        next: 0,
        arm64,
        subtractor: if arm64 { ARM64_RELOC_SUBTRACTOR } else { X86_64_RELOC_SUBTRACTOR },
        after_subtractor: false,
    }
}

#[derive(Clone, Debug)]
pub struct PairedRelocations<'a> {
    relocs: &'a [RelocationInfo],
    next: usize,
    arm64: bool,
    subtractor: u8,
    after_subtractor: bool,
}

/// The first entry at or after `from` that is not an ADDEND: the minuend of
/// the SUBTRACTOR just before `from`. Kept out of line, and off the
/// iterator's address, so that every caller's loop keeps its cursor in
/// registers: pairs are rare.
#[inline(never)]
fn minuend(relocs: &[RelocationInfo], from: usize, arm64: bool) -> Option<RelocationInfo> {
    relocs.get(from..)?.iter().copied().find(|reloc| !(arm64 && reloc.r_type() == ARM64_RELOC_ADDEND))
}

impl Iterator for PairedRelocations<'_> {
    type Item = PairedRelocation;

    #[inline]
    fn next(&mut self) -> Option<PairedRelocation> {
        let mut explicit_addend = None;
        let (index, reloc) = loop {
            let index = self.next;
            let reloc = *self.relocs.get(index)?;
            self.next = index + 1;
            if self.arm64 && reloc.r_type() == ARM64_RELOC_ADDEND {
                explicit_addend = Some(ExplicitAddend { index, value: reloc.arm64_addend() });
                continue;
            }
            break (index, reloc);
        };
        let pairing = if std::mem::take(&mut self.after_subtractor) {
            Pairing::Minuend
        } else if reloc.r_type() == self.subtractor {
            self.after_subtractor = true;
            Pairing::Subtrahend(minuend(self.relocs, self.next, self.arm64))
        } else {
            Pairing::Single
        };
        Some(PairedRelocation { index, reloc, explicit_addend, pairing })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ARM64_RELOC_BRANCH26, ARM64_RELOC_UNSIGNED, CPU_TYPE_ARM64};

    fn reloc(kind: u8, symbolnum: u32) -> RelocationInfo {
        RelocationInfo { r_address: 0, r_info: (u32::from(kind) << 28) | (symbolnum & 0x00ff_ffff) }
    }

    #[test]
    fn folds_addends_and_marks_pairs() {
        let relocs = [
            reloc(ARM64_RELOC_ADDEND, 0x00ff_fff0),
            reloc(ARM64_RELOC_BRANCH26, 1),
            reloc(ARM64_RELOC_SUBTRACTOR, 2),
            reloc(ARM64_RELOC_UNSIGNED, 3),
            reloc(ARM64_RELOC_ADDEND, 0),
            reloc(ARM64_RELOC_BRANCH26, 4),
        ];
        let items: Vec<_> = paired_relocations(&relocs, CPU_TYPE_ARM64).collect();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].index, 1);
        assert_eq!(items[0].explicit_addend, Some(ExplicitAddend { index: 0, value: -16 }));
        assert_eq!(items[0].pairing, Pairing::Single);
        assert_eq!(items[1].pairing, Pairing::Subtrahend(Some(relocs[3])));
        assert_eq!(items[1].explicit_addend, None);
        assert_eq!(items[2].pairing, Pairing::Minuend);
        assert_eq!(items[3].explicit_addend, Some(ExplicitAddend { index: 4, value: 0 }));
        assert_eq!(items[3].addend(), 0);
    }

    #[test]
    fn x86_has_no_addend_entries() {
        let relocs = [reloc(X86_64_RELOC_SUBTRACTOR, 1), reloc(0, 2), reloc(ARM64_RELOC_ADDEND, 3)];
        let items: Vec<_> = paired_relocations(&relocs, CPU_TYPE_X86_64).collect();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].pairing, Pairing::Subtrahend(Some(relocs[1])));
        assert_eq!(items[1].pairing, Pairing::Minuend);
        assert_eq!(items[2].pairing, Pairing::Single);
    }

    #[test]
    fn dangling_subtractor_has_no_minuend() {
        let relocs = [reloc(ARM64_RELOC_SUBTRACTOR, 1)];
        let items: Vec<_> = paired_relocations(&relocs, CPU_TYPE_ARM64).collect();
        assert_eq!(items[0].pairing, Pairing::Subtrahend(None));
    }
}
