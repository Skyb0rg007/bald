//! Mach-O atom splitting and ICF mode types.

use bald_macho::{
    ARM64_RELOC_ADDEND, MH_SUBSECTIONS_VIA_SYMBOLS, N_ALT_ENTRY, N_WEAK_REF, RelocationInfo,
    S_ATTR_PURE_INSTRUCTIONS,
};
use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_input::{MachoObject, MachoSection};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
    /// ld64's deduplication, on at `-O1` and above unless `-no_deduplicate`:
    /// fold identical functions whose addresses no one can observe, the
    /// auto-hidden weak definitions of C++ inline and template code.
    Deduplicate,
}

impl IcfMode {
    /// Whether this mode folds code atoms, and so needs them split.
    pub fn folds_code(self) -> bool {
        matches!(self, Self::All | Self::Deduplicate)
    }
}

/// Folded atom -> the representative whose output bytes it shares.
pub type Folds = FxHashMap<AtomId, AtomId>;

///
/// Code only. Folding data would need proof that nothing depends on two
/// objects having distinct addresses, and the literal sections (`__cstring`
/// and friends) have their own merging rules; neither is this pass's job.
#[doc(hidden)]
pub fn splittable(sec: &MachoSection) -> bool {
    sec.flags & S_ATTR_PURE_INSTRUCTIONS != 0 && can_split(sec)
}

/// Whether a section may be cut into per-symbol atoms.
///
/// Data counts, not just code. Dead-stripping at whole-`__const` granularity
/// keeps every constant any surviving object contributed, and drags the code
/// those constants point at back in with them — which is why the bulk of the
/// size gap against ld64 lived here rather than in `__text`.
///
/// Excluded: literal sections, whose contents are coalesced by value and have
/// no symbols to cut at; `__eh_frame` and `__compact_unwind`, which are
/// records the unwinder walks in order; and zerofill, which has no bytes.
#[doc(hidden)]
pub fn can_split(sec: &MachoSection) -> bool {
    if sec.is_zerofill() || sec.size == 0 || sec.segname == "__LD" {
        return false;
    }
    if matches!(sec.sectname.as_str(), "__compact_unwind" | "__eh_frame") {
        return false;
    }
    // A C string section splits at its NUL boundaries rather than at
    // symbols — it has none — which is what lets identical strings from
    // different objects collapse onto one copy. The fixed-width literal
    // kinds are left alone: they are coalesced by value elsewhere and have
    // no terminator to cut at.
    if matches!(sec.sect_type(), 0x3 | 0x4 | 0x5 | 0xe) {
        return false;
    }
    true
}

/// `*_RELOC_UNSIGNED` — 0 on both arm64 and x86-64. With length 3 this is a
/// plain 8-byte absolute whose field holds the target's in-object address,
/// which is what makes such a relocation re-targetable at an atom.
const UNSIGNED_RELOC: u8 = 0;

/// Piece ranges are disjoint and sorted by start after cut-point deduplication.
/// Keep single-piece lookups simple; large sections need logarithmic lookup
/// for each symbol and relocation instead of repeatedly walking every atom.
#[inline]
fn find_piece(pieces: &[(u64, u64, usize)], offset: u64) -> Option<&(u64, u64, usize)> {
    let piece = if pieces.len() == 1 {
        &pieces[0]
    } else {
        let after = pieces.partition_point(|&(start, _, _)| start <= offset);
        pieces.get(after.checked_sub(1)?)?
    };
    (offset >= piece.0 && offset < piece.1).then_some(piece)
}

/// Populate newly created atoms, retaining relocation order and paired entries.
fn distribute_relocations(
    relocs: Vec<RelocationInfo>,
    pieces: &[(u64, u64, usize)],
    sections: &mut [MachoSection],
) {
    // With few relocations, searching just their targets is cheaper than
    // walking every atom. Otherwise exploit the usual descending order.
    if relocs.len() >= pieces.len()
        && relocs.is_sorted_by(|a, b| a.r_address as u64 >= b.r_address as u64)
    {
        let mut remaining = relocs.as_slice();
        for &(start, end, index) in pieces.iter().rev() {
            let outside = remaining
                .iter()
                .take_while(|r| r.r_address as u64 >= end)
                .count();
            remaining = &remaining[outside..];
            let count = remaining
                .iter()
                .take_while(|r| r.r_address as u64 >= start)
                .count();
            sections[index].relocs = remaining[..count]
                .iter()
                .map(|&r| {
                    let mut r = r;
                    r.r_address -= start as i32;
                    r
                })
                .collect();
            remaining = &remaining[count..];
        }
    } else {
        for mut reloc in relocs {
            if let Some(&(start, _, index)) = find_piece(pieces, reloc.r_address as u64) {
                reloc.r_address -= start as i32;
                sections[index].relocs.push(reloc);
            }
        }
    }
}

/// Cut every code section into one section per symbol-delimited atom.
///
/// Only objects that set `MH_SUBSECTIONS_VIA_SYMBOLS` are touched: without
/// that promise a section's pieces may depend on their relative placement,
/// and splitting would be a miscompile rather than an optimization.
///
/// Runs for dead stripping or full ICF. It changes how sections are laid out
/// (each atom aligns and places on its own), so leaving it off the default
/// path keeps ordinary links byte-for-byte what they were.
pub fn split_atoms(objects: &mut [MachoObject]) {
    // Each object splits independently.
    objects
        .par_iter_mut()
        .for_each(|object| split_object(object, None));
}

/// Cut only around weak functions: each weak definition in a code section
/// becomes its own atom, and everything else stays whole. That is all
/// ld64's coalescing of weak copies and its deduplication need, and
/// splitting a whole link for them doubled the cost of relocating and
/// writing clang.
///
/// With `unexported`, local and hidden functions get atoms too, for
/// deduplication, which folds whatever no other image can see.
pub fn split_weak_functions(objects: &mut [MachoObject], unexported: bool) {
    let mode = if unexported {
        Narrow::Unexported
    } else {
        Narrow::Weak
    };
    objects
        .par_iter_mut()
        .for_each(|object| split_object(object, Some(mode)));
}

/// Which functions a narrow split gives atoms of their own.
#[derive(Clone, Copy)]
enum Narrow {
    Weak,
    Unexported,
}

impl Narrow {
    fn wants(self, obj: &MachoObject, symbol: &bald_macho::Nlist64) -> bool {
        let weak = symbol.is_ext() && symbol.is_weak_def();
        match self {
            Self::Weak => weak,
            Self::Unexported => {
                let exported = symbol.is_ext()
                    && !symbol.is_private_ext()
                    && !(weak && symbol.n_desc & N_WEAK_REF != 0);
                weak || !(exported || (!symbol.is_ext() && obj.sym_name(symbol).starts_with(b"l")))
            }
        }
    }
}

fn split_object(obj: &mut MachoObject, narrow: Option<Narrow>) {
    if obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 {
        return;
    }
    // An object with no weak function has nothing to cut, and need not
    // have its relocations scanned.
    if let Some(narrow) = narrow
        && !(obj.symbols.iter().enumerate()).any(|(index, symbol)| {
            narrow.wants(obj, symbol)
                && symbol.is_defined_sect()
                && obj
                    .sections
                    .get(obj.sym_sect[index].index())
                    .is_some_and(|section| section.flags & S_ATTR_PURE_INSTRUCTIONS != 0)
        })
    {
        return;
    }
    let mut old = std::mem::take(&mut obj.sections);

    // A section-based relocation names its target by SECTION INDEX, and
    // splitting renumbers every section after the first one it cuts. Both
    // fields of a `__compact_unwind` record are of this kind (the
    // function, and the LSDA in `__gcc_except_tab`), so leaving them alone
    // silently repointed unwind data at whatever atom inherited the old
    // number — an exception then reached an LSDA that was really code,
    // and the program aborted instead of catching.
    //
    // Each one is either RESOLVABLE — an 8-byte absolute whose field holds
    // the target address, so the exact atom is knowable — or not, in which
    // case the section it points into is left unsplit so that a plain
    // index remap stays exact.
    // Section eligibility is invariant while collecting cuts. Cache it
    // alongside relocation restrictions instead of checking names and
    // flags again for every symbol in a large section.
    let mut keep_whole: Vec<bool> = old.iter().map(|sec| !can_split(sec)).collect();
    for sec in &old {
        for r in &sec.relocs {
            // ARM64_RELOC_ADDEND is not a relocation of its own: it
            // carries the addend for the next entry, in `r_symbolnum` —
            // the field a section-based relocation uses for its section
            // index. Reading it as one marked `keep_whole[addend - 1]`,
            // so an addend of 1 (which is everywhere) pinned section 0.
            //
            // On a Rust link that is section 0 of libstd: all 322 KB of
            // its `__text`, 1350 symbols, held together as a single atom.
            // Reaching `main` then kept every function in the standard
            // library, which was the whole of the remaining size gap
            // against ld64 — 261 KB on a hello-world-sized program.
            if r.r_type() == ARM64_RELOC_ADDEND {
                continue;
            }
            if r.is_extern() {
                continue;
            }
            let Some(target_section) = InputSectionId::from_macho_ordinal(r.symbolnum()) else {
                continue;
            };
            let ts = target_section.index();
            if ts < old.len() && !(r.r_type() == UNSIGNED_RELOC && r.length() == 3) {
                keep_whole[ts] = true;
            }
        }
    }

    // Cut points per old section: where a symbol starts, or — for C
    // strings, which carry no symbols — after each terminator.
    let mut cuts: Vec<Vec<u64>> = vec![Vec::new(); old.len()];
    if let Some(narrow) = narrow {
        weak_function_cuts(obj, narrow, &old, &keep_whole, &mut cuts);
    }
    for (si, sec) in old.iter().enumerate() {
        if narrow.is_some() || sec.sect_type() != 0x2 || keep_whole[si] {
            continue;
        }
        let bytes = {
            let d = obj.data;
            &d[sec.offset as usize..sec.offset as usize + sec.size as usize]
        };
        let mut at = 0u64;
        for (k, &b) in bytes.iter().enumerate() {
            if b == 0 {
                let next = k as u64 + 1;
                if next < sec.size {
                    cuts[si].push(next);
                }
                at = next;
            }
        }
        let _ = at;
    }
    for (syi, sym) in obj.symbols.iter().enumerate() {
        // An alternate entry lies inside the atom before it. Cutting there
        // lets dead stripping keep a Swift metadata record's address point
        // but drop the words before it, which the runtime reads.
        if narrow.is_some()
            || sym.is_stab()
            || !sym.is_defined_sect()
            || sym.n_desc & N_ALT_ENTRY != 0
        {
            continue;
        }
        let si = obj.sym_sect[syi].index();
        let Some(sec) = old.get(si) else { continue };
        if keep_whole[si] {
            continue;
        }
        // Zero is implicit. Only interior symbols can cause a split;
        // aliases at the section start need no cut-vector allocation.
        if sym.n_value <= sec.addr || sym.n_value >= sec.addr + sec.size {
            continue;
        }
        cuts[si].push(sym.n_value - sec.addr);
    }
    // With no cuts, every section and symbol keeps its original index.
    // Avoid building piece tables, remapping unchanged relocations, and
    // reallocating the section list for these common small objects.
    if cuts.iter().all(Vec::is_empty) {
        obj.sections = old;
        return;
    }
    for c in cuts.iter_mut() {
        c.push(0);
        c.sort_unstable();
        c.dedup();
    }

    // Where each old section's pieces will land, computed before anything
    // moves so the relocations can be remapped while their addresses are
    // still the ones they were written against.
    // per old section: (start, end, new index)
    let mut pieces: Vec<Vec<(u64, u64, usize)>> = vec![Vec::new(); old.len()];
    let mut next = 0usize;
    for (si, sec) in old.iter().enumerate() {
        if keep_whole[si] || cuts[si].len() <= 1 {
            pieces[si].push((0, sec.size, next));
            next += 1;
            continue;
        }
        for (k, &start) in cuts[si].iter().enumerate() {
            let end = cuts[si].get(k + 1).copied().unwrap_or(sec.size);
            if end > start {
                pieces[si].push((start, end, next));
                next += 1;
            }
        }
    }

    // Repoint section-based relocations at the piece they actually mean.
    for si in 0..old.len() {
        // The field is in the section HOLDING the relocation, `si`. Its
        // bytes are borrowed from the object's mapping, not from `old`,
        // so taking the relocations out below does not disturb them.
        // Taken from the object's own mapping rather than through
        // `section_bytes`, whose result borrows the SECTION — which is
        // mutated below. Nothing has rewritten a section this early.
        let data = obj.data;
        let holder = {
            let sec = &old[si];
            if sec.is_zerofill() || sec.size == 0 {
                &[]
            } else {
                &data[sec.offset as usize..sec.offset as usize + sec.size as usize]
            }
        };
        let field_at = |at: usize, w: usize| -> Option<u64> {
            match w {
                8 => bald_binary_read::read_u64_le(holder, at),
                4 => bald_binary_read::read_u32_le(holder, at).map(u64::from),
                _ => None,
            }
        };
        let mut fixed = std::mem::take(&mut old[si].relocs);
        // ARM64_RELOC_ADDEND is not a relocation in its own right: it
        // carries the addend for the NEXT entry, and keeps it in
        // `r_symbolnum` — the same field a section-based relocation uses
        // for its section index. Rewriting it as if it were an index
        // corrupts the addend, so it is tracked and skipped here.
        let mut pend: Option<(usize, u64)> = None;
        for i in 0..fixed.len() {
            let r = fixed[i];
            if r.r_type() == ARM64_RELOC_ADDEND {
                pend = Some((i, r.symbolnum() as u64));
                continue;
            }
            // Consumed whether or not this entry is one we renumber.
            let addend = pend.take();
            if r.is_extern() {
                continue; // a symbol index, which splitting does not move
            }
            let Some(target_section) = InputSectionId::from_macho_ordinal(r.symbolnum()) else {
                continue;
            };
            let ts = target_section.index();
            if ts >= old.len() || pieces[ts].is_empty() {
                continue;
            }
            if pieces[ts].len() == 1 {
                let idx = pieces[ts][0].2;
                fixed[i].r_info =
                    (fixed[i].r_info & !0x00ff_ffff) | ((idx as u32 + 1) & 0x00ff_ffff);
                continue;
            }
            // Where in the target section this points. Two different
            // places keep it. An absolute stores the target ADDRESS in
            // the field. An `adrp`/`add` pair stores neither — the field
            // is instruction encoding, and the offset came in the ADDEND
            // above; reading the field for one of those interprets
            // instruction bits as an address.
            //
            // Hardening: clang names the target of such a pair with an
            // EXTERN relocation in every case observed, and those are
            // skipped above, so this arm is not known to be reachable.
            // It is written the correct way rather than the way that
            // happens not to be exercised.
            let target = match addend {
                Some((_, a)) => a,
                None => field_at(r.r_address as usize, r.field_width())
                    .unwrap_or(old[ts].addr)
                    .saturating_sub(old[ts].addr),
            };
            let &(start, _, idx) = find_piece(&pieces[ts], target)
                .or_else(|| pieces[ts].last())
                .unwrap_or(&pieces[ts][0]);
            fixed[i].r_info = (fixed[i].r_info & !0x00ff_ffff) | ((idx as u32 + 1) & 0x00ff_ffff);
            // The addend was measured from the whole section's base; the
            // relocation now names a piece that starts later.
            if let Some((ai, a)) = addend {
                let rebased = a.saturating_sub(start) as u32;
                fixed[ai].r_info = (fixed[ai].r_info & !0x00ff_ffff) | (rebased & 0x00ff_ffff);
            }
        }
        old[si].relocs = fixed;
    }

    // Rebuild the section list from the piece table.
    let mut new_secs: Vec<MachoSection> = Vec::with_capacity(next);
    for (si, mut sec) in old.into_iter().enumerate() {
        if pieces[si].len() == 1 {
            new_secs.push(sec);
            continue;
        }
        let relocs = std::mem::take(&mut sec.relocs);
        for &(start, end, _) in &pieces[si] {
            // An atom inherits its section's alignment, but no more than
            // its own address can justify: a function the assembler put
            // at +0x24 of a 16-byte-aligned section needs 4, and
            // demanding 16 would move it.
            let addr = sec.addr + start;
            let align = if addr == 0 {
                sec.align_pow2
            } else {
                sec.align_pow2.min(addr.trailing_zeros())
            };
            new_secs.push(MachoSection {
                rewritten: None,
                segname: sec.segname.clone(),
                sectname: sec.sectname.clone(),
                addr,
                size: end - start,
                offset: sec.offset + start as u32,
                align_pow2: align,
                flags: sec.flags,
                relocs: Vec::new(),
            });
        }
        // Route each relocation once, preserving its original order
        // within the destination atom. Paired ADDEND/SUBTRACTOR entries
        // share an address, so they stay together in the same order.
        distribute_relocations(relocs, &pieces[si], &mut new_secs);
    }

    // Repoint every symbol at the atom that now contains it. This
    // updates `sym_sect`, NOT the on-disk n_sect byte, which cannot count
    // past 255 and would wrap on any object with that many atoms.
    for syi in 0..obj.symbols.len() {
        let sym = &obj.symbols[syi];
        if sym.is_stab() || !sym.is_defined_sect() {
            continue;
        }
        let si = obj.sym_sect[syi].index();
        let Some(ps) = pieces.get(si) else { continue };
        if ps.is_empty() {
            continue;
        }
        // The offset is relative to the OLD section, whose base address
        // the first piece still carries.
        let base = new_secs[ps[0].2].addr - ps[0].0;
        let off = sym.n_value.saturating_sub(base);
        let idx = find_piece(ps, off)
            .or_else(|| ps.last())
            .map(|&(_, _, i)| i)
            .unwrap_or(0);
        obj.sym_sect[syi] = InputSectionId::from_usize_unchecked(idx);
    }
    obj.sections = new_secs;
}

/// Cuts around each weak function in a code section: at its start, and at
/// the next symbol, where it ends.
fn weak_function_cuts(
    obj: &MachoObject,
    narrow: Narrow,
    old: &[MachoSection],
    keep_whole: &[bool],
    cuts: &mut [Vec<u64>],
) {
    // Per section: (offset, auto-hidden) for every symbol that starts an atom.
    let mut starts: Vec<Vec<(u64, bool)>> = vec![Vec::new(); old.len()];
    for (syi, sym) in obj.symbols.iter().enumerate() {
        if sym.is_stab() || !sym.is_defined_sect() || sym.n_desc & N_ALT_ENTRY != 0 {
            continue;
        }
        let si = obj.sym_sect[syi].index();
        let Some(sec) = old.get(si) else { continue };
        if keep_whole[si] || sec.flags & S_ATTR_PURE_INSTRUCTIONS == 0 {
            continue;
        }
        if sym.n_value < sec.addr || sym.n_value >= sec.addr + sec.size {
            continue;
        }
        starts[si].push((sym.n_value - sec.addr, narrow.wants(obj, sym)));
    }
    for (si, mut symbols) in starts.into_iter().enumerate() {
        if !symbols.iter().any(|&(_, weak)| weak) {
            continue;
        }
        symbols.sort_unstable();
        // Aliases at one offset: the atom is weak only if every name is.
        symbols.dedup_by(|next, kept| {
            let same = next.0 == kept.0;
            if same {
                kept.1 &= next.1;
            }
            same
        });
        for index in 0..symbols.len() {
            let (offset, weak) = symbols[index];
            let after_weak = index > 0 && symbols[index - 1].1;
            if offset > 0 && (weak || after_weak) {
                cuts[si].push(offset);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::find_piece;

    #[test]
    fn relocation_distribution_preserves_pairs_order_and_range_boundaries() {
        use super::*;
        let pieces = [(0, 8, 2), (8, 16, 0), (20, 24, 1)];
        let ordered: Vec<_> = [-1, 24, 23, 20, 19, 16, 15, 8, 8, 7, 0]
            .into_iter()
            .enumerate()
            .map(|(i, r_address)| RelocationInfo {
                r_address,
                r_info: if i == 7 {
                    (ARM64_RELOC_ADDEND as u32) << 28
                } else {
                    i as u32
                },
            })
            .collect();
        let reversed = ordered.iter().copied().rev().collect();
        let mut shuffled = ordered.clone();
        shuffled.rotate_left(3);
        for relocs in [
            ordered.clone(),
            reversed,
            shuffled,
            vec![ordered[7]],
            vec![],
        ] {
            let mut sections: Vec<_> = (0..3)
                .map(|_| MachoSection {
                    segname: "__TEXT".into(),
                    sectname: "__text".into(),
                    addr: 0,
                    size: 0,
                    offset: 0,
                    align_pow2: 0,
                    flags: 0,
                    relocs: vec![],
                    rewritten: None,
                })
                .collect();
            let expected: Vec<Vec<_>> = pieces
                .iter()
                .map(|&(start, end, _)| {
                    relocs
                        .iter()
                        .filter_map(|r| {
                            let at = r.r_address as u64;
                            (at >= start && at < end).then(|| ((at - start) as i32, r.r_info))
                        })
                        .collect()
                })
                .collect();
            distribute_relocations(relocs, &pieces, &mut sections);
            for (piece, expected) in pieces.iter().zip(expected) {
                let actual: Vec<_> = sections[piece.2]
                    .relocs
                    .iter()
                    .map(|r| (r.r_address, r.r_info))
                    .collect();
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn unsplit_aliases_preserve_relocations_and_allow_later_objects_to_split() {
        use super::*;
        use bald_macho::{
            CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_SECT, Nlist64, RelocationInfo,
        };
        use bald_macho_input::parse_bytes;

        let mut data = [0u8; 48];
        data[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        data[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        data[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
        data[24..28].copy_from_slice(&MH_SUBSECTIONS_VIA_SYMBOLS.to_le_bytes());
        let object = |values: [u64; 2]| {
            let mut obj = parse_bytes("atoms.o".into(), &data).unwrap();
            obj.sections.push(MachoSection {
                segname: "__TEXT".into(),
                sectname: "__text".into(),
                addr: 0,
                size: 16,
                offset: 32,
                align_pow2: 2,
                flags: S_ATTR_PURE_INSTRUCTIONS,
                relocs: vec![RelocationInfo {
                    r_address: 8,
                    r_info: 1 | (3 << 25),
                }],
                rewritten: None,
            });
            obj.symbols = values
                .into_iter()
                .map(|n_value| Nlist64 {
                    n_strx: 0,
                    n_type: N_SECT | N_EXT,
                    n_sect: 1,
                    n_desc: 0,
                    n_value,
                })
                .collect();
            obj.sym_sect = vec![InputSectionId::from_usize_unchecked(0); 2];
            obj
        };
        let mut objects = [object([0, 0]), object([0, 8])];
        split_atoms(&mut objects);

        let unchanged = &objects[0];
        assert_eq!(unchanged.sections.len(), 1);
        assert_eq!(unchanged.sections[0].size, 16);
        assert_eq!(unchanged.sections[0].relocs[0].r_address, 8);
        assert_eq!(unchanged.sections[0].relocs[0].r_info, 1 | (3 << 25));
        assert!(
            unchanged
                .sym_sect
                .iter()
                .all(|section| section.index() == 0)
        );

        let split = &objects[1];
        assert_eq!(split.sections.len(), 2);
        assert_eq!(split.sections[0].size, 8);
        assert_eq!(split.sections[1].size, 8);
        assert_eq!(split.sym_sect[1].index(), 1);
        assert!(split.sections[0].relocs.is_empty());
        assert_eq!(split.sections[1].relocs[0].r_address, 0);
        assert_eq!(split.sections[1].relocs[0].symbolnum(), 1);
    }

    #[test]
    fn piece_boundaries_are_half_open() {
        let pieces = [(0, 4, 40), (4, 12, 9), (12, 16, 2)];
        for (offset, index) in [(0, 40), (3, 40), (4, 9), (11, 9), (12, 2), (15, 2)] {
            assert_eq!(
                find_piece(&pieces, offset).map(|piece| piece.2),
                Some(index)
            );
        }
        assert_eq!(find_piece(&pieces, 16), None);
        assert_eq!(find_piece(&pieces, u64::MAX), None);
    }

    #[test]
    fn missing_ranges_do_not_match_a_neighbor() {
        let pieces = [(4, 8, 7), (12, 16, 3)];
        for offset in [0, 3, 8, 10, 11, 16] {
            assert_eq!(find_piece(&pieces, offset), None);
        }
        assert_eq!(find_piece(&pieces, 4), Some(&pieces[0]));
        assert_eq!(find_piece(&pieces, 15), Some(&pieces[1]));
    }

    #[test]
    fn single_and_empty_piece_tables() {
        assert_eq!(find_piece(&[], 0), None);
        assert_eq!(find_piece(&[(0, 0, 3)], 0), None);
        let pieces = [(4, 8, 3)];
        assert_eq!(find_piece(&pieces, 3), None);
        assert_eq!(find_piece(&pieces, 4), Some(&pieces[0]));
        assert_eq!(find_piece(&pieces, 7), Some(&pieces[0]));
        assert_eq!(find_piece(&pieces, 8), None);
    }
}
