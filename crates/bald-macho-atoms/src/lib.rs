use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::pairs::paired_relocations;
use bald_macho_types::{
    CPU_TYPE_X86_64, MH_SUBSECTIONS_VIA_SYMBOLS, N_ALT_ENTRY, N_WEAK_REF, RelocationInfo, S_4BYTE_LITERALS,
    S_8BYTE_LITERALS, S_16BYTE_LITERALS, S_ATTR_PURE_INSTRUCTIONS, S_LITERAL_POINTERS, X86_64_RELOC_BRANCH,
    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
    /// ld64's deduplication, on unless `-O0` or `-no_deduplicate`:
    /// fold identical functions no other image can see: local and hidden
    /// ones, and the auto-hidden weak definitions of C++ inline and
    /// template code.
    Deduplicate,
}

impl IcfMode {
    /// Whether this mode folds code atoms, and so needs them split.
    pub fn folds_code(self) -> bool {
        self != Self::None
    }
}

/// Folded atom -> the representative whose output bytes it shares.
pub type Folds = FxHashMap<AtomId, AtomId>;

/// Whether a section may be cut into atoms for identical-code folding.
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
/// those constants point at back in with them.
///
/// Literal boundaries come from their type, rather than their symbols.
/// Unwind records and literal pointer tables remain indivisible here.
#[doc(hidden)]
fn can_split(sec: &MachoSection) -> bool {
    if sec.size == 0 || sec.in_segment(bald_macho_types::Segment::Ld) {
        return false;
    }
    if sec.is_section(bald_macho_types::SectionKind::CompactUnwind)
        || sec.is_section(bald_macho_types::SectionKind::EhFrame)
    {
        return false;
    }
    if sec.sect_type() == S_LITERAL_POINTERS {
        return false;
    }
    true
}

/// `*_RELOC_UNSIGNED` — 0 on both arm64 and x86-64. With length 3 this is a
/// plain 8-byte absolute whose field holds the target's in-object address,
/// which is what makes such a relocation re-targetable at an atom.
const UNSIGNED_RELOC: u8 = 0;

/// A section-based x86 displacement stores its target in the input object's
/// address space. The field stays unchanged when we give that target an atom.
fn x86_pcrel_target(cputype: i32, data: &[u8], source: &MachoSection, relocation: RelocationInfo) -> Option<u64> {
    if cputype != CPU_TYPE_X86_64 || !relocation.pcrel() || relocation.length() != 2 {
        return None;
    }
    let extra = match relocation.r_type() {
        X86_64_RELOC_SIGNED | X86_64_RELOC_BRANCH => 0,
        X86_64_RELOC_SIGNED_1 => 1,
        X86_64_RELOC_SIGNED_2 => 2,
        X86_64_RELOC_SIGNED_4 => 4,
        _ => return None,
    };
    let at = usize::try_from(relocation.r_address).ok()?;
    if at.checked_add(4)? > usize::try_from(source.size).ok()? {
        return None;
    }
    let addend = bald_binary_read::read_i32_le(data, source.offset as usize + at)?;
    u64::try_from(i128::from(source.addr) + at as i128 + 4 + extra + i128::from(addend)).ok()
}

/// Piece ranges are disjoint and sorted by start after cut-point deduplication.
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
fn distribute_relocations(relocs: Vec<RelocationInfo>, pieces: &[(u64, u64, usize)], sections: &mut [MachoSection]) {
    // With few relocations, searching just their targets is cheaper than
    // walking every atom. Otherwise exploit the usual descending order.
    if relocs.len() >= pieces.len() && relocs.is_sorted_by(|a, b| a.r_address as u64 >= b.r_address as u64) {
        let mut remaining = relocs.as_slice();
        for &(start, end, index) in pieces.iter().rev() {
            let outside = remaining.iter().take_while(|r| r.r_address as u64 >= end).count();
            remaining = &remaining[outside..];
            let count = remaining.iter().take_while(|r| r.r_address as u64 >= start).count();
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
/// Runs for dead stripping or full ICF.
pub fn split_atoms(objects: &mut [MachoObject]) {
    objects.par_iter_mut().for_each(|object| split_object(object, None, false, None));
}

/// Full code folding needs code atoms, but can borrow intact exception
/// tables. Avoid their data fragments when no stripping, ordering or patch
/// slots require them; weak table definitions still receive normal atoms.
pub fn split_icf_atoms(objects: &mut [MachoObject]) {
    objects.par_iter_mut().for_each(|object| split_object(object, None, true, None));
}

/// Cut only around weak functions: each weak definition in a code section
/// becomes its own atom, and everything else stays whole. That is all
/// ld64's coalescing of weak copies and its deduplication need.
///
/// With `unexported`, local and hidden functions get atoms too, for
/// deduplication, which folds whatever no other image can see.
pub fn split_weak_functions(objects: &mut [MachoObject], unexported: bool, literals: bool) {
    let mode = Narrow { unexported, literals };
    objects.par_iter_mut().for_each(|object| split_object(object, Some(mode), false, None));
}

/// `split_weak_functions` with every C string, for a link that neither
/// strips nor orders atoms nor patches them in place later. Only a C
/// string that occurs twice can fold, so only those get atoms of their own:
/// a run of unique strings stays one atom, placed byte for byte as its
/// strings would be. Splitting every string made each later pass walk
/// tens of thousands more sections.
///
/// Returns, per object, the C string atoms holding a string that occurs
/// twice: no other atom can have the same bytes as one of the rest.
pub fn split_weak_functions_and_shared_strings(objects: &mut [MachoObject], unexported: bool) -> Vec<Vec<u32>> {
    let mode = Narrow { unexported, literals: true };
    let shared = shared_strings(objects);
    (objects.par_iter_mut().zip(&shared))
        .map(|(object, shared)| {
            split_object(object, Some(mode), false, Some(shared));
            may_fold(object, shared)
        })
        .collect()
}

/// The atoms of `object` that hold the start of a string `shared` marks.
/// An original section's atoms are adjacent and cover it in order.
fn may_fold(object: &MachoObject, shared: &[Vec<bool>]) -> Vec<u32> {
    let mut atoms = Vec::new();
    let mut first = 0;
    for pieces in object.sections.chunk_by(|a, b| a.input_section == b.input_section) {
        let index = first;
        first += pieces.len();
        let Some(flags) = shared.get(pieces[0].input_section.index()).filter(|flags| flags.contains(&true)) else {
            continue;
        };
        let size: u64 = pieces.iter().map(|piece| piece.size).sum();
        let bytes = &object.data[pieces[0].offset as usize..][..size as usize];
        let mut starts =
            (string_ranges(bytes).zip(flags)).filter(|(_, shared)| **shared).map(|((start, _), _)| start as u64);
        let mut next = starts.next();
        for (offset, piece) in pieces.iter().enumerate() {
            let end = piece.alignment_offset - pieces[0].alignment_offset + piece.size;
            if next.is_some_and(|start| start < end) {
                atoms.push((index + offset) as u32);
                while next.is_some_and(|start| start < end) {
                    next = starts.next();
                }
            }
        }
    }
    atoms
}

/// Per object and section, for each C string of a byte-aligned C string
/// section, whether another string in the link may have the same bytes.
/// Strings are compared by hash: a collision only costs an extra cut.
fn shared_strings(objects: &[MachoObject]) -> Vec<Vec<Vec<bool>>> {
    use std::hash::Hasher;
    let hash = |bytes: &[u8]| {
        let mut hasher = rustc_hash::FxHasher::default();
        hasher.write(bytes);
        hasher.finish()
    };
    let hashes: Vec<Vec<Vec<u64>>> = (objects.par_iter())
        .map(|object| {
            (object.sections.iter())
                .map(|section| {
                    if section.sect_type() != 0x2 || section.size == 0 {
                        return Vec::new();
                    }
                    let bytes = &object.data[section.offset as usize..][..section.size as usize];
                    string_ranges(bytes).map(|(start, end)| hash(&bytes[start..end])).collect()
                })
                .collect()
        })
        .collect();
    let mut sorted: Vec<u64> = hashes.iter().flatten().flatten().copied().collect();
    sorted.par_sort_unstable();
    let twice = |hash: u64| {
        let at = sorted.partition_point(|&other| other < hash);
        sorted.get(at + 1) == Some(&hash)
    };
    // Every C string counts, but only a byte-aligned section keeps runs.
    (objects.par_iter().zip(&hashes))
        .map(|(object, sections)| {
            (object.sections.iter().zip(sections))
                .map(|(_, strings)| strings.iter().map(|&hash| twice(hash)).collect())
                .collect()
        })
        .collect()
}

/// Whether a section's unique C strings may stay together in one atom.
fn runs_of_strings(section: &MachoSection) -> bool {
    section.sect_type() == 0x2 && section.size != 0 && section.align_pow2 == 0
}

/// Each C string's range: up to and including its terminator. A section
/// whose last byte is not a terminator ends with a string without one.
fn string_ranges(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let interior = &bytes[..bytes.len().saturating_sub(1)];
    let ends = memchr::memchr_iter(0, interior).map(|index| index + 1).chain(std::iter::once(bytes.len()));
    ends.scan(0, |start, end| {
        let range = (*start, end);
        *start = end;
        Some(range)
    })
}

/// Which functions a narrow split gives atoms of their own.
#[derive(Clone, Copy)]
struct Narrow {
    unexported: bool,
    literals: bool,
}

impl Narrow {
    fn wants(self, obj: &MachoObject, symbol: &bald_macho_types::Nlist64) -> bool {
        let weak = symbol.is_ext() && symbol.is_weak_def();
        match self.unexported {
            false => weak,
            true => {
                let exported =
                    symbol.is_ext() && !symbol.is_private_ext() && !(weak && symbol.n_desc & N_WEAK_REF != 0);
                weak || !(exported || (!symbol.is_ext() && obj.sym_name(symbol).starts_with(b"l")))
            }
        }
    }
}

fn split_object(obj: &mut MachoObject, narrow: Option<Narrow>, keep_lsda: bool, shared: Option<&[Vec<bool>]>) {
    let subsections = obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS != 0;
    // ld64 allocates large zero-fill symbols individually even without
    // subsections_via_symbols, so small data stays within RIP-relative reach.
    let large_bss = obj.sections.iter().any(|section| section.is_zerofill() && section.size > i32::MAX as u64);
    let literals = obj
        .sections
        .iter()
        .any(|section| matches!(section.sect_type(), 0x2 | S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS));
    if !subsections && !large_bss && !literals {
        return;
    }
    // An object with no weak function has nothing to cut, and need not
    // have its relocations scanned.
    if let Some(narrow) = narrow
        && !large_bss
        && !(narrow.literals
            && obj.sections.iter().any(|section| section.sect_type() == 0x2 || section.sectname == "__cfstring"))
        && !(obj.symbols.iter().enumerate()).any(|(index, symbol)| {
            narrow.wants(obj, symbol)
                && symbol.is_defined_sect()
                && obj.sections.get(obj.sym_sect[index].index()).is_some_and(can_split)
        })
    {
        return;
    }
    let mut old = std::mem::take(&mut obj.sections);

    // A section-based relocation names its target by SECTION INDEX, and
    // splitting renumbers every section after the first one it cuts (both
    // fields of a `__compact_unwind` record are of this kind). Each one is
    // either RESOLVABLE — an 8-byte absolute whose field holds the target
    // address, so the exact atom is knowable — or not, in which case the
    // section it points into is left unsplit so that a plain index remap
    // stays exact.
    let mut keep_whole: Vec<bool> = old
        .iter()
        .map(|sec| {
            !can_split(sec)
                || (!subsections
                    && !(sec.is_zerofill() && sec.size > i32::MAX as u64)
                    && !matches!(sec.sect_type(), 0x2 | S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS))
                || (keep_lsda && sec.in_segment(bald_macho_types::Segment::Text) && sec.sectname == "__gcc_except_tab")
                // A malformed field crossing a descriptor boundary is valid
                // at section scope. Keep that scope when atomizing TLV data.
                || (sec.sect_type() == bald_macho_types::S_THREAD_LOCAL_VARIABLES
                    && sec.relocs.iter().any(|r| {
                        r.r_address as usize % 24 + r.field_width() > 24
                    }))
        })
        .collect();
    if keep_lsda {
        for (index, symbol) in obj.symbols.iter().enumerate() {
            if symbol.is_defined_sect() && symbol.is_weak_def() {
                let section = obj.sym_sect[index].index();
                if old[section].sectname == "__gcc_except_tab" {
                    keep_whole[section] = !can_split(&old[section]);
                }
            }
        }
    }

    // Cut points per old section: where a symbol starts, or, for C strings,
    // after each terminator. Interior string symbols do not create cuts.
    let mut cuts: Vec<Vec<u64>> = vec![Vec::new(); old.len()];
    if let Some(narrow) = narrow {
        weak_function_cuts(obj, narrow, &old, &keep_whole, &mut cuts);
    }
    for (si, sec) in old.iter().enumerate() {
        if !keep_whole[si]
            && narrow.is_none()
            && matches!(sec.sect_type(), S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS)
        {
            let width = match sec.sect_type() {
                S_4BYTE_LITERALS => 4,
                S_8BYTE_LITERALS => 8,
                _ => 16,
            };
            if sec.size.is_multiple_of(width) {
                cuts[si].extend((width..sec.size).step_by(width as usize));
            }
            continue;
        }
        if sec.sectname == "__cfstring" && !keep_whole[si] && narrow.is_none_or(|n| n.literals) {
            cuts[si].extend((32..sec.size).step_by(32));
            continue;
        }
        if narrow.is_some_and(|mode| !mode.literals) || sec.sect_type() != 0x2 || keep_whole[si] {
            continue;
        }
        let bytes = &obj.data[sec.offset as usize..sec.offset as usize + sec.size as usize];
        if let Some(shared) = shared.and_then(|shared| shared.get(si)).filter(|_| runs_of_strings(sec)) {
            // Around each string that may fold; the section's ends need no cut.
            for ((start, end), _) in string_ranges(bytes).zip(shared).filter(|(_, shared)| **shared) {
                cuts[si]
                    .extend([start, end].into_iter().filter(|&at| at != 0 && at != bytes.len()).map(|at| at as u64));
            }
            continue;
        }
        // The last terminator ends the section and needs no cut.
        let interior = &bytes[..bytes.len().saturating_sub(1)];
        cuts[si].extend(memchr::memchr_iter(0, interior).map(|index| index as u64 + 1));
    }
    // Narrow function cuts are already in place. Only these links can
    // make additional cuts from symbol addresses.
    let symbols: &[bald_macho_types::Nlist64] = if narrow.is_none() || large_bss { &obj.symbols } else { &[] };
    for (syi, sym) in symbols.iter().enumerate() {
        // An alternate entry lies inside the atom before it. Cutting there
        // lets dead stripping keep a Swift metadata record's address point
        // but drop the words before it, which the runtime reads.
        if sym.is_stab() || !sym.is_defined_sect() || sym.n_desc & N_ALT_ENTRY != 0 {
            continue;
        }
        let si = obj.sym_sect[syi].index();
        let Some(sec) = old.get(si) else { continue };
        if narrow.is_some() && !(sec.is_zerofill() && large_bss) {
            continue;
        }
        // C strings are indivisible NUL-terminated fragments. A symbol may
        // name an interior byte; cutting there would let folding or GC detach
        // the suffix from the string whose address the program uses.
        if keep_whole[si]
            || matches!(sec.sect_type(), 0x2 | S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS)
            || sec.sectname == "__cfstring"
        {
            continue;
        }
        // Zero is implicit. Only interior symbols can cause a split;
        // aliases at the section start need no cut-vector allocation.
        if sym.n_value <= sec.addr || sym.n_value > sec.addr + sec.size {
            continue;
        }
        cuts[si].push(sym.n_value - sec.addr);
    }
    // With no cuts, every section and symbol keeps its original index.
    if cuts.iter().all(Vec::is_empty) {
        obj.sections = old;
        return;
    }
    // Only proposed cuts need a proof that local relocations can be retargeted.
    // ADDEND entries carry a value, not a section index.
    let arm64 = obj.cputype != CPU_TYPE_X86_64;
    for section in &old {
        for &relocation in &section.relocs {
            if relocation.is_extern() || arm64 && relocation.r_type() == bald_macho_types::ARM64_RELOC_ADDEND {
                continue;
            }
            let Some(index) = InputSectionId::from_macho_ordinal(relocation.symbolnum()) else { continue };
            if let Some(cuts) = cuts.get_mut(index.index())
                && !cuts.is_empty()
                && !(relocation.r_type() == UNSIGNED_RELOC && relocation.length() == 3)
                && x86_pcrel_target(obj.cputype, obj.data, section, relocation).is_none()
            {
                cuts.clear();
            }
        }
    }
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
            if end >= start {
                pieces[si].push((start, end, next));
                next += 1;
            }
        }
    }

    // Repoint section-based relocations at the piece they actually mean.
    for si in 0..old.len() {
        // The field is in the section HOLDING the relocation, `si`, read
        // from the object's mapping: `section_bytes` would borrow the
        // section, which is mutated below, and nothing has rewritten a
        // section this early.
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
        let mut edits = Vec::new();
        for paired in paired_relocations(&fixed, obj.cputype) {
            let (i, r, addend) = (paired.index, paired.reloc, paired.explicit_addend);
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
                edits.push((i, idx as u32 + 1));
                continue;
            }
            // Where in the target section this points. Two different
            // places keep it. An absolute stores the target ADDRESS in
            // the field. An `adrp`/`add` pair stores neither — the field
            // is instruction encoding, and the offset came in the ADDEND
            // above; reading the field for one of those interprets
            // instruction bits as an address.
            // (clang names the target of such a pair with an EXTERN
            // relocation in every case observed, so this arm is defensive.)
            let target = if let Some(target) = x86_pcrel_target(obj.cputype, data, &old[si], r) {
                target.saturating_sub(old[ts].addr)
            } else {
                match addend {
                    // A negative addend points before the section: its first piece.
                    Some(addend) => u64::try_from(addend.value).unwrap_or(0),
                    None => field_at(r.r_address as usize, r.field_width())
                        .unwrap_or(old[ts].addr)
                        .saturating_sub(old[ts].addr),
                }
            };
            let &(start, _, idx) =
                find_piece(&pieces[ts], target).or_else(|| pieces[ts].last()).unwrap_or(&pieces[ts][0]);
            edits.push((i, idx as u32 + 1));
            // The addend was measured from the whole section's base; the
            // relocation now names a piece that starts later.
            if let Some(addend) = addend {
                // Stored back as the signed 24-bit field it came from.
                let rebased = (addend.value - start as i64) as u32 & 0x00ff_ffff;
                edits.push((addend.index, rebased));
            }
        }
        for (i, symbolnum) in edits {
            fixed[i].r_info = with_symbolnum(fixed[i].r_info, symbolnum);
        }
        old[si].relocs = fixed;
    }

    let mut new_secs: Vec<MachoSection> = Vec::with_capacity(next);
    for (si, mut sec) in old.into_iter().enumerate() {
        if pieces[si].len() == 1 {
            new_secs.push(sec);
            continue;
        }
        let relocs = std::mem::take(&mut sec.relocs);
        for &(start, end, _) in &pieces[si] {
            // Data atoms preserve their section's alignment and address
            // modulus. Functions and strings infer their own alignment.
            let addr = sec.addr + start;
            let align = if addr == 0 || (sec.sect_type() != 0x2 && sec.flags & S_ATTR_PURE_INSTRUCTIONS == 0) {
                sec.align_pow2
            } else {
                sec.align_pow2.min(addr.trailing_zeros())
            };
            new_secs.push(MachoSection {
                rewritten: None,
                segname: sec.segname,
                sectname: sec.sectname,
                addr,
                size: end - start,
                offset: if sec.is_zerofill() { 0 } else { sec.offset + start as u32 },
                align_pow2: align,
                flags: sec.flags,
                alignment_offset: sec.alignment_offset + start,
                input_section: sec.input_section,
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
        let idx = find_piece(ps, off).or_else(|| ps.last()).map(|&(_, _, i)| i).unwrap_or(0);
        obj.sym_sect[syi] = InputSectionId::from_usize_unchecked(idx);
    }
    obj.sections = new_secs;
}

/// `r_info` with its 24-bit `r_symbolnum` field replaced by `value`.
fn with_symbolnum(r_info: u32, value: u32) -> u32 {
    (r_info & !0x00ff_ffff) | (value & 0x00ff_ffff)
}

/// Cuts around weak definitions: at their start and at the next atom.
fn weak_function_cuts(
    obj: &MachoObject,
    narrow: Narrow,
    old: &[MachoSection],
    keep_whole: &[bool],
    cuts: &mut [Vec<u64>],
) {
    // Per section: (offset, auto-hidden) for every symbol that starts an atom.
    let mut starts: Vec<Vec<(u64, bool, bool)>> = vec![Vec::new(); old.len()];
    for (syi, sym) in obj.symbols.iter().enumerate() {
        if sym.is_stab() || !sym.is_defined_sect() || sym.n_desc & N_ALT_ENTRY != 0 {
            continue;
        }
        let si = obj.sym_sect[syi].index();
        let Some(sec) = old.get(si) else { continue };
        if keep_whole[si] {
            continue;
        }
        if sym.n_value < sec.addr || sym.n_value > sec.addr + sec.size {
            continue;
        }
        // Local code labels can sit inside a function. In data, they also
        // name standalone constants after a weak definition.
        if sec.is_code() && !sym.is_ext() && obj.sym_name(sym).starts_with(b"l") {
            continue;
        }
        starts[si].push((sym.n_value - sec.addr, narrow.wants(obj, sym), sym.is_ext()));
    }
    for (si, mut symbols) in starts.into_iter().enumerate() {
        if !symbols.iter().any(|&(_, weak, _)| weak) {
            continue;
        }
        symbols.sort_unstable();
        // Local aliases do not override the weakness of the external owner.
        symbols.dedup_by(|next, kept| {
            let same = next.0 == kept.0;
            if same && (next.2 || !kept.2) {
                kept.1 = if kept.2 == next.2 { kept.1 && next.1 } else { next.1 };
                kept.2 |= next.2;
            }
            same
        });
        for index in 0..symbols.len() {
            let (offset, weak, _) = symbols[index];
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
    use bald_binary_read::endian::{ByteOrder, Le};

    #[test]
    fn relocation_distribution_preserves_pairs_order_and_range_boundaries() {
        use super::*;
        use bald_macho_types::ARM64_RELOC_ADDEND;
        let pieces = [(0, 8, 2), (8, 16, 0), (20, 24, 1)];
        let ordered: Vec<_> = [-1, 24, 23, 20, 19, 16, 15, 8, 8, 7, 0]
            .into_iter()
            .enumerate()
            .map(|(i, r_address)| RelocationInfo {
                r_address,
                r_info: if i == 7 { (ARM64_RELOC_ADDEND as u32) << 28 } else { i as u32 },
            })
            .collect();
        let reversed = ordered.iter().copied().rev().collect();
        let mut shuffled = ordered.clone();
        shuffled.rotate_left(3);
        for relocs in [ordered.clone(), reversed, shuffled, vec![ordered[7]], vec![]] {
            let mut sections: Vec<_> = (0..3)
                .map(|_| MachoSection {
                    segname: bald_macho_section_name::SectionName::literal("__TEXT"),
                    sectname: bald_macho_section_name::SectionName::literal("__text"),
                    addr: 0,
                    size: 0,
                    offset: 0,
                    align_pow2: 0,
                    flags: 0,
                    alignment_offset: 0,
                    input_section: InputSectionId::from_u32(0),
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
                let actual: Vec<_> = sections[piece.2].relocs.iter().map(|r| (r.r_address, r.r_info)).collect();
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn unsplit_aliases_preserve_relocations_and_allow_later_objects_to_split() {
        use super::*;
        use bald_macho_input::parse_bytes;
        use bald_macho_types::{CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_SECT, Nlist64, RelocationInfo};

        let mut data = [0u8; 48];
        Le::put_at::<u32>(&mut data, 0, MH_MAGIC_64);
        Le::put_at(&mut data, 4, CPU_TYPE_ARM64);
        Le::put_at::<u32>(&mut data, 12, MH_OBJECT);
        Le::put_at::<u32>(&mut data, 24, MH_SUBSECTIONS_VIA_SYMBOLS);
        let object = |values: [u64; 2]| {
            let mut obj = parse_bytes("atoms.o".into(), &data).unwrap();
            obj.sections.push(MachoSection {
                segname: bald_macho_section_name::SectionName::literal("__TEXT"),
                sectname: bald_macho_section_name::SectionName::literal("__text"),
                addr: 0,
                size: 16,
                offset: 32,
                align_pow2: 2,
                flags: S_ATTR_PURE_INSTRUCTIONS,
                alignment_offset: 0,
                input_section: InputSectionId::from_u32(0),
                relocs: vec![RelocationInfo { r_address: 8, r_info: 1 | (3 << 25) }],
                rewritten: None,
            });
            obj.symbols = values
                .into_iter()
                .map(|n_value| Nlist64 { n_strx: 0, n_type: N_SECT | N_EXT, n_sect: 1, n_desc: 0, n_value })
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
        assert!(unchanged.sym_sect.iter().all(|section| section.index() == 0));

        let split = &objects[1];
        assert_eq!(split.sections.len(), 2);
        assert_eq!(split.sections[0].size, 8);
        assert_eq!(split.sections[1].size, 8);
        assert_eq!(split.sym_sect[1].index(), 1);
        assert!(split.sections[0].relocs.is_empty());
        assert_eq!(split.sections[1].relocs[0].r_address, 0);
        assert_eq!(split.sections[1].relocs[0].symbolnum(), 1);
    }

    /// Only strings another object repeats get atoms of their own; an
    /// aligned section still splits at every string.
    #[test]
    fn unique_c_strings_stay_together_around_shared_ones() {
        use super::*;
        use bald_macho_input::parse_bytes;
        use bald_macho_types::{CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT};

        let object = |data: &'static [u8], strings: &[u8], align_pow2: u32| {
            let mut obj = parse_bytes("strings.o".into(), data).unwrap();
            obj.sections.push(MachoSection {
                segname: bald_macho_section_name::SectionName::literal("__TEXT"),
                sectname: bald_macho_section_name::SectionName::literal("__cstring"),
                addr: 0,
                size: strings.len() as u64,
                offset: 32,
                align_pow2,
                flags: 0x2,
                alignment_offset: 0,
                input_section: InputSectionId::from_u32(0),
                relocs: vec![],
                rewritten: None,
            });
            obj
        };
        let data = |strings: &[u8]| -> &'static [u8] {
            let mut data = vec![0u8; 32];
            Le::put_at::<u32>(&mut data, 0, MH_MAGIC_64);
            Le::put_at(&mut data, 4, CPU_TYPE_ARM64);
            Le::put_at::<u32>(&mut data, 12, MH_OBJECT);
            Le::put_at::<u32>(&mut data, 24, MH_SUBSECTIONS_VIA_SYMBOLS);
            data.extend_from_slice(strings);
            data.leak()
        };
        let sizes = |object: &MachoObject| object.sections.iter().map(|section| section.size).collect::<Vec<_>>();
        let strings: [&[u8]; 4] = [b"aa\0bb\0cc\0dd\0", b"xx\0bb\0yy\0zz\0", b"pp\0qq\0", b"rr\0ss\0"];
        let mut objects = [
            object(data(strings[0]), strings[0], 0),
            object(data(strings[1]), strings[1], 0),
            object(data(strings[2]), strings[2], 0),
            object(data(strings[3]), strings[3], 4),
        ];
        let candidates = split_weak_functions_and_shared_strings(&mut objects, false);
        // Only the atoms holding "bb" may fold; the rest are unique.
        assert_eq!(candidates, [vec![1], vec![1], vec![], vec![]]);
        assert_eq!(sizes(&objects[0]), [3, 3, 6]);
        assert_eq!(sizes(&objects[1]), [3, 3, 6]);
        assert_eq!(sizes(&objects[2]), [6]);
        assert_eq!(sizes(&objects[3]), [3, 3]);
        assert_eq!(objects[0].sections[1].addr, 3);
        assert_eq!(objects[0].sections[2].offset, 32 + 6);
    }

    #[test]
    fn piece_boundaries_are_half_open() {
        let pieces = [(0, 4, 40), (4, 12, 9), (12, 16, 2)];
        for (offset, index) in [(0, 40), (3, 40), (4, 9), (11, 9), (12, 2), (15, 2)] {
            assert_eq!(find_piece(&pieces, offset).map(|piece| piece.2), Some(index));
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
