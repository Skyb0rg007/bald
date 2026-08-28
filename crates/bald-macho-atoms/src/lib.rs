//! Mach-O atom splitting and ICF mode types.

use bald_macho::{ARM64_RELOC_ADDEND, MH_SUBSECTIONS_VIA_SYMBOLS, S_ATTR_PURE_INSTRUCTIONS};
use bald_macho_input::{MachoObject, MachoSection};
use rustc_hash::FxHashMap;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ObjectId(u32);

impl ObjectId {
    #[inline]
    pub fn from_usize(index: usize) -> Self {
        Self(u32::try_from(index).expect("too many Mach-O objects"))
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SectionId(u32);

impl SectionId {
    #[inline]
    pub fn from_usize(index: usize) -> Self {
        Self(u32::try_from(index).expect("too many sections in a Mach-O object"))
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SymbolId(u32);

impl SymbolId {
    #[inline]
    pub fn from_usize(index: usize) -> Self {
        Self(u32::try_from(index).expect("too many symbols in a Mach-O object"))
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AtomId {
    object: ObjectId,
    section: SectionId,
}

impl AtomId {
    #[inline]
    pub const fn new(object: ObjectId, section: SectionId) -> Self {
        Self { object, section }
    }

    #[inline]
    pub fn from_indices(object: usize, section: usize) -> Self {
        Self::new(ObjectId::from_usize(object), SectionId::from_usize(section))
    }

    #[inline]
    pub const fn object(self) -> ObjectId {
        self.object
    }

    #[inline]
    pub const fn section(self) -> SectionId {
        self.section
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InputSymbolId {
    object: ObjectId,
    symbol: SymbolId,
}

const _: [(); 4] = [(); std::mem::size_of::<ObjectId>()];
const _: [(); 4] = [(); std::mem::size_of::<SectionId>()];
const _: [(); 4] = [(); std::mem::size_of::<SymbolId>()];
const _: [(); 8] = [(); std::mem::size_of::<AtomId>()];
const _: [(); 8] = [(); std::mem::size_of::<InputSymbolId>()];

impl InputSymbolId {
    #[inline]
    pub const fn new(object: ObjectId, symbol: SymbolId) -> Self {
        Self { object, symbol }
    }

    #[inline]
    pub fn from_indices(object: usize, symbol: usize) -> Self {
        Self::new(ObjectId::from_usize(object), SymbolId::from_usize(symbol))
    }

    #[inline]
    pub const fn object(self) -> ObjectId {
        self.object
    }

    #[inline]
    pub const fn symbol(self) -> SymbolId {
        self.symbol
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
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

/// Cut every code section into one section per symbol-delimited atom.
///
/// Only objects that set `MH_SUBSECTIONS_VIA_SYMBOLS` are touched: without
/// that promise a section's pieces may depend on their relative placement,
/// and splitting would be a miscompile rather than an optimization.
///
/// Runs only under `--icf`. It changes how sections are laid out (each atom
/// aligns and places on its own), so leaving it off the default path keeps
/// ordinary links byte-for-byte what they were.
pub fn split_atoms(objects: &mut [MachoObject]) {
    for obj in objects.iter_mut() {
        if obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 {
            continue;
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
        let mut keep_whole = vec![false; old.len()];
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
                let Some(ts) = (r.symbolnum() as usize).checked_sub(1) else {
                    continue;
                };
                if ts < old.len() && !(r.r_type() == UNSIGNED_RELOC && r.length() == 3) {
                    keep_whole[ts] = true;
                }
            }
        }

        // Cut points per old section: where a symbol starts, or — for C
        // strings, which carry no symbols — after each terminator.
        let mut cuts: Vec<Vec<u64>> = vec![Vec::new(); old.len()];
        for (si, sec) in old.iter().enumerate() {
            if sec.sect_type() != 0x2 || !can_split(sec) || keep_whole[si] {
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
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let si = obj.sym_sect[syi] as usize;
            let Some(sec) = old.get(si) else { continue };
            if !can_split(sec) || keep_whole[si] {
                continue;
            }
            if sym.n_value < sec.addr || sym.n_value >= sec.addr + sec.size {
                continue;
            }
            cuts[si].push(sym.n_value - sec.addr);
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
            if !can_split(sec) || keep_whole[si] || cuts[si].len() <= 1 {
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
                    8 => holder
                        .get(at..at + 8)
                        .map(|f| u64::from_le_bytes(f.try_into().unwrap())),
                    4 => holder
                        .get(at..at + 4)
                        .map(|f| u32::from_le_bytes(f.try_into().unwrap()) as u64),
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
                let Some(ts) = (r.symbolnum() as usize).checked_sub(1) else {
                    continue;
                };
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
                let &(start, _, idx) = pieces[ts]
                    .iter()
                    .find(|&&(s, e, _)| target >= s && target < e)
                    .or_else(|| pieces[ts].last())
                    .unwrap_or(&pieces[ts][0]);
                fixed[i].r_info =
                    (fixed[i].r_info & !0x00ff_ffff) | ((idx as u32 + 1) & 0x00ff_ffff);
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
                    // A relocation belongs to the atom containing its site,
                    // rebased onto it. Paired entries (ARM64_RELOC_ADDEND,
                    // SUBTRACTOR) share an address with their partner, so
                    // they land together without special handling.
                    relocs: relocs
                        .iter()
                        .filter(|r| {
                            let a = r.r_address as u64;
                            a >= start && a < end
                        })
                        .map(|r| {
                            let mut r = *r;
                            r.r_address -= start as i32;
                            r
                        })
                        .collect(),
                });
            }
        }

        // Repoint every symbol at the atom that now contains it. This
        // updates `sym_sect`, NOT the on-disk n_sect byte, which cannot count
        // past 255 and would wrap on any object with that many atoms.
        for syi in 0..obj.symbols.len() {
            let sym = &obj.symbols[syi];
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let si = obj.sym_sect[syi] as usize;
            let Some(ps) = pieces.get(si) else { continue };
            if ps.is_empty() {
                continue;
            }
            // The offset is relative to the OLD section, whose base address
            // the first piece still carries.
            let base = new_secs[ps[0].2].addr - ps[0].0;
            let off = sym.n_value.saturating_sub(base);
            let idx = ps
                .iter()
                .find(|&&(s, e, _)| off >= s && off < e)
                .or_else(|| ps.last())
                .map(|&(_, _, i)| i)
                .unwrap_or(0);
            obj.sym_sect[syi] = idx as u32;
        }
        obj.sections = new_secs;
    }
}
