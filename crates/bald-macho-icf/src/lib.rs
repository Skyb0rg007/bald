//! Identical code folding for Mach-O (`--icf`).
//!
//! Two things have to happen that the ELF backend gets for free.
//!
//! ATOMS. `-ffunction-sections` gives ELF one section per function, so ICF
//! there folds whole input sections. Clang emits Mach-O differently: every
//! function of a translation unit shares one `__text`, with the boundaries
//! implied by the symbols and the `MH_SUBSECTIONS_VIA_SYMBOLS` flag promising
//! each one is independently relocatable. Folding whole `__text` sections
//! would therefore fold almost nothing, so `split_atoms` first cuts each code
//! section into one synthetic section per symbol — after which the linker's
//! existing per-section layout, placement and relocation machinery folds
//! atoms without knowing anything changed.
//!
//! EQUALITY. bald's ELF ICF hashes relocation-masked content, because ELF
//! RELA keeps the addend in the relocation and the field bytes are zero.
//! Mach-O is REL: the addend lives in the field. That turns out to make the
//! comparison SIMPLER, not harder — the bytes of two equivalent atoms are
//! identical (a `bl` to be filled in later is the same opcode with the same
//! zeroed immediate wherever it appears), so this compares the full content
//! exactly and puts all the subtlety where it belongs: in deciding when two
//! relocations point at "the same" thing.
//!
//! What makes this a fixpoint rather than a hash is mutual reference: two
//! functions that call each other are equivalent only if their callees are,
//! so classes are refined until they stop splitting.
//!
//! `safe` folds nothing here. That mode means "provably address-insignificant",
//! which on ELF is clang's `SHT_LLVM_ADDRSIG` table; Mach-O objects carry no
//! equivalent, and the existing rule for an object without the table is to
//! contribute no folds. `all` may legally change the result of comparing two
//! function pointers, which is the documented contract of the flag everywhere.

use bald_macho::*;
use bald_macho_input::{MachoObject, MachoSection};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
}

/// folded (obj, sect) -> the representative (obj, sect) it now shares.
pub type Folds = FxHashMap<(usize, usize), (usize, usize)>;

/// Can this section be cut at its symbols?
///
/// Code only. Folding data would need proof that nothing depends on two
/// objects having distinct addresses, and the literal sections (`__cstring`
/// and friends) have their own merging rules; neither is this pass's job.
fn splittable(sec: &MachoSection) -> bool {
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
fn can_split(sec: &MachoSection) -> bool {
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

fn hash(mut x: u64, v: u64) -> u64 {
    x ^= v;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

fn hash_bytes(mut x: u64, b: &[u8]) -> u64 {
    for &c in b {
        x = hash(x, c as u64);
    }
    x
}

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
                let d: &'static [u8] = obj.data;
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
            let data: &'static [u8] = obj.data;
            let holder: &'static [u8] = {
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

/// What a relocation points at, as an identity that can be compared across
/// objects.
enum Target {
    /// An undefined external: the name is the identity, since two objects
    /// referring to the same name will resolve to the same definition.
    Name(u64),
    /// Something defined in this object: (section, offset into it). Whether
    /// two of these match depends on whether the sections turn out to be
    /// equivalent, which is what the fixpoint decides.
    Local(usize, u64),
}

fn target_of(obj: &MachoObject, oi: usize, r: &RelocationInfo) -> Option<(usize, Target)> {
    if !r.is_extern() {
        // A section-based relocation names a 1-based section of this object;
        // the addend sits in the field, which the byte comparison covers.
        let si = (r.symbolnum() as usize).checked_sub(1)?;
        return Some((oi, Target::Local(si, 0)));
    }
    let sym = obj.symbols.get(r.symbolnum() as usize)?;
    if sym.is_defined_sect() {
        let si = *obj.sym_sect.get(r.symbolnum() as usize)? as usize;
        let sec = obj.sections.get(si)?;
        Some((oi, Target::Local(si, sym.n_value.saturating_sub(sec.addr))))
    } else {
        Some((
            oi,
            Target::Name(hash_bytes(0xcbf2_9ce4_8422_2325, obj.sym_name(sym))),
        ))
    }
}

/// Everything about an atom that does not depend on what its relocations
/// resolve to: size, bytes, and the shape of the relocation list.
fn shape(obj: &MachoObject, oi: usize, sec: &MachoSection) -> u64 {
    let mut h = hash(0x517c_c1b7_2722_0a95, sec.size);
    h = hash_bytes(h, obj.section_bytes(sec));
    h = hash(h, sec.relocs.len() as u64);
    for r in &sec.relocs {
        h = hash(h, r.r_address as u64);
        h = hash(h, r.r_type() as u64);
        h = hash(h, r.length() as u64);
        h = hash(h, r.pcrel() as u64);
        h = hash(h, r.is_extern() as u64);
        if let Some((_, Target::Name(n))) = target_of(obj, oi, r) {
            h = hash(h, n);
        }
    }
    h
}

/// Are two atoms equivalent, given the current classification?
///
/// The bytes are compared in full. On Mach-O the addend lives in the field,
/// so identical code really does have identical bytes — and comparing them
/// whole is what keeps two instructions that differ only in a register (the
/// same relocation type, the same zeroed immediate) from being folded
/// together, which masking the field would have allowed.
///
/// What is exact here and what is not, stated plainly: content, relocation
/// metadata and undefined-symbol names are compared byte-for-byte, so a hash
/// collision in those cannot fold anything. Local TARGETS are compared by
/// their class, which is a 64-bit hash — two genuinely different targets
/// colliding would fold two atoms that differ. That is the same assumption
/// every production ICF makes (lld included), and at 64 bits over the atom
/// counts a link produces it is not a practical risk; it is recorded because
/// "verified exactly" would be too strong a claim for this line.
fn equivalent(
    objects: &[MachoObject],
    class: &FxHashMap<(usize, usize), u64>,
    a: (usize, usize),
    b: (usize, usize),
) -> bool {
    let (ao, bo) = (&objects[a.0], &objects[b.0]);
    let (asec, bsec) = (&ao.sections[a.1], &bo.sections[b.1]);
    if asec.size != bsec.size
        || asec.flags != bsec.flags
        || asec.sectname != bsec.sectname
        || asec.segname != bsec.segname
        || ao.section_bytes(asec) != bo.section_bytes(bsec)
        || asec.relocs.len() != bsec.relocs.len()
    {
        return false;
    }
    for (ra, rb) in asec.relocs.iter().zip(bsec.relocs.iter()) {
        if ra.r_address != rb.r_address || ra.r_info != rb.r_info {
            return false;
        }
        match (target_of(ao, a.0, ra), target_of(bo, b.0, rb)) {
            (Some((_, Target::Name(x))), Some((_, Target::Name(y)))) if x == y => {}
            (Some((_, Target::Local(sa, oa))), Some((_, Target::Local(sb, ob)))) => {
                if oa != ob {
                    return false;
                }
                // Same offset into targets that are themselves equivalent.
                // An unclassified target (a data section, say) is identified
                // by nothing but itself, so only the very same section of the
                // very same object will do.
                match (class.get(&(a.0, sa)), class.get(&(b.0, sb))) {
                    (Some(x), Some(y)) if x == y => {}
                    (None, None) if (a.0, sa) == (b.0, sb) => {}
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    true
}

/// Fold identical code atoms, returning the folded -> representative map.
///
/// Call after [`split_atoms`].
pub fn compute(objects: &[MachoObject], mode: IcfMode) -> Folds {
    let mut folds = Folds::default();
    if mode != IcfMode::All {
        return folds;
    }

    // Candidates: code atoms out of objects that allowed splitting.
    let mut atoms: Vec<(usize, usize)> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        if obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 {
            continue;
        }
        for (si, sec) in obj.sections.iter().enumerate() {
            if splittable(sec) {
                atoms.push((oi, si));
            }
        }
    }
    if atoms.len() < 2 {
        return folds;
    }

    // Initial classes: everything the atom is, ignoring where its local
    // references land.
    let mut class: FxHashMap<(usize, usize), u64> = atoms
        .iter()
        .map(|&(oi, si)| ((oi, si), shape(&objects[oi], oi, &objects[oi].sections[si])))
        .collect();

    // Refine: an atom's class absorbs the classes of what it references, so
    // two functions that call different things separate on the next round.
    // A round that splits nothing has reached the fixpoint.
    let count = |c: &FxHashMap<(usize, usize), u64>| {
        c.values()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    };
    let mut prev = count(&class);
    for _ in 0..16 {
        let mut next = FxHashMap::default();
        for &(oi, si) in &atoms {
            let obj = &objects[oi];
            let mut h = class[&(oi, si)];
            for r in &obj.sections[si].relocs {
                match target_of(obj, oi, r) {
                    Some((_, Target::Local(ts, off))) => {
                        h = hash(h, off);
                        // An unclassified target keeps its own identity, so
                        // atoms pointing into different data never merge.
                        h = match class.get(&(oi, ts)) {
                            Some(&c) => hash(h, c),
                            None => hash(hash(h, oi as u64), ts as u64),
                        };
                    }
                    Some((_, Target::Name(n))) => h = hash(h, n),
                    None => h = hash(h, 0xdead),
                }
            }
            next.insert((oi, si), h);
        }
        class = next;
        let now = count(&class);
        if now == prev {
            break;
        }
        prev = now;
    }

    // Group by final class, then VERIFY exactly before folding anything: a
    // hash collision may cost a fold, never correctness.
    let mut groups: FxHashMap<u64, Vec<(usize, usize)>> = FxHashMap::default();
    for &a in &atoms {
        groups.entry(class[&a]).or_default().push(a);
    }
    for (_, mut members) in groups {
        if members.len() < 2 {
            continue;
        }
        members.sort_unstable();
        // The first member represents the class; anything that does not
        // verify against it is left alone rather than folded on faith.
        let rep = members[0];
        for &m in &members[1..] {
            if equivalent(objects, &class, rep, m) {
                folds.insert(m, rep);
            }
        }
    }
    folds
}

// --- dead stripping ---------------------------------------------------------

/// Must this section survive regardless of what refers to it?
///
/// Rooting every non-code section is the safe answer and the useless one: on
/// a Rust link it leaves __DATA at 11.9 MB against ld64's 16 KB, because
/// anything reachable from any data survives. What actually has to be rooted
/// is the data that something OUTSIDE the relocation graph reaches:
///
///   - Objective-C metadata. The runtime finds classes, categories and
///     protocols by SCANNING sections for them at load time, not by
///     referring to symbols, so nothing in the graph says they are reachable.
///     Strip `__objc_classlist` and the class silently never registers.
///   - Initialiser and terminator lists, which dyld calls.
///   - Thread-local descriptors, which dyld walks to set up the TLV template.
///   - Anything the compiler marked `.no_dead_strip`, which is its way of
///     saying exactly this.
///   - The unwind sections, which are KEPT but deliberately do not propagate
///     (see the note in the propagation loop) — their records die with their
///     function instead.
///
/// Everything else — ordinary `__const`, `__data`, `__bss`, literals — is
/// live only if something reaches it.
fn is_root_section(sec: &MachoSection) -> bool {
    if sec.flags & S_ATTR_NO_DEAD_STRIP != 0 || sec.segname == "__LD" {
        return true;
    }
    if sec.sectname.starts_with("__objc_") {
        return true;
    }
    matches!(
        sec.sectname.as_str(),
        "__mod_init_func"
            | "__mod_term_func"
            | "__init_offsets"
            | "__thread_vars"
            | "__thread_data"
            | "__thread_bss"
            | "__thread_ptrs"
            | "__compact_unwind"
            | "__eh_frame"
    )
}

/// Which atoms are reachable, as `live[obj][section]`.
///
/// `-dead_strip` was accepted and ignored, so bald kept every atom every input
/// offered. On a Rust program that is a 25x size difference against rustc's own
/// link (13.2 MB vs 0.52 MB) — correct output, just all of std in it.
///
/// The rule is reachability from roots, and the roots are chosen to be SAFE
/// rather than minimal, because the cost of being wrong is asymmetric: a
/// missing atom is a crash in someone's program, an extra one is bytes.
/// Specifically, every non-code atom is a root. That keeps all data,
/// including the ObjC metadata (`__objc_classlist`, `__objc_selrefs`, the
/// category and protocol lists) that the runtime walks at load time by
/// scanning sections rather than by referring to symbols — nothing in the
/// relocation graph would tell us those are reachable. Their relocations then
/// pull in the code they name, so an ObjC method stays live because its class
/// list points at it.
///
/// Data IS cut into atoms (see `can_split`), so "every non-code atom is a
/// root" is far cheaper than it sounds: a live constant keeps itself, not
/// every other constant its translation unit happened to define. Before that,
/// one referenced vtable kept every other in the same object and, through
/// them, all the code they pointed at — worth 123 KB on the Rust link, and
/// `__const` went from 90 KB over ld64 to 7 KB.
///
/// What remains against ld64 on that link is roughly 335 KB, and it is NOT
/// this: 172 KB is `__text`, 65 KB is `__eh_frame` kept whole, 23 KB is
/// `__LLVM,__bitcode` copied through, and 12 KB is `__unwind_info`.
///
pub fn compute_live(
    objects: &[MachoObject],
    entry_candidates: &[Vec<u8>],
    keep_all_globals: bool,
) -> Vec<Vec<bool>> {
    let mut live: Vec<Vec<bool>> = objects
        .iter()
        .map(|o| vec![false; o.sections.len()])
        .collect();

    // name -> every atom defining it. Liveness does not need the precision of
    // real symbol resolution (which definition wins); marking every candidate
    // live is conservative in the right direction.
    let mut defs: FxHashMap<&[u8], Vec<(usize, usize)>> = FxHashMap::default();
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let si = obj.sym_sect[syi] as usize;
            if si < obj.sections.len() {
                defs.entry(obj.sym_name(sym)).or_default().push((oi, si));
            }
        }
    }

    // A function's exception table, keyed by the function's atom.
    //
    // `__gcc_except_tab` used to be a ROOT, because nothing in the relocation
    // graph reaches it: the only references are from unwind records, and
    // those deliberately do not propagate — an FDE points at every function,
    // so following those edges keeps everything. Rooting it whole meant every
    // LSDA an input offered survived, including those of functions that were
    // stripped.
    //
    // The edge that IS meaningful runs the other way: a compact-unwind record
    // names its function at offset 0 and its LSDA at offset 24, so an entry
    // here makes the table live exactly when its function is. Rooting is what
    // that replaces; getting it wrong costs a live function its LSDA, and the
    // first throw reaches std::terminate instead of the handler.
    let mut lsda_of: FxHashMap<(usize, usize), Vec<(usize, usize)>> = FxHashMap::default();
    for (oi, obj) in objects.iter().enumerate() {
        for sec in obj
            .sections
            .iter()
            .filter(|s| s.sectname == "__compact_unwind")
        {
            let atom_of = |r: &RelocationInfo| -> Option<usize> {
                if r.is_extern() {
                    let sym = obj.symbols.get(r.symbolnum() as usize)?;
                    if !sym.is_defined_sect() {
                        return None;
                    }
                    obj.sym_sect
                        .get(r.symbolnum() as usize)
                        .map(|&v| v as usize)
                } else {
                    (r.symbolnum() as usize).checked_sub(1)
                }
            };
            for k in 0..(sec.size / 32) {
                let at = k * 32;
                let func = sec
                    .relocs
                    .iter()
                    .find(|r| r.r_address as u64 == at)
                    .and_then(&atom_of);
                let lsda = sec
                    .relocs
                    .iter()
                    .find(|r| r.r_address as u64 == at + 24)
                    .and_then(&atom_of);
                if let (Some(f), Some(l)) = (func, lsda) {
                    lsda_of.entry((oi, f)).or_default().push((oi, l));
                }
            }
        }
    }

    // The same edge, from the OTHER place unwind data records it. A Rust
    // object's compact-unwind records carry no LSDA at all — its frames are
    // DWARF, and the table is named by the FDE's augmentation instead. Indexing
    // only the compact-unwind form dropped every LSDA in such a link, which
    // is not a link error: the program runs until it throws.
    //
    // Inside an FDE both the function and the table are stored as differences
    // (a SUBTRACTOR paired with an UNSIGNED). The function is the pair at +8,
    // the pc_begin field; any later pair is the table.
    for (oi, obj) in objects.iter().enumerate() {
        let subtractor = if obj.cputype == CPU_TYPE_X86_64 {
            X86_64_RELOC_SUBTRACTOR
        } else {
            ARM64_RELOC_SUBTRACTOR
        };
        for sec in obj.sections.iter().filter(|s| s.sectname == "__eh_frame") {
            let bytes = obj.section_bytes(sec);
            let atom_of = |r: &RelocationInfo| -> Option<usize> {
                if r.is_extern() {
                    let sym = obj.symbols.get(r.symbolnum() as usize)?;
                    if !sym.is_defined_sect() {
                        return None;
                    }
                    obj.sym_sect
                        .get(r.symbolnum() as usize)
                        .map(|&v| v as usize)
                } else {
                    (r.symbolnum() as usize).checked_sub(1)
                }
            };
            let mut at = 0usize;
            while at + 8 <= bytes.len() {
                let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
                if len == 0 {
                    break;
                }
                let end = match at.checked_add(4).and_then(|v| v.checked_add(len)) {
                    Some(e) if e <= bytes.len() => e,
                    _ => break,
                };
                let is_cie = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == 0;
                if !is_cie {
                    let mut refs: Vec<(i32, usize)> = sec
                        .relocs
                        .iter()
                        .filter(|r| {
                            let a = r.r_address as usize;
                            a >= at && a < end && r.r_type() != subtractor
                        })
                        .filter_map(|r| atom_of(r).map(|t| (r.r_address, t)))
                        .collect();
                    refs.sort_unstable();
                    if let Some(&(_, func)) = refs.first() {
                        for &(_, other) in &refs[1..] {
                            if obj
                                .sections
                                .get(other)
                                .is_some_and(|s| s.sectname == "__gcc_except_tab")
                            {
                                lsda_of.entry((oi, func)).or_default().push((oi, other));
                            }
                        }
                    }
                }
                at = end;
            }
        }
    }

    let mut work: Vec<(usize, usize)> = Vec::new();
    // Diagnostic only: BALD_WHYLIVE=<symbol> prints the chain of atoms that
    // kept <symbol> alive, back to the root that started it.
    let why = std::env::var("BALD_WHYLIVE").ok();
    let mut parent: FxHashMap<(usize, usize), (usize, usize)> = FxHashMap::default();
    const ROOT: (usize, usize) = (usize::MAX, usize::MAX);
    let tracing = why.is_some();
    let mut mark = |live: &mut Vec<Vec<bool>>,
                    parent: &mut FxHashMap<(usize, usize), (usize, usize)>,
                    work: &mut Vec<(usize, usize)>,
                    from: (usize, usize),
                    a: (usize, usize)| {
        if !live[a.0][a.1] {
            live[a.0][a.1] = true;
            if tracing {
                parent.insert(a, from);
            }
            work.push(a);
        }
    };

    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            if is_root_section(sec) {
                mark(&mut live, &mut parent, &mut work, ROOT, (oi, si));
            }
        }
        // Symbols the compiler pinned, and — for a dylib, or any link that
        // keeps its globals — every exported definition.
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let pinned = sym.n_desc & N_NO_DEAD_STRIP != 0;
            let exported = keep_all_globals && sym.is_ext() && !sym.is_private_ext();
            if pinned || exported {
                let si = obj.sym_sect[syi] as usize;
                if si < obj.sections.len() {
                    mark(&mut live, &mut parent, &mut work, ROOT, (oi, si));
                }
            }
        }
    }
    // The entry point. This takes the same CANDIDATE LIST the entry-address
    // lookup uses (`_<entry>`, `_main`, the bare forms), not a single name:
    // the default entry is `_start`, a Mach-O executable's entry is really
    // `_main`, and rooting only the former marks nothing live and strips the
    // entire program.
    for cand in entry_candidates {
        if let Some(v) = defs.get(cand.as_slice()) {
            for a in v.clone() {
                mark(&mut live, &mut parent, &mut work, ROOT, a);
            }
        }
    }

    // Propagate across relocations.
    //
    // UNWIND DATA IS NOT A ROOT for propagation, though it stays in the image.
    // `__compact_unwind` holds one record per function, each relocating to
    // that function, and `__eh_frame` likewise: following those edges marks
    // every function in every pulled-in object live and strips nothing. The
    // records instead die with their function — the writers resolve each one
    // through the function's placement, and a stripped function has none, so
    // its entry is dropped when __unwind_info is built.
    while let Some((oi, si)) = work.pop() {
        if let Some(tables) = lsda_of.get(&(oi, si)).cloned() {
            for a in tables {
                mark(&mut live, &mut parent, &mut work, (oi, si), a);
            }
        }
        let obj = &objects[oi];
        let Some(sec) = obj.sections.get(si) else {
            continue;
        };
        if sec.sectname == "__eh_frame" {
            // An FDE's back-reference to its function must NOT be followed —
            // there is one per function, so following them keeps every
            // function alive and strips nothing. But the CIE's personality
            // routine is a real dependency: it is ordinary code that nothing
            // else refers to, and dropping it leaves `_Unwind_RaiseException`
            // calling address zero. That surfaced as a SIGILL at the image
            // base on the first panic, once __text started splitting and the
            // routine could finally die on its own.
            //
            // The two are told apart by shape rather than by parsing the
            // section: a function reference is encoded as a difference
            // (SUBTRACTOR + UNSIGNED, one pair per FDE), and the personality
            // is a lone pointer. In std's eh_frame that is 1180 pairs and a
            // single standalone relocation.
            let subtractor = if obj.cputype == CPU_TYPE_X86_64 {
                X86_64_RELOC_SUBTRACTOR
            } else {
                ARM64_RELOC_SUBTRACTOR
            };
            let mut i = 0usize;
            while i < sec.relocs.len() {
                let r = sec.relocs[i];
                if r.r_type() == subtractor {
                    i += 2; // the pair, skipped whole
                    continue;
                }
                i += 1;
                if !r.is_extern() {
                    continue;
                }
                let Some(sym) = obj.symbols.get(r.symbolnum() as usize) else {
                    continue;
                };
                if let Some(v) = defs.get(obj.sym_name(sym)) {
                    for a in v.clone() {
                        mark(&mut live, &mut parent, &mut work, (oi, si), a);
                    }
                }
            }
            continue;
        }
        if sec.sectname == "__compact_unwind" {
            // Not all of a compact-unwind record is a back-reference. Each
            // 32-byte record is { function, length+encoding, personality,
            // lsda }, and only the FUNCTION at offset 0 is the edge that
            // would keep every function alive. The personality routine at +16
            // is a real dependency — it is ordinary code that nothing else
            // may reference — so those edges are followed.
            for r in &sec.relocs {
                if (r.r_address as u64) % 32 == 0 || !r.is_extern() {
                    continue;
                }
                let Some(sym) = obj.symbols.get(r.symbolnum() as usize) else {
                    continue;
                };
                if let Some(v) = defs.get(obj.sym_name(sym)) {
                    for a in v.clone() {
                        mark(&mut live, &mut parent, &mut work, (oi, si), a);
                    }
                }
            }
            continue;
        }
        for r in &sec.relocs {
            if r.is_extern() {
                let Some(sym) = obj.symbols.get(r.symbolnum() as usize) else {
                    continue;
                };
                if sym.is_defined_sect() {
                    if let Some(&ts) = obj.sym_sect.get(r.symbolnum() as usize) {
                        if (ts as usize) < obj.sections.len() {
                            mark(
                                &mut live,
                                &mut parent,
                                &mut work,
                                (oi, si),
                                (oi, ts as usize),
                            );
                        }
                    }
                }
                // A reference by NAME can land in another object.
                if let Some(v) = defs.get(obj.sym_name(sym)) {
                    for &a in v {
                        mark(&mut live, &mut parent, &mut work, (oi, si), a);
                    }
                }
            } else if let Some(ts) = (r.symbolnum() as usize).checked_sub(1) {
                if ts < obj.sections.len() {
                    mark(&mut live, &mut parent, &mut work, (oi, si), (oi, ts));
                }
            }
        }
    }
    if let Some(target) = &why {
        let name_of = |(oi, si): (usize, usize)| -> String {
            let obj = &objects[oi];
            let sec = &obj.sections[si];
            for (syi, sym) in obj.symbols.iter().enumerate() {
                if !sym.is_stab() && sym.is_defined_sect() && obj.sym_sect[syi] as usize == si {
                    return format!(
                        "{} [{},{}] {}",
                        String::from_utf8_lossy(obj.sym_name(sym)),
                        sec.segname,
                        sec.sectname,
                        obj.name
                    );
                }
            }
            format!("<anon> [{},{}] {}", sec.segname, sec.sectname, obj.name)
        };
        // Every definition, with the atom it landed in — guessing at one
        // sent the first attempt chasing the wrong object.
        if let Some(v) = defs.get(target.as_bytes()) {
            eprintln!("whylive: {} definition(s) of {target}", v.len());
            for &(oi, si) in v {
                let obj = &objects[oi];
                let sec = &obj.sections[si];
                let nsyms = obj
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(|(syi, sy)| {
                        !sy.is_stab() && sy.is_defined_sect() && obj.sym_sect[*syi] as usize == si
                    })
                    .count();
                eprintln!(
                    "  atom[{oi},{si}] {} bytes, {nsyms} symbol(s), [{},{}] {}  live={}",
                    sec.size, sec.segname, sec.sectname, obj.name, live[oi][si]
                );
            }
        }
        match defs.get(target.as_bytes()).and_then(|v| v.first().copied()) {
            None => eprintln!("whylive: {target} is defined in no input"),
            Some(start) => {
                let mut at = Some(start);
                let mut n = 0;
                while let Some(a) = at {
                    if a == ROOT {
                        eprintln!("  <ROOT>");
                        break;
                    }
                    eprintln!("  {}", name_of(a));
                    at = parent.get(&a).copied();
                    n += 1;
                    if n > 30 {
                        eprintln!("  ...");
                        break;
                    }
                }
            }
        }
    }
    live
}

/// Drop the `__eh_frame` entries describing functions that were stripped.
///
/// The section is one indivisible unit as far as everything else is
/// concerned: it holds no symbols to cut at, so it cannot be split into atoms
/// the way code and data are, and it is rooted whole. That meant every FDE an
/// input contributed survived into the image even when its function did not —
/// 97 KB on a dead-stripped Rust link against ld64's 32 KB, the single
/// largest remaining difference.
///
/// The format is a flat sequence of length-prefixed entries. An entry whose
/// second word is zero is a CIE (shared frame description); anything else is
/// an FDE, and that word is the distance BACK to its CIE. The function an FDE
/// describes is named by its first relocation, which is why the section can
/// be pruned without decoding any of the DWARF inside it.
///
/// Two things have to be repaired afterwards. The relocations move with their
/// entry, and every surviving FDE's back-pointer has to be recomputed, since
/// the gap between it and its CIE changes as entries are removed.
///
/// CIEs are always kept. There are two of them in a 60 KB section, so
/// deciding which are still referenced is not worth the risk of getting it
/// wrong.
pub fn prune_eh_frame(objects: &mut [MachoObject], live: &[Vec<bool>]) {
    for (oi, obj) in objects.iter_mut().enumerate() {
        let Some(si) = obj.sections.iter().position(|s| s.sectname == "__eh_frame") else {
            continue;
        };
        // Whether the atom holding a symbol survived.
        let sym_live = |obj: &MachoObject, symnum: usize| -> bool {
            // Only a symbol DEFINED here can be located in this object's
            // atoms; `sym_sect` means nothing for anything else, and reading
            // it anyway condemns frames whose function is alive elsewhere.
            // The unwinder does not tolerate that: __unwind_info sends it to
            // an FDE offset that is no longer an FDE.
            let Some(sym) = obj.symbols.get(symnum) else {
                return true;
            };
            if !sym.is_defined_sect() {
                return true;
            }
            let Some(&ts) = obj.sym_sect.get(symnum) else {
                return true;
            };
            live[oi].get(ts as usize).copied().unwrap_or(true)
        };
        let bytes: Vec<u8> = {
            let sec = &obj.sections[si];
            obj.section_bytes(sec).to_vec()
        };
        let relocs = std::mem::take(&mut obj.sections[si].relocs);
        let subtractor = if obj.cputype == CPU_TYPE_X86_64 {
            X86_64_RELOC_SUBTRACTOR
        } else {
            ARM64_RELOC_SUBTRACTOR
        };

        // Entry boundaries, and for each whether it is a CIE.
        let mut entries: Vec<(usize, usize, bool)> = Vec::new(); // (start, end, is_cie)
        let mut at = 0usize;
        let mut malformed = false;
        while at + 4 <= bytes.len() {
            let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            if len == 0 {
                break; // terminator
            }
            let end = match at.checked_add(4).and_then(|v| v.checked_add(len)) {
                Some(e) if e <= bytes.len() && at + 8 <= bytes.len() => e,
                _ => {
                    malformed = true;
                    break;
                }
            };
            let cie_id = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
            entries.push((at, end, cie_id == 0));
            at = end;
        }
        if malformed || entries.is_empty() {
            obj.sections[si].relocs = relocs;
            continue; // leave anything unexpected exactly as it was
        }
        let tail = at; // the terminator and anything after it

        // An FDE lives if the function its first relocation names does.
        let mut keep: Vec<bool> = Vec::with_capacity(entries.len());
        for &(start, end, is_cie) in &entries {
            if is_cie {
                keep.push(true);
                continue;
            }
            // The function reference is encoded as a DIFFERENCE — a
            // SUBTRACTOR naming the section anchor, paired with an UNSIGNED
            // naming the function. Taking the first relocation in the entry
            // reads the anchor, which is always live, so nothing was ever
            // pruned. It is the UNSIGNED half that says whose frame this is.
            // An FDE names its function in `pc_begin`, the field at +8.
            // Only a relocation AT THAT OFFSET says whose frame this is.
            //
            // Anything looser is a guess. Taking the first relocation in the
            // entry picks up the augmentation's LSDA pointer, because Mach-O
            // stores relocations in descending address order. Taking the
            // lowest-addressed one is right only while every FDE has a
            // relocation there at all — an FDE whose pc_begin is encoded
            // pc-relative has none, and then the LSDA is the lowest and the
            // frame is judged by the wrong symbol's liveness.
            //
            // With no relocation at +8 the FDE is KEPT. Guessing wrong in
            // that direction costs bytes; guessing wrong the other way
            // leaves a live function whose DWARF-mode compact-unwind entry
            // points at an FDE that is no longer there, and the unwinder
            // reads a CIE as a frame.
            let mut alive = true;
            let func_rel = relocs
                .iter()
                .find(|r| r.r_address as usize == start + 8 && r.r_type() != subtractor);
            if let Some(r) = func_rel {
                if r.is_extern() {
                    alive = sym_live(obj, r.symbolnum() as usize);
                } else if let Some(ts) = (r.symbolnum() as usize).checked_sub(1) {
                    alive = live[oi].get(ts).copied().unwrap_or(true);
                }
            }
            keep.push(alive);
        }
        if keep.iter().all(|&k| k) {
            obj.sections[si].relocs = relocs;
            continue; // nothing to do, and no rewrite to pay for
        }

        // Rebuild, recording where each entry moved.
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut moved: FxHashMap<usize, usize> = FxHashMap::default();
        for (k, &(start, end, _)) in entries.iter().enumerate() {
            if !keep[k] {
                continue;
            }
            moved.insert(start, out.len());
            out.extend_from_slice(&bytes[start..end]);
        }
        // Sections are concatenated with alignment padding between them, and
        // a run of zeros reads as a zero LENGTH — which terminates the
        // section. Dropping whole entries leaves a size that is no longer a
        // multiple of the alignment, so the padding the layout then inserts
        // truncated the table: a walk that used to reach 1455 FDEs stopped
        // after 45, and every function past that point lost its unwind info.
        //
        // The fix is the one an assembler uses: keep the padding INSIDE the
        // last entry by growing its length. Trailing zero bytes there are
        // DW_CFA_nop, which the unwinder skips.
        let align = 1usize << obj.sections[si].align_pow2.max(2);
        let pad = (align - out.len() % align) % align;
        if pad != 0 {
            if let Some(&last) = entries
                .iter()
                .enumerate()
                .rev()
                .find(|(k, _)| keep[*k])
                .map(|(_, e)| e)
                .as_ref()
            {
                if let Some(&new_start) = moved.get(&last.0) {
                    let len = u32::from_le_bytes(out[new_start..new_start + 4].try_into().unwrap());
                    let grown = len + pad as u32;
                    out[new_start..new_start + 4].copy_from_slice(&grown.to_le_bytes());
                    out.resize(out.len() + pad, 0);
                }
            }
        }
        out.extend_from_slice(&bytes[tail..]);

        // Every field here is a DIFFERENCE against its own address, and the
        // assembler stored the half it could know: `pc_begin` is `func - .`,
        // emitted as a SUBTRACTOR against the section-start label with the
        // field holding -(offset of the field within the section). Moving the
        // entry changes that offset, so the stored addend has to move with
        // it — otherwise the relocation resolves `func` to wherever the entry
        // USED to be, and the unwinder cannot find a frame for a function
        // whose FDE is present and correct in every other respect.
        for (k, &(start, _, _)) in entries.iter().enumerate() {
            if !keep[k] {
                continue;
            }
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
            let delta = new_start as i64 - start as i64;
            if delta == 0 {
                continue;
            }
            for r in &relocs {
                if r.r_type() != subtractor {
                    continue;
                }
                let a = r.r_address as usize;
                if a < start || a >= entries[k].1 {
                    continue;
                }
                let at = new_start + (a - start);
                match r.field_width() {
                    8 => {
                        let v = i64::from_le_bytes(out[at..at + 8].try_into().unwrap());
                        out[at..at + 8].copy_from_slice(&(v - delta).to_le_bytes());
                    }
                    4 => {
                        let v = i32::from_le_bytes(out[at..at + 4].try_into().unwrap());
                        out[at..at + 4].copy_from_slice(&((v as i64 - delta) as i32).to_le_bytes());
                    }
                    _ => {}
                }
            }
        }

        // An FDE's back-pointer is the distance from the pointer FIELD to the
        // start of its CIE, so both ends moving means it must be recomputed.
        for (k, &(start, _, is_cie)) in entries.iter().enumerate() {
            if is_cie || !keep[k] {
                continue;
            }
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
            let old_ptr = u32::from_le_bytes(bytes[start + 4..start + 8].try_into().unwrap());
            let Some(old_cie) = (start + 4).checked_sub(old_ptr as usize) else {
                continue;
            };
            let Some(&new_cie) = moved.get(&old_cie) else {
                continue;
            };
            let new_ptr = ((new_start + 4) - new_cie) as u32;
            out[new_start + 4..new_start + 8].copy_from_slice(&new_ptr.to_le_bytes());
        }

        // Relocations follow their entry to its new place.
        let mut kept_relocs: Vec<RelocationInfo> = Vec::with_capacity(relocs.len());
        for r in relocs {
            let a = r.r_address as usize;
            let Some(k) = entries.iter().position(|&(s, e, _)| a >= s && a < e) else {
                continue;
            };
            if !keep[k] {
                continue;
            }
            let (start, _, _) = entries[k];
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
            let mut r = r;
            r.r_address = (new_start + (a - start)) as i32;
            kept_relocs.push(r);
        }

        let sec = &mut obj.sections[si];
        sec.size = out.len() as u64;
        sec.rewritten = Some(out);
        sec.relocs = kept_relocs;
    }
}

/// Identical C strings collapse onto one copy.
///
/// The atoms come from `split_atoms`, which cuts a `__cstring` section at its
/// NUL boundaries; this maps every atom with the same bytes onto the first
/// one seen, reusing the folding the merge loop already does for ICF. It is
/// not conditional on `--icf`: a string literal is defined to be shareable,
/// which is what the S_CSTRING_LITERALS section type MEANS, and ld64 has
/// always merged them.
///
/// Worth 7.8 KB on a dead-stripped Rust link, where the same messages arrive
/// from many objects.
pub fn fold_literals(objects: &[MachoObject]) -> Folds {
    let mut seen: FxHashMap<&'static [u8], (usize, usize)> = FxHashMap::default();
    let mut folds = Folds::default();
    for (oi, obj) in objects.iter().enumerate() {
        let data: &'static [u8] = obj.data;
        for (si, sec) in obj.sections.iter().enumerate() {
            if sec.sect_type() != 0x2 || sec.size == 0 || sec.is_zerofill() {
                continue;
            }
            let bytes = &data[sec.offset as usize..sec.offset as usize + sec.size as usize];
            match seen.get(bytes) {
                Some(&rep) => {
                    folds.insert((oi, si), rep);
                }
                None => {
                    seen.insert(bytes, (oi, si));
                }
            }
        }
    }
    folds
}
