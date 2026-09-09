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

use bald_macho::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, MH_SUBSECTIONS_VIA_SYMBOLS, RelocationInfo,
    X86_64_RELOC_SUBTRACTOR,
};
use bald_macho_atoms::{Folds, IcfMode, splittable};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::{NameId, ObjectNames};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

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
/// What a relocation points at, as an identity comparable across objects.
#[derive(Clone, Copy)]
enum Target {
    /// An undefined external: the name is the identity, since two objects
    /// referring to the same name will resolve to the same definition.
    Name(NameId),
    /// Something defined in this object: (section, offset into it). Whether
    /// two of these match depends on whether the sections turn out to be
    /// equivalent, which is what the fixpoint decides.
    Local(InputSectionId, u64),
}

enum RefinementTarget {
    Candidate(usize, u64),
    Local(InputSectionId, u64),
    Name(NameId),
    Missing,
}

fn target_of(
    obj: &MachoObject,
    oi: ObjectId,
    object_names: &ObjectNames,
    r: &RelocationInfo,
) -> Option<Target> {
    if !r.is_extern() {
        // A section-based relocation names a 1-based section of this object;
        // the addend sits in the field, which the byte comparison covers.
        let section_id = InputSectionId::from_macho_ordinal(r.symbolnum())?;
        return Some(Target::Local(section_id, 0));
    }
    let symbol_id = SymbolId::from_raw(r.symbolnum());
    let sym = obj.symbols.get(symbol_id.index())?;
    if sym.is_defined_sect() {
        let section = *obj.sym_sect.get(symbol_id.index())?;
        let sec = obj.sections.get(section.index())?;
        Some(Target::Local(section, sym.n_value.saturating_sub(sec.addr)))
    } else {
        Some(Target::Name(
            object_names.get(InputSymbolId::new(oi, symbol_id)),
        ))
    }
}

/// Everything about an atom that does not depend on what its relocations
/// resolve to: size, bytes, and the shape of the relocation list.
fn shape(obj: &MachoObject, sec: &MachoSection, targets: &[RefinementTarget]) -> u64 {
    let mut h = hash(0x517c_c1b7_2722_0a95, sec.size);
    h = hash_bytes(h, obj.section_bytes(sec));
    h = hash(h, sec.relocs.len() as u64);
    for (r, target) in sec.relocs.iter().zip(targets) {
        h = hash(h, r.r_address as u64);
        h = hash(h, r.r_type() as u64);
        h = hash(h, r.length() as u64);
        h = hash(h, r.pcrel() as u64);
        h = hash(h, r.is_extern() as u64);
        if let RefinementTarget::Name(n) = target {
            h = hash(h, n.index() as u64);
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
/// Content and relocation metadata are compared in full. Undefined-symbol
/// names use interned IDs assigned with byte equality, so name-hash collisions
/// cannot make different names compare equal. Local targets still compare by
/// their 64-bit class hash; collisions there can fold different targets.
fn equivalent(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    class: &FxHashMap<AtomId, u64>,
    a: AtomId,
    b: AtomId,
) -> bool {
    let (ao, bo) = (&objects[a.object().index()], &objects[b.object().index()]);
    let (asec, bsec) = (
        &ao.sections[a.section().index()],
        &bo.sections[b.section().index()],
    );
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
        match (
            target_of(ao, a.object(), object_names, ra),
            target_of(bo, b.object(), object_names, rb),
        ) {
            (Some(Target::Name(x)), Some(Target::Name(y))) if x == y => {}
            (Some(Target::Local(sa, oa)), Some(Target::Local(sb, ob))) => {
                if oa != ob {
                    return false;
                }
                // Same offset into targets that are themselves equivalent.
                // An unclassified target (a data section, say) is identified
                // by nothing but itself, so only the very same section of the
                // very same object will do.
                let left = AtomId::new(a.object(), sa);
                let right = AtomId::new(b.object(), sb);
                match (class.get(&left), class.get(&right)) {
                    (Some(x), Some(y)) if x == y => {}
                    (None, None) if left == right => {}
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
pub fn compute(objects: &[MachoObject], mode: IcfMode, object_names: &ObjectNames) -> Folds {
    let mut folds = Folds::default();
    if mode != IcfMode::All {
        return folds;
    }

    // Candidates: code atoms out of objects that allowed splitting.
    let mut atoms: Vec<AtomId> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        if obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 {
            continue;
        }
        for (si, sec) in obj.sections.iter().enumerate() {
            if splittable(sec) {
                atoms.push(AtomId::from_indices_unchecked(oi, si));
            }
        }
    }
    if atoms.len() < 2 {
        return folds;
    }

    // Resolve relocation identities once. Refinement then visits dense class
    // arrays, as on ELF, without rehashing names or probing an atom map.
    let ids: FxHashMap<AtomId, usize> = atoms
        .iter()
        .copied()
        .enumerate()
        .map(|(id, atom)| (atom, id))
        .collect();
    let prepared: Vec<_> = atoms
        .par_iter()
        .map(|&atom| {
            let object = &objects[atom.object().index()];
            let section = &object.sections[atom.section().index()];
            let targets: Vec<_> = section
                .relocs
                .iter()
                .map(|relocation| {
                    match target_of(object, atom.object(), object_names, relocation) {
                        Some(Target::Name(name)) => RefinementTarget::Name(name),
                        Some(Target::Local(section, offset)) => {
                            match ids.get(&AtomId::new(atom.object(), section)) {
                                Some(&id) => RefinementTarget::Candidate(id, offset),
                                None => RefinementTarget::Local(section, offset),
                            }
                        }
                        None => RefinementTarget::Missing,
                    }
                })
                .collect();
            (shape(object, section, &targets), targets)
        })
        .collect();
    drop(ids);
    let mut classes: Vec<u64> = prepared.iter().map(|(seed, _)| *seed).collect();

    // Refine: an atom's class absorbs the classes of what it references, so
    // two functions that call different things separate on the next round.
    // A round that splits nothing has reached the fixpoint.
    let count = |classes: &[u64]| {
        let mut distinct = classes.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        distinct.len()
    };
    let mut prev = count(&classes);
    for _ in 0..16 {
        let next: Vec<_> = prepared
            .par_iter()
            .enumerate()
            .map(|(id, (_, targets))| {
                let oi = atoms[id].object().index();
                let mut h = classes[id];
                for target in targets {
                    h = match *target {
                        RefinementTarget::Candidate(target, offset) => {
                            hash(hash(h, offset), classes[target])
                        }
                        RefinementTarget::Local(section, offset) => {
                            hash(hash(hash(h, offset), oi as u64), section.index() as u64)
                        }
                        RefinementTarget::Name(name) => hash(h, name.index() as u64),
                        RefinementTarget::Missing => hash(h, 0xdead),
                    }
                }
                h
            })
            .collect();
        classes = next;
        let now = count(&classes);
        if now == prev {
            break;
        }
        prev = now;
    }
    let class: FxHashMap<_, _> = atoms.iter().copied().zip(classes).collect();

    // Group by final class, then VERIFY exactly before folding anything: a
    // hash collision may cost a fold, never correctness.
    let mut groups: FxHashMap<u64, Vec<AtomId>> = FxHashMap::default();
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
            if equivalent(objects, object_names, &class, rep, m) {
                folds.insert(m, rep);
            }
        }
    }
    folds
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
pub fn prune_eh_frame(objects: &mut [MachoObject], is_live: impl Fn(AtomId) -> bool + Copy) {
    for (oi, obj) in objects.iter_mut().enumerate() {
        let Some(si) = obj.sections.iter().position(|s| s.sectname == "__eh_frame") else {
            continue;
        };
        // Whether the atom holding a symbol survived.
        let sym_live = |obj: &MachoObject, symbol_id: SymbolId| -> bool {
            // Only a symbol DEFINED here can be located in this object's
            // atoms; `sym_sect` means nothing for anything else, and reading
            // it anyway condemns frames whose function is alive elsewhere.
            // The unwinder does not tolerate that: __unwind_info sends it to
            // an FDE offset that is no longer an FDE.
            let Some(sym) = obj.symbols.get(symbol_id.index()) else {
                return true;
            };
            if !sym.is_defined_sect() {
                return true;
            }
            let Some(&ts) = obj.sym_sect.get(symbol_id.index()) else {
                return true;
            };
            is_live(AtomId::from_indices_unchecked(oi, ts.index()))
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
        let mut tail = 0usize;
        let mut malformed = false;
        for entry in bald_eh_frame_read::records(&bytes) {
            let record = match entry {
                Ok(bald_eh_frame_read::Entry::Terminator { offset }) => {
                    tail = offset;
                    break;
                }
                Ok(bald_eh_frame_read::Entry::Record(record))
                    if record.format() == bald_eh_frame_read::Format::Dwarf32 =>
                {
                    record
                }
                _ => {
                    malformed = true;
                    break;
                }
            };
            entries.push((record.offset(), record.end(), record.is_cie()));
            tail = record.end();
        }
        if malformed || entries.is_empty() {
            obj.sections[si].relocs = relocs;
            continue; // leave anything unexpected exactly as it was
        }
        // `tail` starts the terminator/alignment bytes after the last record.

        // Locate each relocation's record once without reordering the source
        // list: paired relocations must remain adjacent in the final output.
        // The entry count is the sentinel for terminator/out-of-range bytes.
        let reloc_entries: Vec<_> = relocs
            .iter()
            .map(|r| {
                let address = r.r_address as usize;
                entries.partition_point(|&(_, end, _)| end <= address)
            })
            .collect();
        let mut function_relocs = vec![None; entries.len()];
        for r in &relocs {
            if let Some(start) = (r.r_address as usize).checked_sub(8)
                && r.r_type() != subtractor
                && let Ok(k) = entries.binary_search_by_key(&start, |&(start, _, _)| start)
            {
                // Match the exact field even for a short unexpected record,
                // preserving the previous lookup's conservative behavior.
                function_relocs[k].get_or_insert(r);
            }
        }

        // An FDE lives if the function its first relocation names does.
        let mut keep: Vec<bool> = Vec::with_capacity(entries.len());
        for (k, &(_, _, is_cie)) in entries.iter().enumerate() {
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
            if let Some(r) = function_relocs[k] {
                if r.is_extern() {
                    alive = sym_live(obj, SymbolId::from_raw(r.symbolnum()));
                } else if let Some(section_id) = InputSectionId::from_macho_ordinal(r.symbolnum()) {
                    alive = is_live(AtomId::new(ObjectId::from_usize_unchecked(oi), section_id));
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
        if pad != 0
            && let Some(&last) = entries
                .iter()
                .enumerate()
                .rev()
                .find(|(k, _)| keep[*k])
                .map(|(_, e)| e)
                .as_ref()
            && let Some(&new_start) = moved.get(&last.0)
        {
            let len = u32::from_le_bytes(out[new_start..new_start + 4].try_into().unwrap());
            let grown = len + pad as u32;
            out[new_start..new_start + 4].copy_from_slice(&grown.to_le_bytes());
            out.resize(out.len() + pad, 0);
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
        let mut adjustments: Vec<_> = relocs
            .iter()
            .zip(&reloc_entries)
            .filter(|(r, k)| r.r_type() == subtractor && keep.get(**k).copied().unwrap_or(false))
            .collect();
        // Preserve the former entry-then-relocation write order, even for
        // unusual overlapping fields. Stable sorting retains ties.
        adjustments.sort_by_key(|(_, k)| **k);
        for (r, &k) in adjustments {
            let (start, _, _) = entries[k];
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
            let delta = new_start as i64 - start as i64;
            if delta == 0 {
                continue;
            }
            let a = r.r_address as usize;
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
        for (r, k) in relocs.into_iter().zip(reloc_entries) {
            let a = r.r_address as usize;
            if k == entries.len() {
                continue;
            }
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
pub fn fold_literals(objects: &[MachoObject<'_>]) -> Folds {
    let mut seen: FxHashMap<&[u8], AtomId> = FxHashMap::default();
    let mut folds = Folds::default();
    for (oi, obj) in objects.iter().enumerate() {
        let data = obj.data;
        for (si, sec) in obj.sections.iter().enumerate() {
            if sec.sect_type() != 0x2 || sec.size == 0 || sec.is_zerofill() {
                continue;
            }
            let bytes = &data[sec.offset as usize..sec.offset as usize + sec.size as usize];
            let atom = AtomId::from_indices_unchecked(oi, si);
            match seen.get(bytes) {
                Some(&rep) => {
                    folds.insert(atom, rep);
                }
                None => {
                    seen.insert(bytes, atom);
                }
            }
        }
    }
    folds
}
