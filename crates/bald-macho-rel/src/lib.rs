//! `-r` (relocatable) output for Mach-O: merge the inputs into one MH_OBJECT.
//!
//! This is a different output mode, not a variation on the executable one.
//! Nothing is resolved: inputs are concatenated by (segment, section) name,
//! their relocations are KEPT and rewritten rather than applied, symbols are
//! merged into one table with undefined and common symbols left for the final
//! link, and the result is an `MH_OBJECT` with a single anonymous segment —
//! the same shape an assembler emits.
//!
//! Placement is per ATOM, not per section: `split_atoms` (`--icf`'s pass,
//! reused) cuts every input at its symbols first, so an atom IS a section by
//! the time anything here runs. That is what lets a weak definition which
//! loses the merge be left out entirely rather than carried along — six C++
//! translation units instantiating the same templates went from 2.81x ld64's
//! merged object to 1.12x, and a real 175-object C++ library (libLLVMSupport)
//! from 1.06x to 1.004x. Concatenating whole sections could not do it: with no
//! symbol left on them the duplicate bodies fused onto the atom before them,
//! so not even `-dead_strip` could remove them later.
//!
//! The one genuinely delicate part is what a relocation's field holds, which
//! differs by whether the relocation names a symbol or a section:
//!
//!   * `r_extern == 1` — the field is an ADDEND, independent of where anything
//!     lands. Only `r_symbolnum` needs remapping to the merged symbol table.
//!   * `r_extern == 0` — `r_symbolnum` is a 1-based SECTION index and the
//!     field holds the target's address in the input object's own address
//!     space. Concatenation moves that target, so the stored bytes have to
//!     move with it.
//!
//! For the second case the correction is uniform across every field shape that
//! stores a plain integer: `field += delta_target`, less `delta_self` when the
//! relocation is pc-relative (the pc moved too, and whatever bias the encoding
//! adds — x86-64's `SIGNED_1`/`_2`/`_4` differ here — cancels in the
//! subtraction). A `SUBTRACTOR` contributes with the opposite sign, so a pair
//! whose halves land in differently-shifted sections still nets out correctly.
//!
//! Field shapes that are NOT a plain integer — arm64's `PAGE21`/`PAGEOFF12`/
//! `BRANCH26`, where the value lives in instruction immediate bits — are
//! rejected rather than corrupted. Clang and rustc never emit those in
//! section-based form (a survey of 600 rustc objects found 1.36M section-based
//! relocations, every one of them a non-pc-relative `UNSIGNED`), because
//! `MH_SUBSECTIONS_VIA_SYMBOLS` output names its targets with symbols.
//!
//! What this deliberately does NOT do, neither of which changes what the
//! output means:
//!
//!   * `LC_LINKER_OPTIMIZATION_HINT` is dropped. LOHs are advisory: they let a
//!     final link collapse an adrp/add pair it can prove is in range, so
//!     losing them costs a little code quality and nothing else. bald does not
//!     consume them in any output mode.
//!   * `LC_DATA_IN_CODE` is dropped, which is again what the rest of bald does
//!     with it. On the two architectures bald targets it is always empty
//!     anyway: jump tables go in `__const` with relocations rather than inline
//!     in `__text`, and across 1200 libcrypto and libLLVMSupport objects every
//!     one of these commands had `datasize` 0.
//!
//! Identical C string literals ARE coalesced, which `S_CSTRING_LITERALS`
//! permits by definition. What is not coalesced is ordinary `__const` data:
//! ld64 folds some of it, but that needs proof nothing depends on two
//! constants having distinct addresses, and a partial object is exactly the
//! input a later link might take such a difference from.

use anyhow::{Result, bail};
use rustc_hash::FxHashMap;
use std::path::Path;

use bald_macho::*;
use bald_macho_core::{Arch, BUILD_VERSION_CMD_SIZE, SYMTAB_CMD_SIZE, align_up};
use bald_macho_input::MachoObject;

/// One merged output section.
struct OutSect {
    segname: String,
    sectname: String,
    flags: u32,
    align_pow2: u32,
    size: u64,
    addr: u64,
    offset: u32,
    zerofill: bool,
    /// Assembled contents (empty for zerofill).
    bytes: Vec<u8>,
    relocs: Vec<RelocationInfo>,
}

/// A merged external symbol.
struct Global {
    name: Vec<u8>,
    /// The winning definition: (object, symbol index).
    def: Option<(usize, usize)>,
    /// Whether that definition is a weak one a strong definition may replace.
    def_weak: bool,
    /// Largest common (tentative) definition seen, when nothing defines it.
    common: Option<(u64, u32)>,
    /// True while every reference seen has been a weak reference — only then
    /// may the merged undefined symbol stay weak.
    weak_ref: bool,
    /// Output symbol-table index, filled in once the table is ordered.
    out_index: u32,
}

/// Interning for the output string table.
struct Strtab {
    bytes: Vec<u8>,
    map: FxHashMap<Vec<u8>, u32>,
}

impl Strtab {
    fn new() -> Self {
        // Index 0 is the empty string, which is what `n_strx == 0` means.
        Strtab {
            bytes: vec![0],
            map: FxHashMap::default(),
        }
    }
    fn intern(&mut self, name: &[u8]) -> u32 {
        if name.is_empty() {
            return 0;
        }
        if let Some(&off) = self.map.get(name) {
            return off;
        }
        let off = self.bytes.len() as u32;
        self.bytes.extend_from_slice(name);
        self.bytes.push(0);
        self.map.insert(name.to_vec(), off);
        off
    }
}

/// Can a section-based relocation of this type be corrected by plain integer
/// arithmetic on its field?
fn field_is_plain_integer(arch: Arch, rtype: u8) -> bool {
    match arch {
        // arm64 stores PAGE21/PAGEOFF12/BRANCH26 in instruction immediates.
        Arch::Arm64 => matches!(rtype, ARM64_RELOC_UNSIGNED | ARM64_RELOC_SUBTRACTOR),
        // Every x86-64 type that can appear without a symbol writes a plain
        // 4- or 8-byte value; GOT/TLV forms are symbol-only by definition.
        Arch::X86_64 => matches!(
            rtype,
            X86_64_RELOC_UNSIGNED
                | X86_64_RELOC_SIGNED
                | X86_64_RELOC_BRANCH
                | X86_64_RELOC_SUBTRACTOR
                | X86_64_RELOC_SIGNED_1
                | X86_64_RELOC_SIGNED_2
                | X86_64_RELOC_SIGNED_4
        ),
    }
}

fn is_subtractor(arch: Arch, rtype: u8) -> bool {
    match arch {
        Arch::Arm64 => rtype == ARM64_RELOC_SUBTRACTOR,
        Arch::X86_64 => rtype == X86_64_RELOC_SUBTRACTOR,
    }
}

/// Name of the symbol an `N_INDR` entry aliases: its `n_value` is a string
/// table offset, not an address.
fn indr_target<'a>(obj: &'a MachoObject, sym: &Nlist64) -> &'a [u8] {
    let base = obj.strtab_off + sym.n_value as usize;
    let end = obj.strtab_off + obj.strtab_len;
    if sym.n_value == 0 || base >= end {
        return b"";
    }
    let rest = &obj.data[base..end];
    let stop = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    &rest[..stop]
}

/// Bytes of one `__compact_unwind` record.
const CU_RECORD: u64 = 32;

/// Write the merged relocatable object.
pub fn write(
    output: &Path,
    objects: &mut [MachoObject],
    platform_version: (u32, u32, u32),
) -> Result<()> {
    let arch = objects
        .first()
        .and_then(|o| Arch::from_cputype(o.cputype))
        .ok_or_else(|| anyhow::anyhow!("no inputs, or unsupported Mach-O architecture"))?;
    for o in objects.iter() {
        if Arch::from_cputype(o.cputype) != Some(arch) {
            bail!(
                "{}: mixed or unsupported architecture (cputype {:#x})",
                o.name,
                o.cputype
            );
        }
    }

    // Cut every input into symbol-delimited atoms FIRST. This is what makes
    // leaving something out possible at all: placement below works in whole
    // sections, and after the cut an atom IS a section, so a definition that
    // loses the merge is dropped simply by never placing it.
    //
    // The pass is `--icf`'s, reused unchanged. It already solves the parts
    // that are easy to get wrong — only touching objects that promise
    // MH_SUBSECTIONS_VIA_SYMBOLS, leaving a section whole when a relocation
    // names it in a way an index remap could not follow, and repointing every
    // section-based relocation at the exact piece it meant.
    bald_macho_icf::split_atoms(objects);
    let objects: &[MachoObject] = objects;

    // --- Merge external symbols. -------------------------------------------
    let mut globals: Vec<Global> = Vec::new();
    let mut global_of: FxHashMap<&[u8], usize> = FxHashMap::default();
    // Weak definitions that LOST the merge — every reference now goes to the
    // winner, so nothing names their bodies. Which atoms those bodies are is
    // decided below; most are then left out of the output entirely.
    let mut demoted: Vec<(usize, usize)> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_ext() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() {
                continue;
            }
            let gi = match global_of.get(name) {
                Some(&g) => g,
                None => {
                    globals.push(Global {
                        name: name.to_vec(),
                        def: None,
                        def_weak: false,
                        common: None,
                        weak_ref: true,
                        out_index: 0,
                    });
                    global_of.insert(name, globals.len() - 1);
                    globals.len() - 1
                }
            };
            let g = &mut globals[gi];
            if sym.is_common() {
                let align = sym.comm_align();
                g.common = Some(match g.common {
                    Some((sz, al)) => (sz.max(sym.n_value), al.max(align)),
                    None => (sym.n_value, align),
                });
            } else if sym.is_undef() {
                if sym.n_desc & N_WEAK_REF == 0 {
                    g.weak_ref = false;
                }
            } else {
                // A definition: N_SECT, N_ABS or N_INDR.
                let weak = sym.is_weak_def();
                match g.def {
                    None => {
                        g.def = Some((oi, si));
                        g.def_weak = weak;
                    }
                    Some((pi, prev)) => match (g.def_weak, weak) {
                        // A strong definition replaces the weak one already
                        // held, which becomes the loser.
                        (true, false) => {
                            demoted.push((pi, prev));
                            g.def = Some((oi, si));
                            g.def_weak = false;
                        }
                        // Any weak definition arriving second loses, whether
                        // what it met was weak or strong.
                        (_, true) => demoted.push((oi, si)),
                        (false, false) => bail!(
                            "duplicate symbol '{}' in {} and {}",
                            String::from_utf8_lossy(name),
                            objects[pi].name,
                            obj.name,
                        ),
                    },
                }
            }
        }
    }

    // --- Decide what to leave out. -----------------------------------------
    //
    // An atom goes only if EVERY definition on it lost the merge. Atoms that
    // alias (a C++ destructor emitted as both D1 and D2 at one address) share
    // a section, and one surviving name is enough to keep it.
    let mut dropped: Vec<Vec<bool>> = objects
        .iter()
        .map(|o| vec![false; o.sections.len()])
        .collect();
    {
        let mut defs: Vec<Vec<u32>> = objects
            .iter()
            .map(|o| vec![0u32; o.sections.len()])
            .collect();
        let mut lost = defs.clone();
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sym) in obj.symbols.iter().enumerate() {
                if sym.is_stab() || !sym.is_defined_sect() {
                    continue;
                }
                if let Some(c) = obj
                    .sym_sect
                    .get(si)
                    .and_then(|&s| defs[oi].get_mut(s as usize))
                {
                    *c += 1;
                }
            }
        }
        for &(oi, si) in &demoted {
            if let Some(c) = objects[oi]
                .sym_sect
                .get(si)
                .and_then(|&s| lost[oi].get_mut(s as usize))
            {
                *c += 1;
            }
        }
        for oi in 0..objects.len() {
            for si in 0..objects[oi].sections.len() {
                dropped[oi][si] = defs[oi][si] > 0 && defs[oi][si] == lost[oi][si];
            }
        }
    }

    // `__compact_unwind` is a fixed array of 32-byte records the unwinder
    // walks in order, so it is never cut into atoms — which would leave a
    // record describing a function that is no longer here. Records are removed
    // individually instead, and that is the ONLY carving this mode does.
    //
    // Then the fixpoint: anything still pointed at by a section that survives
    // has to survive too. Being conservative here is what makes leaving atoms
    // out safe at all — the worst case is a duplicate that stays, never a
    // relocation that dangles. Removing records can free further atoms, so
    // the two run until neither changes.
    let carve_plan = |dropped: &[Vec<bool>]| -> FxHashMap<(usize, usize), Vec<bool>> {
        let mut carve: FxHashMap<(usize, usize), Vec<bool>> = FxHashMap::default();
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                if sec.sectname != "__compact_unwind" || dropped[oi][si] {
                    continue;
                }
                let n = (sec.size / CU_RECORD) as usize;
                let mut rm = vec![false; n];
                let mut any = false;
                for r in &sec.relocs {
                    if arch == Arch::Arm64 && r.r_type() == ARM64_RELOC_ADDEND {
                        continue;
                    }
                    if r.is_extern() {
                        continue;
                    }
                    let Some(t) = (r.symbolnum() as usize).checked_sub(1) else {
                        continue;
                    };
                    if dropped[oi].get(t) != Some(&true) {
                        continue;
                    }
                    let rec = (r.r_address as u64 / CU_RECORD) as usize;
                    if rec < n {
                        rm[rec] = true;
                        any = true;
                    }
                }
                if any {
                    carve.insert((oi, si), rm);
                }
            }
        }
        carve
    };
    let mut carve = carve_plan(&dropped);
    loop {
        let mut changed = false;
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                // A dropped section's relocations go with it, and so do those
                // inside a record being removed; neither keeps anything alive.
                if dropped[oi][si] {
                    continue;
                }
                let rm = carve.get(&(oi, si));
                for r in &sec.relocs {
                    if arch == Arch::Arm64 && r.r_type() == ARM64_RELOC_ADDEND {
                        continue;
                    }
                    if r.is_extern() {
                        continue;
                    }
                    if rm.is_some_and(|rm| {
                        rm.get((r.r_address as u64 / CU_RECORD) as usize) == Some(&true)
                    }) {
                        continue;
                    }
                    let Some(t) = (r.symbolnum() as usize).checked_sub(1) else {
                        continue;
                    };
                    if dropped[oi].get(t) == Some(&true) {
                        dropped[oi][t] = false;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
        carve = carve_plan(&dropped);
    }
    // The LSDAs of functions that are no longer here.
    //
    // Carving an unwind record above is what orphaned them, and an LSDA is
    // reachable ONLY through the unwind record for its function: it carries no
    // external symbol, so no later link can name it either. That is what makes
    // removing it safe in a mode that otherwise keeps everything — a partial
    // object must hold on to atoms nothing here references, because the link
    // that consumes it may. This one exception is stated narrowly and scoped
    // to `__gcc_except_tab` on purpose: the general form of the rule is
    // dead-stripping, which would silently drop the Objective-C metadata the
    // runtime finds by scanning rather than by reference.
    //
    // ld64 keeps exactly the referenced ones; so does this.
    {
        let mut referenced: Vec<Vec<bool>> = objects
            .iter()
            .map(|o| vec![false; o.sections.len()])
            .collect();
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                if dropped[oi][si] {
                    continue;
                }
                let rm = carve.get(&(oi, si));
                for r in &sec.relocs {
                    if arch == Arch::Arm64 && r.r_type() == ARM64_RELOC_ADDEND {
                        continue;
                    }
                    if rm.is_some_and(|rm| {
                        rm.get((r.r_address as u64 / CU_RECORD) as usize) == Some(&true)
                    }) {
                        continue;
                    }
                    // Both forms reach a section: a section-based relocation
                    // by index, and an extern one through the symbol it names
                    // — which for a local symbol is a reference to its atom.
                    let target = if r.is_extern() {
                        let s = r.symbolnum() as usize;
                        obj.symbols
                            .get(s)
                            .filter(|sym| sym.is_defined_sect())
                            .and_then(|_| obj.sym_sect.get(s).map(|&t| t as usize))
                    } else {
                        (r.symbolnum() as usize).checked_sub(1)
                    };
                    if let Some(f) = target.and_then(|t| referenced[oi].get_mut(t)) {
                        *f = true;
                    }
                }
            }
        }
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                if sec.sectname != "__gcc_except_tab"
                    || dropped[oi][si]
                    || referenced[oi][si]
                    || sec.flags & S_ATTR_NO_DEAD_STRIP != 0
                {
                    continue;
                }
                // An external definition here would contradict the reasoning
                // above — something outside this link could name it.
                let exported = obj.symbols.iter().enumerate().any(|(k, sym)| {
                    !sym.is_stab()
                        && sym.is_ext()
                        && sym.is_defined_sect()
                        && obj.sym_sect.get(k) == Some(&(si as u32))
                });
                if !exported {
                    dropped[oi][si] = true;
                }
            }
        }
    }

    // Records left in a section are what it contributes.
    let kept_size = |oi: usize, si: usize| -> u64 {
        let sec = &objects[oi].sections[si];
        match carve.get(&(oi, si)) {
            Some(rm) => sec.size - rm.iter().filter(|&&x| x).count() as u64 * CU_RECORD,
            None => sec.size,
        }
    };
    // Where a byte offset inside a section ends up once records are removed,
    // or None if it is inside one of them.
    let carved_off = |oi: usize, si: usize, off: u64| -> Option<u64> {
        let Some(rm) = carve.get(&(oi, si)) else {
            return Some(off);
        };
        let rec = (off / CU_RECORD) as usize;
        if rm.get(rec) == Some(&true) {
            return None;
        }
        Some(off - rm[..rec.min(rm.len())].iter().filter(|&&x| x).count() as u64 * CU_RECORD)
    };

    // C strings that another input already contributed byte for byte. The
    // section type IS the permission: `S_CSTRING_LITERALS` says the contents
    // are values, not objects with identities, and every linker on the
    // platform coalesces them — which is why `split_atoms` cuts such a section
    // at its terminators rather than at symbols it does not have.
    //
    // Nothing below has to know about it. A folded atom is given the SAME
    // placement as its representative instead of space of its own, and both
    // the symbols defined in it and the relocations aimed at it then resolve
    // through that placement to the surviving copy.
    let folds = bald_macho_icf::fold_literals(objects);

    // --- Bin input sections into merged output sections. -------------------
    let mut out: Vec<OutSect> = Vec::new();
    let mut by_name: FxHashMap<(String, String), usize> = FxHashMap::default();
    // First appearance of each segment, so its sections stay contiguous in
    // the output the way an assembler's do.
    let mut seg_seen: FxHashMap<String, usize> = FxHashMap::default();
    // place[obj][sect] = (output section, byte offset within it), or None for
    // an input section this mode drops.
    let mut place: Vec<Vec<Option<(usize, u64)>>> = Vec::with_capacity(objects.len());
    for (oi, obj) in objects.iter().enumerate() {
        let mut p = Vec::with_capacity(obj.sections.len());
        for (si, sec) in obj.sections.iter().enumerate() {
            // A definition that lost the merge, and that nothing surviving
            // points at. Its bytes simply never appear.
            if dropped[oi][si] {
                p.push(None);
                continue;
            }
            // DWARF does not concatenate. Its sections are full of offsets
            // into each OTHER section — `DW_AT_stmt_list` into `__debug_line`,
            // `DW_AT_str_offsets_base` into `__debug_str_offs`, the
            // `.debug_names` hash table into `__debug_str` — and only some of
            // those carry a relocation, so appending a second object's
            // debug info produces something llvm-dwarfdump rejects (502 bad
            // string offsets and 89 bad name hashes, when this dropped them
            // instead of merging).
            //
            // ld64 drops them too — but dropping them is only HALF of what
            // ld64 does, and on its own it destroys debuggability rather than
            // relocating it. The other half is the debug map emitted with the
            // symbol table below: stabs naming these original objects, which
            // still hold the DWARF. Merging it for real is dsymutil's job.
            if sec.segname == "__DWARF" {
                p.push(None);
                continue;
            }
            let key = (sec.segname.clone(), sec.sectname.clone());
            let idx = match by_name.get(&key) {
                Some(&i) => i,
                None => {
                    let next = seg_seen.len();
                    seg_seen.entry(sec.segname.clone()).or_insert(next);
                    out.push(OutSect {
                        segname: sec.segname.clone(),
                        sectname: sec.sectname.clone(),
                        flags: sec.flags,
                        align_pow2: sec.align_pow2,
                        size: 0,
                        addr: 0,
                        offset: 0,
                        zerofill: sec.is_zerofill(),
                        bytes: Vec::new(),
                        relocs: Vec::new(),
                    });
                    by_name.insert(key, out.len() - 1);
                    out.len() - 1
                }
            };
            let o = &mut out[idx];
            if o.flags & SECTION_TYPE != sec.flags & SECTION_TYPE {
                bail!(
                    "{}: section ({},{}) has type {:#x}, but an earlier input gave it {:#x}",
                    obj.name,
                    sec.segname,
                    sec.sectname,
                    sec.flags & SECTION_TYPE,
                    o.flags & SECTION_TYPE,
                );
            }
            // Attribute bits are a union: a section is pure-instructions if
            // any contributor's was, and so on.
            o.flags |= sec.flags & !SECTION_TYPE;
            o.align_pow2 = o.align_pow2.max(sec.align_pow2);
            // Share the representative's bytes when this is a literal some
            // earlier input already contributed. `fold_literals` picks the
            // first occurrence and this loop visits inputs in the same order,
            // so the representative is always placed before its duplicates.
            if let Some(&(roi, rsi)) = folds.get(&(oi, si)) {
                let placed = if roi == oi {
                    p.get(rsi).copied().flatten()
                } else {
                    place[roi][rsi]
                };
                if let Some((ridx, roff)) = placed {
                    // Same output section, and its offset must still satisfy
                    // THIS section's alignment — equal for `__cstring`, but
                    // not a thing to assume.
                    if ridx == idx && roff % (1u64 << sec.align_pow2) == 0 {
                        p.push(Some((ridx, roff)));
                        continue;
                    }
                }
            }
            let off = align_up(o.size, 1u64 << sec.align_pow2);
            o.size = off + kept_size(oi, si);
            p.push(Some((idx, off)));
        }
        place.push(p);
    }

    // --- Order the output sections and assign addresses. -------------------
    //
    // One segment holds everything, so zerofill sections must come last: the
    // segment's file contents stop at the first of them. Above that, sections
    // group by segment in the canonical order, which is what ld64 emits and
    // what keeps a `-r` output looking like an assembler's.
    let mut order: Vec<usize> = (0..out.len()).collect();
    order.sort_by_key(|&i| {
        (
            out[i].zerofill,
            bald_macho_core::seg_rank(&out[i].segname),
            seg_seen[&out[i].segname],
            i,
        )
    });
    if order.len() > 255 {
        // nlist_64.n_sect is a byte, so a symbol could not name section 256.
        bail!(
            "-r output would have {} sections; the limit is 255",
            order.len()
        );
    }
    // out_number[i] = 1-based section number of output section i.
    let mut out_number = vec![0u32; out.len()];
    for (n, &i) in order.iter().enumerate() {
        out_number[i] = n as u32 + 1;
    }
    let mut addr = 0u64;
    let mut max_align = 3u32; // the load commands are 8-byte shapes regardless
    for &i in &order {
        let s = &mut out[i];
        addr = align_up(addr, 1u64 << s.align_pow2);
        s.addr = addr;
        addr += s.size;
        max_align = max_align.max(s.align_pow2);
        if !s.zerofill {
            s.bytes = vec![0u8; s.size as usize];
        }
    }
    let vmsize = addr;
    let filesize = order
        .iter()
        .rev()
        .find(|&&i| !out[i].zerofill)
        .map(|&i| out[i].addr + out[i].size)
        .unwrap_or(0);

    // --- Section contents. -------------------------------------------------
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let Some((idx, off)) = place[oi][si] else {
                continue;
            };
            if out[idx].zerofill {
                continue;
            }
            let bytes = obj.section_bytes(sec);
            let dst = off as usize;
            let Some(rm) = carve.get(&(oi, si)) else {
                out[idx].bytes[dst..dst + bytes.len()].copy_from_slice(bytes);
                continue;
            };
            // Carved: copy the records that stay, in order.
            let mut w = dst;
            for (k, &gone) in rm.iter().enumerate() {
                if gone {
                    continue;
                }
                let s = k * CU_RECORD as usize;
                let Some(rec) = bytes.get(s..s + CU_RECORD as usize) else {
                    continue;
                };
                out[idx].bytes[w..w + rec.len()].copy_from_slice(rec);
                w += rec.len();
            }
        }
    }

    // --- Build the output symbol table. ------------------------------------
    //
    // Locals first, then externals, which is the order every assembler emits
    // and the only one an LC_DYSYMTAB could describe. (ld64's own `-r` output
    // carries no LC_DYSYMTAB, and neither does this one — there is nothing
    // indirect in an object to describe — but the grouping costs nothing.)
    let mut strtab = Strtab::new();
    let mut syms: Vec<Nlist64> = Vec::new();
    // sym_map[obj][sym] = output index, or u32::MAX for a dropped symbol.
    let mut sym_map: Vec<Vec<u32>> = Vec::with_capacity(objects.len());

    // Where a defined symbol lands: its output section number and value.
    let located = |oi: usize, si: usize, sym: &Nlist64| -> Option<(u8, u64)> {
        let isect = *objects[oi].sym_sect.get(si)? as usize;
        let sec = objects[oi].sections.get(isect)?;
        let (idx, off) = (*place[oi].get(isect)?)?;
        // The symbol's offset inside its input section, which the assembler
        // recorded as an address in the object's own space.
        let within = carved_off(oi, isect, sym.n_value.wrapping_sub(sec.addr))?;
        Some((out_number[idx] as u8, out[idx].addr + off + within))
    };

    // --- The debug map, first of all. --------------------------------------
    //
    // Dropping the `__DWARF` sections above is only half of what ld64 does,
    // and on its own it destroys debuggability rather than relocating it. The
    // other half is this: stabs naming each ORIGINAL object (`N_OSO`) and the
    // source it was built from (`N_SO`), with an `N_FUN` pair per function
    // giving the address it landed at HERE. `dsymutil` follows those back to
    // the .o files, which still hold the DWARF.
    //
    // Measured, the difference is total. A program linked through a partial
    // object that carried this reports two entries under
    // `dsymutil -dump-debug-map` and yields full line tables; through one that
    // did not, zero entries and no debug info at all.
    //
    // First in the table because that is where ld64 puts them, and because
    // stabs count as local symbols to anything reading the grouping.
    let oso_cwd = std::env::current_dir().ok();
    for (oi, obj) in objects.iter().enumerate() {
        if !obj.sections.iter().any(|s| s.segname == "__DWARF") {
            continue;
        }
        // Where the compile unit says it came from; the object's own path is
        // a serviceable stand-in when the DWARF cannot be read.
        //
        // Three N_SO entries open a unit, as ld64 writes them: an empty one,
        // then the directory (trailing slash included), then the base name.
        let src = bald_macho_debug::dwarf_source_path(obj).unwrap_or_else(|| obj.name.clone());
        syms.push(Nlist64 {
            n_strx: 0,
            n_type: N_SO,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        });
        let (dir, base) = match src.rfind('/') {
            Some(k) => (&src[..k + 1], &src[k + 1..]),
            None => ("", src.as_str()),
        };
        if !dir.is_empty() {
            let strx = strtab.intern(dir.as_bytes());
            syms.push(Nlist64 {
                n_strx: strx,
                n_type: N_SO,
                n_sect: 0,
                n_desc: 0,
                n_value: 0,
            });
        }
        let strx = strtab.intern(base.as_bytes());
        syms.push(Nlist64 {
            n_strx: strx,
            n_type: N_SO,
            n_sect: 0,
            n_desc: 0,
            n_value: 0,
        });
        // N_OSO names the object to read DWARF from. Its value is a timestamp
        // ld64 uses to detect a stale object; 0 disables that check, which is
        // what keeps the output reproducible.
        let oso = oso_cwd.as_deref().map_or_else(
            || bald_macho_debug::oso_path(&obj.name),
            |cwd| bald_macho_debug::oso_path_from_cwd(&obj.name, cwd),
        );
        let strx = strtab.intern(oso.as_bytes());
        syms.push(Nlist64 {
            n_strx: strx,
            n_type: N_OSO,
            n_sect: 0,
            n_desc: 1,
            n_value: 0,
        });

        // One entry per defined symbol, mapping it to where it landed. A
        // function needs its SIZE too, as a second N_FUN with an empty name.
        // After atom splitting the atom IS the section, so its size is the
        // function's — no gap-to-the-next-symbol guess needed.
        let mut by_sect: FxHashMap<usize, Vec<(u64, usize)>> = FxHashMap::default();
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l") {
                continue;
            }
            by_sect
                .entry(obj.sym_sect[syi] as usize)
                .or_default()
                .push((sym.n_value, syi));
        }
        let mut sects: Vec<usize> = by_sect.keys().copied().collect();
        sects.sort_unstable();
        for si in sects {
            let Some(in_sec) = obj.sections.get(si) else {
                continue;
            };
            let mut group = by_sect.remove(&si).unwrap_or_default();
            group.sort_unstable();
            let is_code = in_sec.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
            for (k, &(value, syi)) in group.iter().enumerate() {
                let sym = &obj.symbols[syi];
                // A definition that was left out has no address to name.
                let Some((n_sect, addr)) = located(oi, syi, sym) else {
                    continue;
                };
                let name = strtab.intern(obj.sym_name(sym));
                if is_code {
                    let end = group
                        .get(k + 1)
                        .map(|&(v, _)| v)
                        .unwrap_or(in_sec.addr + in_sec.size);
                    // N_BNSYM/N_ENSYM bracket the pair, both carrying the
                    // function's ADDRESS (not its end — that is what ld64
                    // writes). They are not decoration: ld64's own reader
                    // segfaulted on a debug map that had the N_FUN entries
                    // without them.
                    syms.push(Nlist64 {
                        n_strx: 0,
                        n_type: N_BNSYM,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                    syms.push(Nlist64 {
                        n_strx: name,
                        n_type: N_FUN,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                    syms.push(Nlist64 {
                        n_strx: 0,
                        n_type: N_FUN,
                        n_sect: 0,
                        n_desc: 0,
                        n_value: end.saturating_sub(value),
                    });
                    syms.push(Nlist64 {
                        n_strx: 0,
                        n_type: N_ENSYM,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                } else if sym.is_ext() {
                    syms.push(Nlist64 {
                        n_strx: name,
                        n_type: N_GSYM,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                }
            }
        }
        // Closes the compile unit.
        syms.push(Nlist64 {
            n_strx: 0,
            n_type: N_SO,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        });
    }

    for (oi, obj) in objects.iter().enumerate() {
        let mut map = vec![u32::MAX; obj.symbols.len()];
        for (si, sym) in obj.symbols.iter().enumerate() {
            // Stabs describe a debug map into files this object was built
            // from; their values are addresses that partial linking moves and
            // that only a final link can make meaningful. Dropping them is
            // what ld64 does too.
            if sym.is_stab() || sym.is_ext() {
                continue;
            }
            let mut n = *sym;
            n.n_strx = strtab.intern(obj.sym_name(sym));
            n.n_desc &= !N_WEAK_REF;
            match sym.n_type_field() {
                N_SECT => {
                    let Some((sect, value)) = located(oi, si, sym) else {
                        continue;
                    };
                    n.n_sect = sect;
                    n.n_value = value;
                }
                N_ABS => n.n_sect = 0,
                // A local undefined symbol is not a thing; anything else here
                // (N_INDR without N_EXT) has no meaning to a later link.
                _ => continue,
            }
            map[si] = syms.len() as u32;
            syms.push(n);
        }
        sym_map.push(map);
    }
    // Losers whose atom SURVIVED — because something still pointed at it, or
    // because its section could not be cut (no MH_SUBSECTIONS_VIA_SYMBOLS, or
    // a relocation named it in a way that pinned it whole). Those bodies are
    // still here, so they get a LOCAL symbol: under MH_SUBSECTIONS_VIA_SYMBOLS
    // a subsection starts at a symbol, and without one the body fuses onto the
    // atom before it and no later -dead_strip can remove it.
    //
    // Deliberately NOT entered into `sym_map`: references keep going to the
    // winner, which is what makes these bodies dead in the first place.
    // `located` returns None for the ones that were left out, which is how
    // they are skipped here.
    for &(oi, si) in &demoted {
        let sym = &objects[oi].symbols[si];
        let Some((sect, value)) = located(oi, si, sym) else {
            continue;
        };
        syms.push(Nlist64 {
            n_strx: strtab.intern(objects[oi].sym_name(sym)),
            // Local, and never dead-strip-exempt: the whole point is that a
            // final link may drop it.
            n_type: N_SECT,
            n_sect: sect,
            n_desc: 0,
            n_value: value,
        });
    }

    for g in &mut globals {
        g.out_index = syms.len() as u32;
        let strx = strtab.intern(&g.name);
        let n = match g.def {
            Some((oi, si)) => {
                let sym = &objects[oi].symbols[si];
                let mut n = *sym;
                n.n_strx = strx;
                n.n_desc &= !N_WEAK_REF;
                match sym.n_type_field() {
                    N_SECT => match located(oi, si, sym) {
                        Some((sect, value)) => {
                            n.n_sect = sect;
                            n.n_value = value;
                        }
                        None => {
                            n.n_type = N_UNDF | N_EXT;
                            n.n_sect = 0;
                            n.n_value = 0;
                        }
                    },
                    N_ABS => n.n_sect = 0,
                    N_INDR => {
                        // n_value is a string offset, not an address: the
                        // target name has to be re-interned or it would point
                        // into the merged table at random.
                        let target = indr_target(&objects[oi], sym);
                        n.n_sect = 0;
                        n.n_value = strtab.intern(target) as u64;
                    }
                    _ => {
                        n.n_sect = 0;
                        n.n_value = 0;
                    }
                }
                n
            }
            None => match g.common {
                // A common stays common: which section it is allocated in is
                // the final link's decision, not this one's.
                Some((size, align)) => Nlist64 {
                    n_strx: strx,
                    n_type: N_UNDF | N_EXT,
                    n_sect: 0,
                    n_desc: (align as u16) << 8,
                    n_value: size,
                },
                None => Nlist64 {
                    n_strx: strx,
                    n_type: N_UNDF | N_EXT,
                    n_sect: 0,
                    n_desc: if g.weak_ref { N_WEAK_REF } else { 0 },
                    n_value: 0,
                },
            },
        };
        syms.push(n);
    }
    // Now that every global has an output index, point each object's external
    // symbols at the merged entry.
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_ext() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() {
                continue;
            }
            if let Some(&gi) = global_of.get(name) {
                sym_map[oi][si] = globals[gi].out_index;
            }
        }
    }

    // --- Rewrite relocations. ----------------------------------------------
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let Some((idx, base)) = place[oi][si] else {
                continue;
            };
            for r in &sec.relocs {
                // A relocation inside a record being removed goes with it.
                let Some(within) = carved_off(oi, si, r.r_address as u64) else {
                    continue;
                };
                let addr = base + within;
                // How far the FIELD itself moved, which for a pc-relative
                // relocation is subtracted from what it holds. Computed per
                // relocation, not per section, because removing a record ahead
                // of it moves it further than the section's own placement did.
                let self_delta =
                    (out[idx].addr + addr).wrapping_sub(sec.addr.wrapping_add(r.r_address as u64));
                let Ok(r_address) = i32::try_from(addr) else {
                    bail!(
                        "-r output section ({},{}) exceeds 2 GiB; relocation offsets \
                         cannot address it",
                        sec.segname,
                        sec.sectname,
                    );
                };
                let rtype = r.r_type();
                // ARM64_RELOC_ADDEND is not a relocation against anything: it
                // carries the addend for the NEXT entry in `r_symbolnum`, the
                // same field a section-based relocation uses for its section
                // index. Renumbering it would turn the addend into garbage.
                if arch == Arch::Arm64 && rtype == ARM64_RELOC_ADDEND {
                    out[idx].relocs.push(RelocationInfo {
                        r_address,
                        r_info: r.r_info,
                    });
                    continue;
                }
                if r.is_extern() {
                    let s = r.symbolnum() as usize;
                    let new = sym_map[oi].get(s).copied().unwrap_or(u32::MAX);
                    if new == u32::MAX {
                        bail!(
                            "{}: relocation in ({},{}) names symbol {s}, which the merged \
                             object has no entry for",
                            obj.name,
                            sec.segname,
                            sec.sectname,
                        );
                    }
                    if new > 0x00ff_ffff {
                        bail!("-r output has more than 2^24 symbols");
                    }
                    let r_info = (r.r_info & 0xff00_0000) | new;
                    out[idx].relocs.push(RelocationInfo { r_address, r_info });
                    continue;
                }
                // Section-based: renumber the target and move the value the
                // field holds along with the section it names.
                let Some(tsi) = (r.symbolnum() as usize).checked_sub(1) else {
                    bail!(
                        "{}: section-based relocation in ({},{}) names section 0",
                        obj.name,
                        sec.segname,
                        sec.sectname,
                    );
                };
                let Some(tsec) = obj.sections.get(tsi) else {
                    bail!(
                        "{}: section-based relocation in ({},{}) names section {}, \
                         which does not exist",
                        obj.name,
                        sec.segname,
                        sec.sectname,
                        tsi + 1,
                    );
                };
                if !field_is_plain_integer(arch, rtype) {
                    bail!(
                        "{}: section-based relocation type {rtype} in ({},{}) is not \
                         supported by -r; its addend is encoded in instruction bits \
                         and cannot be rebased",
                        obj.name,
                        sec.segname,
                        sec.sectname,
                    );
                }
                // The correction below is one delta for the whole target
                // section, which only holds because nothing carved is ever a
                // target — `__compact_unwind` is walked by the unwinder, not
                // pointed at. Said out loud rather than assumed.
                if carve.contains_key(&(oi, tsi)) {
                    bail!(
                        "{}: a relocation in ({},{}) points into ({},{}), whose records -r \
                         removes individually",
                        obj.name,
                        sec.segname,
                        sec.sectname,
                        tsec.segname,
                        tsec.sectname,
                    );
                }
                let Some((tidx, toff)) = place[oi][tsi] else {
                    bail!(
                        "{}: relocation in ({},{}) points into ({},{}), which -r drops",
                        obj.name,
                        sec.segname,
                        sec.sectname,
                        tsec.segname,
                        tsec.sectname,
                    );
                };
                let target_delta = (out[tidx].addr + toff).wrapping_sub(tsec.addr);
                let field = addr as usize;
                let width = r.field_width();
                if out[idx].zerofill || field + width > out[idx].bytes.len() {
                    bail!(
                        "{}: relocation at {:#x} in ({},{}) is outside the section",
                        obj.name,
                        r.r_address,
                        sec.segname,
                        sec.sectname,
                    );
                }
                let mut v = bald_macho_core::read_field(&out[idx].bytes, field, width);
                if is_subtractor(arch, rtype) {
                    v = v.wrapping_sub(target_delta);
                } else {
                    v = v.wrapping_add(target_delta);
                }
                if r.pcrel() {
                    v = v.wrapping_sub(self_delta);
                }
                bald_macho_core::write_field(&mut out[idx].bytes, field, width, v);
                let r_info = (r.r_info & 0xff00_0000) | out_number[tidx];
                out[idx].relocs.push(RelocationInfo { r_address, r_info });
            }
        }
    }

    // --- Load commands. ----------------------------------------------------
    //
    // LC_LINKER_OPTION is the one input command worth carrying forward: it is
    // how `swiftc` names the runtime libraries a link needs, and a partial
    // object that dropped them would leave the final link with undefined
    // `__swift_FORCE_LOAD_$_*` symbols and no way to know why.
    let mut linker_options: Vec<Vec<String>> = Vec::new();
    {
        let mut seen: rustc_hash::FxHashSet<Vec<String>> = Default::default();
        for obj in objects {
            for opt in &obj.linker_options {
                if seen.insert(opt.clone()) {
                    linker_options.push(opt.clone());
                }
            }
        }
    }
    let linker_option_size = |opt: &[String]| -> u32 {
        let strings: usize = opt.iter().map(|s| s.len() + 1).sum();
        bald_macho_core::align_u32(12 + strings as u32, 8)
    };

    let seg_cmd_size = 72 + 80 * out.len() as u32;
    let lo_size: u32 = linker_options.iter().map(|o| linker_option_size(o)).sum();
    let sizeofcmds = seg_cmd_size + BUILD_VERSION_CMD_SIZE + SYMTAB_CMD_SIZE + lo_size;
    let ncmds = 3 + linker_options.len() as u32;

    let header_end = 32 + sizeofcmds as u64;
    let data_start = align_up(header_end, 1u64 << max_align);
    for &i in &order {
        if !out[i].zerofill {
            let off = data_start + out[i].addr;
            out[i].offset = u32::try_from(off).map_err(|_| {
                anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets")
            })?;
        }
    }
    let mut cursor = data_start + filesize;
    cursor = align_up(cursor, 8);
    let mut reloff = vec![0u32; out.len()];
    for &i in &order {
        if out[i].relocs.is_empty() {
            continue;
        }
        reloff[i] = u32::try_from(cursor).map_err(|_| {
            anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets")
        })?;
        cursor += out[i].relocs.len() as u64 * 8;
    }
    let symoff = align_up(cursor, 8);
    let stroff = symoff + syms.len() as u64 * 16;
    let total = stroff + strtab.bytes.len() as u64;
    let symoff = u32::try_from(symoff)
        .map_err(|_| anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets"))?;
    let stroff = u32::try_from(stroff)
        .map_err(|_| anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets"))?;

    let mut buf = vec![0u8; total as usize];

    // Header. MH_SUBSECTIONS_VIA_SYMBOLS is a promise about every byte of the
    // output, so it survives only if every input made it.
    let subsections = !objects.is_empty()
        && objects
            .iter()
            .all(|o| o.flags & MH_SUBSECTIONS_VIA_SYMBOLS != 0);
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: arch.cputype(),
        // Preserved, not recomputed: arm64e is a different pointer ABI from
        // arm64 and the distinction lives only in this field.
        cpusubtype: objects[0].cpusubtype,
        filetype: MH_OBJECT,
        ncmds,
        sizeofcmds,
        flags: if subsections {
            MH_SUBSECTIONS_VIA_SYMBOLS
        } else {
            0
        },
        reserved: 0,
    };
    let mut off = 0usize;
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&header));

    // One anonymous LC_SEGMENT_64 holding every section, as an object file has.
    let seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: seg_cmd_size,
        segname: [0u8; 16],
        vmaddr: 0,
        vmsize,
        fileoff: data_start,
        filesize,
        maxprot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        initprot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        nsects: out.len() as u32,
        flags: 0,
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&seg));
    for &i in &order {
        let s = &out[i];
        let sect = Section64 {
            sectname: to_name16(&s.sectname),
            segname: to_name16(&s.segname),
            addr: s.addr,
            size: s.size,
            offset: s.offset,
            align: s.align_pow2,
            reloff: reloff[i],
            nreloc: s.relocs.len() as u32,
            flags: s.flags,
            // reserved1/2 index the indirect symbol table for stub and
            // pointer sections. A relocatable object has no such tables, and
            // an input's indices would name entries that no longer exist.
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
        };
        bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&sect));
    }

    let (platform, minos, sdk) = platform_version;
    let bv = BuildVersionCommand {
        cmd: LC_BUILD_VERSION,
        cmdsize: BUILD_VERSION_CMD_SIZE,
        platform,
        minos,
        sdk,
        ntools: 0,
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&bv));

    for opt in &linker_options {
        let cmdsize = linker_option_size(opt);
        bald_macho_core::put(&mut buf, &mut off, &LC_LINKER_OPTION.to_le_bytes());
        bald_macho_core::put(&mut buf, &mut off, &cmdsize.to_le_bytes());
        bald_macho_core::put(&mut buf, &mut off, &(opt.len() as u32).to_le_bytes());
        let start = off;
        for s in opt {
            bald_macho_core::put(&mut buf, &mut off, s.as_bytes());
            bald_macho_core::put(&mut buf, &mut off, &[0]);
        }
        off = start + (cmdsize as usize - 12);
    }

    let symtab = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: SYMTAB_CMD_SIZE,
        symoff,
        nsyms: syms.len() as u32,
        stroff,
        strsize: strtab.bytes.len() as u32,
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&symtab));
    debug_assert_eq!(off, 32 + sizeofcmds as usize);

    // Contents, relocations, symbols, strings.
    for &i in &order {
        let s = &out[i];
        if !s.zerofill {
            let o = s.offset as usize;
            buf[o..o + s.bytes.len()].copy_from_slice(&s.bytes);
        }
        // Written outside the zerofill check: a zerofill section holds no
        // bytes but its `nreloc`/`reloff` were still counted above, so
        // skipping it here would leave a header pointing at zeros.
        if !s.relocs.is_empty() {
            let r = reloff[i] as usize;
            let bytes: &[u8] = bytemuck::cast_slice(&s.relocs);
            buf[r..r + bytes.len()].copy_from_slice(bytes);
        }
    }
    let sym_bytes: &[u8] = bytemuck::cast_slice(&syms);
    buf[symoff as usize..symoff as usize + sym_bytes.len()].copy_from_slice(sym_bytes);
    buf[stroff as usize..stroff as usize + strtab.bytes.len()].copy_from_slice(&strtab.bytes);

    std::fs::write(output, &buf)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", output.display()))?;
    Ok(())
}
