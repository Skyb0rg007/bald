//! Relocation classification around the per-file relocation scan (whose
//! dispatch to each target lives in `bald-layout-dyn-scan`): relaxation
//! decisions (GOTPCREL, TLS GD/LD/DESC), preemptibility-aware target
//! predicates, and GOT/IPLT/import demand collection. Shared by the layout
//! and output crates so the counting and apply passes agree exactly.

use anyhow::{Result, bail};
use bald_elf_types::{
    Arch, R_386_PC32, R_386_SIZE32, R_AARCH64_JUMP26, R_X86_64_PC32, R_X86_64_PLT32,
    R_X86_64_SIZE32, R_X86_64_SIZE64, SHF_EXECINSTR, SHF_WRITE, STT_GNU_IFUNC, STT_SECTION,
};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{
    DynamicSymbolId, FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, ObjectFile,
    SectionRelocationId, SymbolId, SymbolValue,
};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::{CopyRelocation, DynamicMetadata, DynsymMap, GlobalSet, PltSlotId};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_NOTEXT_WORD, GF_RELAXABLE,
    GF_UNDEFINED_WEAK, target_of,
};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
pub struct BaseRelativeDynamic<'a> {
    pub preemptible: &'a GlobalSet,
    pub shared: bool,
    pub plt_map: &'a FxHashMap<GlobalId, PltSlotId>,
    pub copies: &'a [CopyRelocation],
}
/// The PLT entries that are their functions' addresses, for the targets
/// whose other entries are not (none on ppc64, the canonical ones on ppc32,
/// x86-64, AArch64 and RISC-V, where an executable's call-only imports, or
/// ones only writable data points at, get plain entries).
pub fn canonical_plts(
    arch: Arch,
    metadata: Option<&DynamicMetadata>,
) -> FxHashMap<GlobalId, PltSlotId> {
    match metadata {
        Some(info) if plain_plts(arch) => (info.plt_map.iter())
            .filter(|(global, _)| info.canonical_plts.contains(global))
            .map(|(&global, &slot)| (global, slot))
            .collect(),
        _ => FxHashMap::default(),
    }
}
/// Targets on which an executable's PLT entry is its function's address
/// only when canonical (ppc64's never are).
pub fn plain_plts(arch: Arch) -> bool {
    matches!(
        arch,
        Arch::Ppc32 | Arch::X86_64 | Arch::X86 | Arch::S390x | Arch::Sparc64 | Arch::M68k
    ) || arch.is_aarch64()
        || arch.is_loongarch()
        || arch.is_riscv()
        || arch.is_arm()
        || arch.is_sh4()
}
/// Build the per-global flag array used by relocation scanning.
pub fn build_global_flags(
    files: &[FileRef],
    resolution: &Resolution,
    preemptible: &GlobalSet,
    // The flags of a weak undefined symbol left for a runtime loader to bind
    // (GF_INTERPOSABLE | GF_UNDEFINED_WEAK, and GF_NOTEXT_WORD), 0 for none:
    // a loader binds them only if there is one — a shared library or an
    // executable linked against one, not a static link or a static PIE —
    // and `-z nodynamic-undefined-weak` did not say no.
    loader_weak: u8,
    loader_strong_undefs: bool,
) -> Vec<u8> {
    let ahead_on = bald_parallel_write::prefetch_ahead();
    resolution
        .globals
        .par_iter()
        .enumerate()
        .map(|(g, glob)| {
            if ahead_on {
                prefetch_definition(files, &resolution.globals, g);
            }
            let preempt = preemptible.contains(&GlobalId::from_usize_unchecked(g));
            let mut f = 0u8;
            match glob.def {
                Definition::Dynamic { .. } => f |= GF_DYNAMIC,
                Definition::Section(r) => {
                    let s = &files[r.file.index()].symbols[r.sym.index()];
                    if !s.is_abs() {
                        f |= GF_BASE_REL;
                    }
                    // A preemptible IFUNC is reached through the GOT like any
                    // interposable function; only one bound here gets a stub.
                    if s.sym_type() == STT_GNU_IFUNC && !preempt {
                        f |= GF_IFUNC;
                    }
                    if !preempt {
                        f |= GF_RELAXABLE;
                    }
                }
                // A script's fixed value is fixed like --defsym's.
                Definition::LinkerDefined if absolute_assigned(resolution, g) => {}
                Definition::Common { .. } | Definition::LinkerDefined => {
                    f |= GF_BASE_REL;
                    if !preempt {
                        f |= GF_RELAXABLE;
                        if matches!(glob.def, Definition::LinkerDefined)
                            && resolution
                                .script_symbol(GlobalId::from_usize_unchecked(g))
                                .is_some_and(|symbol| symbol.sym_type == STT_GNU_IFUNC)
                        {
                            f |= GF_IFUNC;
                        }
                    }
                }
                // With a loader in the picture some other object may define
                // a weak undefined symbol, which is how `__gmon_start__` and
                // the `_ITM_*` hooks work. Hidden/protected/internal weak
                // undefineds are locally bound to zero; only a
                // default-visible weak name can be supplied by the
                // process-wide dynamic scope.
                Definition::WeakUndef
                    if loader_weak != 0
                        && glob.visibility() == 0
                        && (loader_strong_undefs || glob.strong_ref.is_none()) =>
                {
                    f |= loader_weak
                }
                Definition::WeakUndef => f |= GF_UNDEFINED_WEAK,
                Definition::Absolute { .. }
                | Definition::DeferredUndef
                | Definition::DiscardedCommon { .. } => {}
            }
            if f & GF_DYNAMIC != 0 || preempt {
                f |= GF_INTERPOSABLE;
            }
            f
        })
        .collect()
}
/// A walk over globals reads each section definition's input symbol behind
/// its object's (scattered) symbol-table field: fetch that field 24 globals
/// ahead and, once it is cached, the symbol 12 ahead.
#[inline(always)]
fn prefetch_definition(files: &[FileRef], globals: &[bald_resolve_types::Global], g: usize) {
    let definition = |ahead: usize| match globals.get(g + ahead)?.def {
        Definition::Section(reference) => Some((files.get(reference.file.index())?, reference)),
        _ => None,
    };
    if let Some((object, _)) = definition(24) {
        bald_parallel_write::prefetch_read(&object.symbols);
    }
    if let Some((object, reference)) = definition(12)
        && let Some(symbol) = object.symbols.get(reference.sym.index())
    {
        bald_parallel_write::prefetch_read(symbol);
    }
}
/// Did a script assign this linker-defined global a value that does not
/// move with the image?
fn absolute_assigned(resolution: &Resolution, global: usize) -> bool {
    let global = GlobalId::from_usize_unchecked(global);
    resolution.absolute_assigned.binary_search(&global).is_ok()
}

/// Does this global's resolved value slide with the image base? Decides
/// R_X86_64_RELATIVE emission in PIE — must give identical answers in the
/// scan (counting) and apply (emitting) passes.
pub fn base_relative_global(
    files: &[FileRef],
    resolution: &Resolution,
    dynamic: Option<BaseRelativeDynamic<'_>>,
    gidx: GlobalId,
) -> bool {
    // A preemptible export's address is chosen by the loader (it may be
    // interposed): a symbolic dynamic relocation binds it, never RELATIVE.
    if dynamic.is_some_and(|d| d.preemptible.contains(&gidx)) {
        return false;
    }
    match resolution.globals[gidx.index()].def {
        Definition::Section(r) => !files[r.file.index()].symbols[r.sym.index()].is_abs(),
        Definition::LinkerDefined => !absolute_assigned(resolution, gidx.index()),
        Definition::Common { .. } => true,
        // An absolute --defsym value is fixed, like SHN_ABS: not base-relative.
        Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::DiscardedCommon { .. } => false,
        // Canonical PLT and COPY addresses are image-relative; GLOB_DAT
        // slots are loader-filled instead. In a shared library an import is
        // never baked in as a canonical address — a 64-bit reference becomes a
        // symbolic dynamic relocation so pointer equality holds process-wide.
        Definition::Dynamic { .. } => dynamic.is_some_and(|d| {
            !d.shared
                && (d.plt_map.contains_key(&gidx)
                    || d.copies.iter().any(|copy| copy.global == gidx))
        }),
    }
}

/// Does a relocation target slide with the image base, using the final dense
/// global flags produced after dynamic layout settled canonical PLT/COPY and
/// preemption decisions?
#[inline]
pub fn base_relative_target_cached(
    obj: &ObjectFile,
    resolution: &Resolution,
    global_flags: &[u8],
    target: InputSymbolId,
) -> bool {
    let i = target.sym.index();
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
        global_flags[gidx.index()] & GF_BASE_REL != 0
    } else {
        let sym = &obj.symbols[i];
        !sym.is_undef() && !sym.is_abs()
    }
}

/// [`base_relative_target_cached`] for an absolute site of type `rtype`:
/// a [`size_site`] never is, though its symbol may be (the executable's copy
/// or canonical PLT entry of a shared library's symbol). Only such a symbol
/// costs the type test. An x86 IFUNC word with an addend is the `.iplt`
/// stub's address plus it, as in lld: IRELATIVE would call resolver+A.
#[inline(always)]
pub fn base_relative_site(
    obj: &ObjectFile,
    resolution: &Resolution,
    global_flags: &[u8],
    target: InputSymbolId,
    arch: Arch,
    (rtype, addend): (u32, i64),
) -> bool {
    let i = target.sym.index();
    if i >= obj.symbols.len()
        || bald_reloc_scan::tp_word(arch, rtype)
        || matches!(arch, Arch::X86 | Arch::X86_64)
            && irelative_site(obj, resolution, global_flags, target).is_some()
            && addend == 0
    {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
        let flags = global_flags[gidx.index()];
        flags & GF_BASE_REL != 0 && (flags & GF_DYNAMIC == 0 || !loader_type_site(arch, rtype))
    } else {
        let sym = &obj.symbols[i];
        !sym.is_undef() && !sym.is_abs()
    }
}

/// This image's own IFUNC: a PIC x86 address word takes the resolver's
/// answer from an IRELATIVE record, and a GOT reference reuses its `.igot`
/// slot. This keeps function addresses equal across aliases and modules.
#[inline]
pub fn irelative_site(
    obj: &ObjectFile,
    resolution: &Resolution,
    global_flags: &[u8],
    target: InputSymbolId,
) -> Option<GotTarget> {
    let i = target.sym.index();
    let sym = obj.symbols.get(i)?;
    if i >= obj.first_global {
        let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
        let flags = global_flags[gidx.index()];
        (flags & GF_IFUNC != 0 && flags & GF_BASE_REL != 0).then(|| GotTarget::global(gidx))
    } else {
        (sym.sym_type() == STT_GNU_IFUNC && !sym.is_undef())
            .then(|| GotTarget::local(target.file, target.sym))
    }
}

/// Does a reference to this global bind through the loader: its definition
/// lives in a DSO, or it is a preemptible export of this shared library?
#[inline]
fn is_interposable(resolution: &Resolution, preemptible: &GlobalSet, gidx: GlobalId) -> bool {
    matches!(
        resolution.globals[gidx.index()].def,
        Definition::Dynamic { .. }
    ) || preemptible.contains(&gidx)
}

/// The global a relocation target names if references to it must stay
/// loader-mediated (PLT / GLOB_DAT / symbolic reloc).
pub fn interposable_gidx(
    obj: &ObjectFile,
    resolution: &Resolution,
    preemptible: &GlobalSet,
    target: InputSymbolId,
) -> Option<GlobalId> {
    let i = target.sym.index();
    if i < obj.first_global || i >= obj.symbols.len() {
        return None;
    }
    let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
    is_interposable(resolution, preemptible, gidx).then_some(gidx)
}

/// The global an absolute word names if the loader binds the word by name:
/// an interposable one (`interposable_gidx`), or, in writable data, a weak
/// reference nothing defines that is left to the loader (GF_INTERPOSABLE),
/// such as crtstuff's `_ITM_*` hooks in ppc64 `.toc` words, as lld leaves
/// it (in read-only sections too under `-z notext`, `GF_NOTEXT_WORD`).
/// Non-PIC code's own words stay the link-time zero, and so do all of an
/// x86-64 or RISC-V position-dependent executable's (`weak_words` false), as
/// in GNU ld and LLD 23 (glibc's RISC-V loader would leave such a word 0).
pub fn symbolic_word_gidx(
    obj: &ObjectFile,
    resolution: &Resolution,
    (preemptible, global_flags): (&GlobalSet, &[u8]),
    section: usize,
    target: InputSymbolId,
    weak_words: bool,
) -> Option<GlobalId> {
    let i = target.sym.index();
    if i < obj.first_global || i >= obj.symbols.len() {
        return None;
    }
    let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
    (global_flags[gidx.index()] & GF_DYNAMIC != 0
        || preemptible.contains(&gidx)
        || weak_words
            && matches!(resolution.globals[gidx.index()].def, Definition::WeakUndef)
            && global_flags[gidx.index()] & GF_INTERPOSABLE != 0
            && (obj.sections[section].sh_flags & SHF_WRITE != 0
                || global_flags[gidx.index()] & GF_NOTEXT_WORD != 0))
        .then_some(gidx)
}

/// The size a SIZE relocation reads (`Z`): the definition's `st_size`,
/// what a shared library's `.dynsym` says for its symbols, and 0 for a name
/// with no sized definition (undefined weak, linker-defined, `--defsym`).
/// Output consumers supply deletions; ICF runs before relaxation and does not.
pub fn symbol_size(
    files: &[FileRef],
    obj: &ObjectFile,
    resolution: &Resolution,
    target: InputSymbolId,
    deletions: Option<&Deletions>,
) -> u64 {
    let section_size = |object: &ObjectFile, origin: InputSymbolId| {
        let symbol = &object.symbols[origin.sym.index()];
        match deletions.filter(|d| !d.is_empty()).and_then(|d| {
            object
                .sym_real_section(origin.sym.index())
                .map(|section| (d, section))
        }) {
            Some((d, section)) => d.remap_size(
                InputSectionId::new(origin.file, section),
                symbol.st_value,
                symbol.st_size,
            ),
            None => symbol.st_size,
        }
    };
    let i = target.sym.index();
    if i < obj.first_global {
        return obj.symbols.get(i).map_or(0, |_| section_size(obj, target));
    }
    let Some(&gidx) = resolution.file_globals[target.file.index()].get(i - obj.first_global) else {
        return 0;
    };
    // A --defsym alias shares its target's address, but its own ELF size
    // is zero. This also keeps ICF's SIZE identities equal to emitted Z + A.
    if resolution.is_defsym_alias(gidx) {
        return 0;
    }
    match resolution.globals[gidx.index()].def {
        Definition::Section(id) => section_size(files[id.file.index()], id),
        Definition::Common { size, .. } | Definition::Dynamic { size, .. } => size,
        _ => 0,
    }
}

/// S has already moved with relaxed code. A section symbol's A still names
/// an input offset, so move S+A together; other symbols retain arithmetic A.
#[inline]
pub fn relaxed_addend(
    object: &ObjectFile,
    deletions: &Deletions,
    target: InputSymbolId,
    addend: i64,
) -> i64 {
    if !deletions.is_empty()
        && object.symbols[target.sym.index()].sym_type() == STT_SECTION
        && let Some(section) = object.sym_real_section(target.sym.index())
    {
        return deletions.remap_addend(
            InputSectionId::new(target.file, section),
            object.symbols[target.sym.index()].st_value,
            addend,
            0,
        );
    }
    addend
}

/// Whether an absolute site holds its symbol's size, not its address: it
/// never takes a RELATIVE record, and takes a symbolic one of its own type
/// whenever the loader binds the symbol — even to the executable's copy or
/// canonical PLT entry, as in lld (GNU ld writes the copy's size instead).
#[inline(always)]
pub fn size_site(arch: Arch, rtype: u32) -> bool {
    match arch {
        Arch::X86_64 => matches!(rtype, R_X86_64_SIZE32 | R_X86_64_SIZE64),
        Arch::X86 => rtype == R_386_SIZE32,
        _ => false,
    }
}

/// A site the loader fills with a record of its own type, rather than a
/// word relocation: a SIZE one ([`size_site`]), an i386 PIE's R_386_PC32 naming
/// a library's function ([`bald_reloc_scan::dynamic_pc32`]), and the
/// fields of [`bald_reloc_scan::loader_type_word`].
#[inline]
pub fn loader_type_site(arch: Arch, rtype: u32) -> bool {
    size_site(arch, rtype)
        || arch == Arch::X86 && rtype == R_386_PC32
        || arch == Arch::S390x && rtype == bald_elf_s390x::R_390_PC64
        || bald_reloc_scan::loader_type_word(arch, rtype)
}

/// The `Z` a SIZE relocation writes in place, or `None` where a symbolic
/// dynamic record of the same type carries it instead: an allocated
/// reference to a symbol a shared library defines, or that this library
/// exports preemptibly (as lld and GNU ld both do).
#[inline(never)]
pub fn size_in_place(
    files: &[FileRef],
    obj: &ObjectFile,
    resolution: &Resolution,
    preemptible: Option<&GlobalSet>,
    deletions: &Deletions,
    alloc: bool,
    target: InputSymbolId,
) -> Option<u64> {
    let loader_bound = alloc
        && preemptible.is_some_and(|preemptible| {
            interposable_gidx(obj, resolution, preemptible, target).is_some()
        });
    (!loader_bound).then(|| symbol_size(files, obj, resolution, target, Some(deletions)))
}

/// Resolve a symbol-table index through a file's already-hoisted global map.
/// The map itself supplies the upper bound, so malformed non-allocated input
/// remains safe without reloading `obj.symbols.len()` on the hot path.
#[inline(always)]
fn mapped_global(
    file_globals: &[GlobalId],
    first_global: usize,
    sym_idx: usize,
) -> Option<GlobalId> {
    if sym_idx < first_global {
        None
    } else {
        file_globals.get(sym_idx - first_global).copied()
    }
}

/// `NOCROSSREFS(.a .b)`: none of these output sections may reference
/// another; `NOCROSSREFS_TO(.to .from...)`: none of the `from` sections may
/// reference `.to`. An overlay is the reason the command exists — only one
/// member is resident, so a call into another lands on whatever is loaded
/// there instead. The check is a walk over the relocations of the sections
/// named, and runs only for a link whose script asked for it. Script targets
/// use evaluator ownership, including ABSOLUTE, rather than address ranges.
/// Tentative COMMON symbols can be claimed by a script output description
/// without allocating an output section in a partial link.
pub fn check_no_cross_refs<'link, 'names>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    outsec_name: &dyn Fn(OutputSectionId) -> &'names [u8],
    groups: &[(bool, Vec<Vec<u8>>)],
    tentative_owner: &dyn Fn(GlobalId) -> Option<&'names [u8]>,
) -> Result<()> {
    for (to_only, sections) in groups {
        // Output section indices in this group, by their position in it.
        let member = |osec: OutputSectionId| -> Option<usize> {
            let name = outsec_name(osec);
            sections.iter().position(|s| s.as_slice() == name)
        };
        for (fi, obj) in files.iter().enumerate() {
            let file_globals = &resolution.file_globals[fi];
            for (shndx, placement) in placements[fi].iter().enumerate() {
                let Some(from_section) = placement.out_sec.output_section() else {
                    continue;
                };
                let Some(from) = member(from_section) else {
                    continue;
                };
                // Under NOCROSSREFS_TO only the sections after the first may
                // not reference it, and only it.
                if *to_only && from == 0 {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = SymbolId::from_u32(rela.sym()).index();
                    let target = |file: usize, sym| {
                        files[file]
                            .sym_real_section(sym)
                            .and_then(|s| placements[file].get(s.index()))
                            .and_then(|p| p.out_sec.output_section())
                    };
                    let global = mapped_global(file_globals, obj.first_global, si);
                    let target_section = match global {
                        Some(g) => match resolution.globals[g.index()].def {
                            Definition::Section(r) => target(r.file.index(), r.sym.index()),
                            Definition::LinkerDefined | Definition::Common { .. } => resolution
                                .crossref_sections
                                .as_deref()
                                .and_then(|sections| sections.get(&g))
                                .filter(|&&s| s != bald_resolve_types::SCRIPT_ABSOLUTE)
                                .map(|&s| OutputSectionId::from_u32(s)),
                            _ => None,
                        },
                        None => target(fi, si),
                    };
                    let target_name = if let Some(name) = global.and_then(tentative_owner) {
                        name
                    } else if let Some(section) = target_section {
                        outsec_name(section)
                    } else {
                        continue;
                    };
                    let Some(to) = sections
                        .iter()
                        .position(|name| name.as_slice() == target_name)
                    else {
                        continue;
                    };
                    if to == from || (*to_only && to != 0) {
                        continue;
                    }
                    let sym = if si < obj.symbols.len() {
                        obj.sym_display_name(si).into_owned()
                    } else {
                        String::new()
                    };
                    bail!(
                        "{}: NOCROSSREFS: `{}` in section {} references `{sym}` in section {}",
                        obj.name,
                        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx])),
                        String::from_utf8_lossy(outsec_name(from_section)),
                        String::from_utf8_lossy(target_name),
                    );
                }
            }
        }
    }
    Ok(())
}

/// An unconditional jump instruction starts at `start`: x86-64 `jmp rel32`
/// or AArch64 `b` (little-endian on aarch64_be too).
fn jump_opcode(arch: Arch, bytes: &[u8], start: usize) -> bool {
    match arch {
        Arch::X86_64 => bytes.get(start) == Some(&0xe9) && start + 5 <= bytes.len(),
        Arch::Aarch64 | Arch::Aarch64Be => bytes
            .get(start..start.saturating_add(4))
            .and_then(|word| word.try_into().ok())
            .is_some_and(|word| u32::from_le_bytes(word) & 0xfc00_0000 == 0x1400_0000),
        _ => false,
    }
}

/// A relocated unconditional jump, judged from the relocation and the
/// instruction bytes alone. x86-64 relocates the displacement after the
/// one-byte opcode.
fn is_jump(arch: Arch, rtype: u32, offset: u64, bytes: &[u8]) -> bool {
    let Ok(off) = usize::try_from(offset) else {
        return false;
    };
    match arch {
        Arch::X86_64 => {
            matches!(rtype, R_X86_64_PC32 | R_X86_64_PLT32)
                && off > 0
                && jump_opcode(arch, bytes, off - 1)
        }
        Arch::Aarch64 | Arch::Aarch64Be => {
            rtype == R_AARCH64_JUMP26 && jump_opcode(arch, bytes, off)
        }
        _ => false,
    }
}

/// Placed, non-writable executable sections: the only code chaining reads.
fn chained_section(obj: &ObjectFile, placements: &[Placement], si: usize) -> bool {
    obj.sections
        .get(si)
        .is_some_and(|section| section.sh_flags & (SHF_EXECINSTR | SHF_WRITE) == SHF_EXECINSTR)
        && placements
            .get(si)
            .is_some_and(|placement| placement.out_sec.output_section().is_some())
}

/// Whether some jump in this file could be the destination of another jump.
/// Jumps reach symbols (a section's start through its section symbol), so a
/// chain needs a jump exactly at a symbol's address; most links have none and
/// skip the relocation walk of `jump_sites`. A jump alone is a trampoline of
/// at most `TRAMPOLINE_MAX` bytes, so only symbols that small, or unsized
/// (assembly labels), have their first instruction read. Only an unnamed
/// mid-section jump target escapes this check.
pub fn has_jump_target(arch: Arch, obj: &ObjectFile, placements: &[Placement]) -> Result<bool> {
    const TRAMPOLINE_MAX: u64 = 8;
    if !matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be) {
        return Ok(false);
    }
    for (index, symbol) in obj.symbols.iter().enumerate() {
        if symbol.st_size > TRAMPOLINE_MAX {
            continue;
        }
        let Some(si) = obj.sym_real_section(index).map(|section| section.index()) else {
            continue;
        };
        if symbol.sym_type() == STT_SECTION
            && obj
                .sections
                .get(si)
                .is_none_or(|section| section.sh_size > TRAMPOLINE_MAX)
        {
            continue;
        }
        let Ok(start) = usize::try_from(symbol.st_value) else {
            continue;
        };
        if chained_section(obj, placements, si) && jump_opcode(arch, obj.section_bytes(si)?, start)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Relocated jumps in one file's placed, non-writable executable sections,
/// for branch chaining. Nothing here depends on addresses, so layout finds
/// these while the pool is otherwise idle and chaining later reads only them.
pub fn jump_sites(
    arch: Arch,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<Vec<SectionRelocationId>> {
    let mut sites = Vec::new();
    if !matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be) {
        return Ok(sites);
    }
    for si in 0..obj.sections.len() {
        if !chained_section(obj, placements, si) {
            continue;
        }
        let bytes = obj.section_bytes(si)?;
        for (ri, rela) in obj.relas_for(si)?.iter().enumerate() {
            if is_jump(arch, rela.rtype(), rela.r_offset, bytes) {
                sites.push(SectionRelocationId::from_usize_unchecked(si, ri));
            }
        }
    }
    Ok(sites)
}

pub fn got_target(
    obj: &ObjectFile,
    resolution: &Resolution,
    target: InputSymbolId,
) -> Result<GotTarget> {
    let i = target.sym.index();
    if i >= obj.symbols.len() {
        bail!("{}: relocation references bad symbol index {i}", obj.name);
    }
    Ok(target_of(
        (i >= obj.first_global)
            .then(|| resolution.file_globals[target.file.index()][i - obj.first_global]),
        target,
    ))
}

/// The exact layout state needed to discover RELR relocation sites.
#[derive(Clone, Copy)]
pub struct RelrLayout<'view, 'link> {
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub got: &'view GotTable,
    pub got_addr: u64,
    pub abs64_sites: &'view [Vec<SectionRelocationId>],
    pub global_flags: &'view [u8],
    pub glob_dat: &'view [GlobalId],
    pub pie: bool,
    pub arch: Arch,
    /// The RELR entry size: 8 for ELFCLASS64, 4 for ELFCLASS32.
    pub word: u64,
    pub deletions: &'view Deletions,
}

/// Whether a RELATIVE site `r_offset` bytes into an input section aligned to
/// `align` can go in `.relr.dyn`, which only describes word-aligned places.
/// Decided from the input section alone, as lld and mold do, so the
/// `.rela.dyn` sizing sees the same split before addresses exist; the rest
/// stay ordinary R_*_RELATIVE records.
#[inline]
pub fn relr_packable(align: u64, r_offset: u64, word: u64) -> bool {
    // Both are powers of two (an alignment of 0 means 1).
    align >= word && r_offset & (word - 1) == 0
}

/// SUBALIGN can override the input's alignment even when the output header
/// retains a larger natural alignment. Use that guarantee consistently before
/// and after address assignment so ordinary and packed table sizes agree.
#[inline]
pub fn relr_input_packable(output: &OutputSection, align: u64, offset: u64, word: u64) -> bool {
    relr_packable(relr_input_alignment(output, align), offset, word)
}

/// The input alignment guaranteed after script placement.
#[inline]
pub fn relr_input_alignment(output: &OutputSection, natural: u64) -> u64 {
    let cap = output.script_input_policy >> 6;
    if cap == 0 {
        natural
    } else {
        natural.min(1 << (cap - 1))
    }
}

/// Whether relaxation changes the split between ordinary and packed
/// relative relocations. Only such a change invalidates a reused dynamic
/// shape; the usual code rebinning can keep its relocation scan and tables.
pub fn relr_packability_changed(
    files: &[FileRef],
    sites: &[Vec<SectionRelocationId>],
    deletions: &Deletions,
    word: u64,
) -> Result<bool> {
    for (file_index, (object, sites)) in files.iter().zip(sites).enumerate() {
        for site in sites {
            let section = site.section();
            let id = InputSectionId::new(FileId::from_usize_unchecked(file_index), section);
            let Some(deleted) = deletions.section(id) else {
                continue;
            };
            let offset = object
                .relas_for(section.index())?
                .at(site.relocation().index())
                .r_offset;
            let align = object.sections[section.index()].sh_addralign;
            if relr_packable(align, offset, word)
                != relr_packable(align, deleted.remap(offset), word)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Encoded `.relr.dyn` bytes for `layout`'s relative relocation sites, in
/// `word`-byte entries.
pub fn relr_size(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &bald_layout_types::Layout,
    word: u64,
) -> Result<u64> {
    Ok(relr_words(files, resolution, layout, word)?.len() as u64 * word)
}

/// `.relr.dyn`'s entries for `layout`'s relative relocation sites, each a
/// `word`-byte value.
pub fn relr_words(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &bald_layout_types::Layout,
    word: u64,
) -> Result<Vec<u64>> {
    let Some(dynamic) = &layout.dynamic.info else {
        bail!("internal error: RELR sizing without dynamic sections");
    };
    let mut addrs = relr_addresses(
        files,
        resolution,
        RelrLayout {
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            abs64_sites: &layout.relocations.abs64_sites,
            global_flags: &layout.relocations.global_flags,
            glob_dat: &dynamic.metadata.glob_dat,
            pie: layout.image.pie,
            arch: layout.target.arch,
            word,
            deletions: &layout.relocations.deletions,
        },
    )?;
    Ok(bald_elf_relr::encode_relr_words(&mut addrs, word))
}

// Select the deletion-aware loop once per link. Ordinary RELR tables can
// contain millions of sites and must not probe the empty map at each one.
fn relr_input_addresses<const RELAXED: bool, const CAPPED: bool>(
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelrLayout<'_, '_>,
) -> Result<Vec<u64>> {
    let per_file = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| -> Result<Vec<u64>> {
            // Sparse objects keep the direct walk: grouping single-site
            // sections costs more than the metadata lookups it can save.
            if layout.abs64_sites[fi].len() <= obj.sections.len() {
                return relr_sparse_addresses::<RELAXED, CAPPED>(fi, obj, resolution, layout);
            }
            let mut addrs = Vec::new();
            // Sites are in section order. Resolve each section's metadata once,
            // including the rare script alignment and legacy-array permutation.
            for run in layout.abs64_sites[fi].chunk_by(|a, b| a.section() == b.section()) {
                let section = run[0].section();
                let shndx = section.index();
                let pl = &layout.placements[fi][shndx];
                let osec = &layout.outsecs[pl.out_sec.output_index()];
                let relas = obj.relas_for(shndx)?;
                let align = obj.sections[shndx].sh_addralign;
                let align = if CAPPED {
                    relr_input_alignment(osec, align)
                } else {
                    align
                };
                let legacy = if matches!(osec.name.as_ref(), b".init_array" | b".fini_array") {
                    bald_layout_placement::legacy::Array::for_section(obj, shndx, &osec.name)?
                } else {
                    None
                };
                let deleted = if RELAXED {
                    layout.deletions.section(InputSectionId::new(
                        FileId::from_usize_unchecked(fi),
                        section,
                    ))
                } else {
                    None
                };
                let base = osec.addr + pl.offset;
                for site in run {
                    let rela = &relas.at(site.relocation().index());
                    let offset =
                        deleted.map_or(rela.r_offset, |deleted| deleted.remap(rela.r_offset));
                    if relr_packable(align, offset, layout.word)
                        && base_relative_site(
                            obj,
                            resolution,
                            layout.global_flags,
                            InputSymbolId::new(
                                FileId::from_usize_unchecked(fi),
                                SymbolId::from_u32(rela.sym()),
                            ),
                            layout.arch,
                            (rela.rtype(), rela.r_addend),
                        )
                    {
                        addrs.push(
                            base + legacy.as_ref().map_or(offset, |array| array.offset(offset)),
                        );
                    }
                }
            }
            Ok(addrs)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(per_file.concat())
}

// A direct scan for objects with few relocation sites per input section.
fn relr_sparse_addresses<const RELAXED: bool, const CAPPED: bool>(
    fi: usize,
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: RelrLayout<'_, '_>,
) -> Result<Vec<u64>> {
    let mut addrs = Vec::new();
    for site in &layout.abs64_sites[fi] {
        let section = site.section();
        let shndx = section.index();
        let pl = &layout.placements[fi][shndx];
        let output = &layout.outsecs[pl.out_sec.output_index()];
        let rela = &obj.relas_for(shndx)?.at(site.relocation().index());
        let align = obj.sections[shndx].sh_addralign;
        let align = if CAPPED {
            relr_input_alignment(output, align)
        } else {
            align
        };
        let offset = if RELAXED {
            layout.deletions.remap(
                InputSectionId::new(FileId::from_usize_unchecked(fi), section),
                rela.r_offset,
            )
        } else {
            rela.r_offset
        };
        if relr_packable(align, offset, layout.word)
            && base_relative_site(
                obj,
                resolution,
                layout.global_flags,
                InputSymbolId::new(
                    FileId::from_usize_unchecked(fi),
                    SymbolId::from_u32(rela.sym()),
                ),
                layout.arch,
                (rela.rtype(), rela.r_addend),
            )
        {
            let offset = if matches!(output.name.as_ref(), b".init_array" | b".fini_array") {
                bald_layout_placement::legacy::offset(obj, shndx, &output.name, offset)?
            } else {
                offset
            };
            addrs.push(output.addr + pl.offset + offset);
        }
    }
    Ok(addrs)
}

/// The addresses of every R_*_RELATIVE dynamic relocation site that
/// [`relr_packable`] admits, sorted, for RELR packing. Both `.relr.dyn` sizing and its content come from this
/// one function so they cannot disagree. It mirrors the RELATIVE walks in
/// `write_dynamic`, keeping only the site address: apply already wrote S+A in
/// place, and the loader adds the bias.
pub fn relr_addresses(
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelrLayout<'_, '_>,
) -> Result<Vec<u64>> {
    let mut addrs = if !layout.pie {
        Vec::new()
    } else {
        let capped = layout
            .outsecs
            .iter()
            .any(|section| section.script_input_policy & 0xc0 != 0);
        match (layout.deletions.is_empty(), capped) {
            (true, false) => relr_input_addresses::<false, false>(files, resolution, layout)?,
            (true, true) => relr_input_addresses::<false, true>(files, resolution, layout)?,
            (false, false) => relr_input_addresses::<true, false>(files, resolution, layout)?,
            (false, true) => relr_input_addresses::<true, true>(files, resolution, layout)?,
        }
    };
    // GOT `Addr` slots holding base-relative addresses (any PIC output).
    for &(entry, goff) in &layout.got.entries {
        let GotEntry::Addr(target) = entry else {
            continue;
        };
        let slot_at = layout.got_addr + goff;
        match target {
            GotTarget::Global(gidx) => {
                if !layout.glob_dat.contains(&gidx)
                    && layout.global_flags[gidx.index()] & GF_BASE_REL != 0
                {
                    addrs.push(slot_at);
                }
            }
            GotTarget::Local(f, sidx) => {
                let sym = &files[f.index()].symbols[sidx.index()];
                if !sym.is_abs() && !sym.is_undef() {
                    addrs.push(slot_at);
                }
            }
        }
    }
    addrs.par_sort_unstable();
    Ok(addrs)
}

/// The dynamic symbol a GOT slot's record names: the target's, when the
/// loader binds it (an import, a preemptible export or a loader-bound weak
/// reference). Use the scan's flags so sizing, relaxation and emission agree.
pub fn got_target_dynsym(
    target: GotTarget,
    global_flags: &[u8],
    dynsym_map: &DynsymMap,
) -> Option<DynamicSymbolId> {
    let GotTarget::Global(global_index) = target else {
        return None;
    };
    let loader_bound = global_flags[global_index.index()] & GF_INTERPOSABLE != 0;
    loader_bound.then(|| dynsym_map.index(global_index))
}

/// A GOT slot target's link-time value.
pub fn got_target_value(
    target: GotTarget,
    resolution: &Resolution,
    values: &[&[SymbolValue]],
) -> u64 {
    match target {
        GotTarget::Global(global_index) => resolution.globals[global_index.index()]
            .value
            .resolved_value(),
        GotTarget::Local(file, symbol) => values[file.index()][symbol.index()].resolved_value(),
    }
}
