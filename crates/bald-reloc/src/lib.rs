//! Relocation classification around the per-file relocation scan (whose
//! dispatch to each target lives in `bald-layout-dyn-scan`): relaxation
//! decisions (GOTPCREL, TLS GD/LD/DESC), preemptibility-aware target
//! predicates, and GOT/IPLT/import demand collection. Shared by the layout
//! and output crates so the counting and apply passes agree exactly.
pub mod memtag;
use anyhow::{Result, bail};
use bald_elf_types::{
    Arch, R_386_PC32, R_386_SIZE32, R_AARCH64_JUMP26, R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_SIZE32, R_X86_64_SIZE64,
    SHF_EXECINSTR, SHF_WRITE, STT_GNU_IFUNC, STT_SECTION,
};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{
    DynamicSymbolId, FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, ObjectFile, SectionRelocationId,
    SymbolId, SymbolValue,
};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::{CopyRelocation, DynamicMetadata, DynsymMap, GlobalSet, PltSlotId};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_NOTEXT_WORD, GF_RELAXABLE, GF_UNDEFINED_WEAK, target_of,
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
pub fn canonical_plts(arch: Arch, metadata: Option<&DynamicMetadata>) -> FxHashMap<GlobalId, PltSlotId> {
    match metadata {
        Some(info) if plain_plts(arch) => (info.plt_map.iter())
            .filter(|(global, _)| info.canonical_plts.contains(global))
            .map(|(&global, &slot)| (global, slot))
            .collect(),
        _ => FxHashMap::default(),
    }
}
pub fn plain_plts(arch: Arch) -> bool {
    matches!(
        arch,
        Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64Be | Arch::X86_64 | Arch::X86 | Arch::S390x | Arch::Sparc64 | Arch::M68k
    ) || arch.is_aarch64()
        || arch.is_loongarch()
        || arch.is_riscv()
        || arch.is_arm()
        || arch.is_sh4()
}
pub fn build_global_flags(
    files: &[FileRef],
    resolution: &Resolution,
    preemptible: &GlobalSet,
    loader_weak: u8,
    loader_strong_undefs: bool,
    local_weak_tls: bool,
) -> Vec<u8> {
    let ahead_on = bald_parallel_write::prefetch_ahead();
    let globals = &resolution.globals;
    let classify = |(g, glob): (usize, &bald_resolve_types::Global)| {
        if ahead_on {
            prefetch_definition(files, &resolution.globals, g);
        }
        let preempt = preemptible.contains(&GlobalId::from_usize_unchecked(g));
        let mut f = 0u8;
        match glob.def {
            Definition::Absolute { .. } if absolute_assigned(resolution, g) => f |= GF_BASE_REL,
            Definition::Dynamic { .. } => f |= GF_DYNAMIC,
            Definition::Section(r) => {
                let s = &files[r.file.index()].symbols[r.sym.index()];
                if !s.is_abs() {
                    f |= GF_BASE_REL;
                }
                if s.sym_type() == STT_GNU_IFUNC && (!preempt || glob.visibility() == 3) {
                    f |= GF_IFUNC;
                }
                if !preempt || glob.visibility() == 3 {
                    f |= GF_RELAXABLE;
                }
            }
            Definition::LinkerDefined
                if absolute_assigned(resolution, g)
                    && resolution
                        .moving_absolute_assigned
                        .binary_search(&GlobalId::from_usize_unchecked(g))
                        .is_err() => {}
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
            Definition::WeakUndef
                if loader_weak != 0
                    && !(glob.lost_copy == bald_resolve_types::LostCopy::Strong && glob.strong_ref.is_none())
                    && !(local_weak_tls && !preempt && glob.tls & bald_resolve_types::TLS_REFERENCE != 0)
                    && glob.visibility() == 0
                    && (loader_strong_undefs || glob.strong_ref.is_none()) =>
            {
                f |= loader_weak
            }
            Definition::WeakUndef => f |= GF_UNDEFINED_WEAK,
            Definition::Absolute { .. } | Definition::DeferredUndef | Definition::DiscardedCommon { .. } => {}
        }
        if f & GF_DYNAMIC != 0 || preempt {
            f |= GF_INTERPOSABLE;
        }
        f
    };
    if rayon::current_num_threads() == 1 {
        globals.iter().enumerate().map(classify).collect()
    } else {
        globals.par_iter().enumerate().map(classify).collect()
    }
}
/// A walk over globals reads each section definition's input symbol behind
/// its object's (scattered) symbol-table field: fetch that field 24 globals
/// ahead and, once it is cached, the symbol 12 ahead.
#[inline(always)]
fn prefetch_definition(files: &[FileRef], globals: &[bald_resolve_types::Global], g: usize) {
    let definition = |ahead: usize| match globals.get(g + ahead)?.def {
        Definition::Section(reference) => Some((files.get(reference.file.index())?, reference)),
        Definition::Common { .. }
        | Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => None,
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
    let global = &resolution.globals[gidx.index()];
    let protected_object = global.visibility() == 3
        && match global.def {
            Definition::Section(r) => {
                let file = &files[r.file.index()];
                let kind = file.symbols[r.sym.index()].sym_type();
                kind == bald_elf_types::STT_OBJECT
                    || kind == bald_elf_types::STT_FUNC
                        && matches!(file.e_machine, bald_elf_types::EM_386 | bald_elf_types::EM_X86_64)
            }
            Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => false,
        };
    if !protected_object && dynamic.is_some_and(|d| d.preemptible.contains(&gidx)) {
        return false;
    }
    match resolution.globals[gidx.index()].def {
        Definition::Section(r) => !files[r.file.index()].symbols[r.sym.index()].is_abs(),
        Definition::LinkerDefined => {
            !absolute_assigned(resolution, gidx.index())
                || resolution.moving_absolute_assigned.binary_search(&gidx).is_ok()
        }
        Definition::Common { .. } => true,
        Definition::Absolute { .. } => absolute_assigned(resolution, gidx.index()),
        Definition::WeakUndef | Definition::DeferredUndef | Definition::DiscardedCommon { .. } => false,
        // Canonical PLT and COPY addresses are image-relative; GLOB_DAT
        // slots are loader-filled instead. In a shared library an import is
        // never baked in as a canonical address — a 64-bit reference becomes a
        // symbolic dynamic relocation so pointer equality holds process-wide.
        Definition::Dynamic { .. } => dynamic.is_some_and(|d| {
            !d.shared && (d.plt_map.contains_key(&gidx) || d.copies.iter().any(|copy| copy.global == gidx))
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
    (global_flags, iplt): (&[u8], Option<&bald_layout_types::IpltTable>),
    target: InputSymbolId,
    arch: Arch,
    (rtype, addend): (u32, i64),
) -> bool {
    let i = target.sym.index();
    if i >= obj.symbols.len() || bald_reloc_scan::tp_word(arch, rtype) {
        return false;
    }
    let resolver_word = addend == 0
        && (arch.is_arm()
            || arch.is_aarch64()
            || arch.is_riscv()
            || arch.is_ppc64()
            || matches!(arch, Arch::X86 | Arch::X86_64 | Arch::Ppc64V1));
    let relative = if i >= obj.first_global {
        let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
        let flags = global_flags[gidx.index()];
        if flags & (GF_IFUNC | GF_BASE_REL) == (GF_IFUNC | GF_BASE_REL)
            && (flags & GF_INTERPOSABLE == 0
                || matches!(arch, Arch::Ppc64 | Arch::Ppc64Be) && flags & GF_RELAXABLE != 0)
            && (resolver_word
                || addend == 0
                    && arch.is_arm()
                    && iplt.is_some_and(|table| table.resolver_words.contains(&GotTarget::global(gidx))))
        {
            return false;
        }
        flags & GF_BASE_REL != 0
            && (flags & GF_INTERPOSABLE == 0 || flags & GF_DYNAMIC != 0)
            // GNU SHN_ABS expression results keep absolute *data words*,
            // while a GOT slot still holds their moving address.
            && (resolution.absolute_assigned.is_empty() || !absolute_assigned(resolution, gidx.index()))
            && (flags & GF_DYNAMIC == 0 || !loader_type_site(arch, rtype))
    } else {
        let sym = &obj.symbols[i];
        if sym.sym_type() == STT_GNU_IFUNC
            && (resolver_word
                || addend == 0
                    && arch.is_arm()
                    && iplt
                        .is_some_and(|table| table.resolver_words.contains(&GotTarget::local(target.file, target.sym))))
            && !iplt.is_some_and(|table| table.canonical.contains(&GotTarget::local(target.file, target.sym)))
        {
            return false;
        }
        !sym.is_undef() && !sym.is_abs()
    };
    relative || got_address_site(arch, rtype)
}
/// An absolute TLS-IE operand addresses a moving GOT slot, whatever its target.
#[inline]
pub fn got_address_site(arch: Arch, rtype: u32) -> bool {
    (arch == Arch::X86 && rtype == bald_elf_types::R_386_TLS_IE)
        || arch == Arch::S390x && matches!(rtype, bald_elf_s390x::R_390_TLS_IE32 | bald_elf_s390x::R_390_TLS_IE64)
}
/// This image's own non-canonical IFUNC: an address word takes the resolver's
/// answer from an IRELATIVE record, and a GOT reference reuses its `.igot`
/// slot. This keeps function addresses equal across aliases and modules.
#[inline]
pub fn irelative_site(
    obj: &ObjectFile,
    resolution: &Resolution,
    (global_flags, iplt): (&[u8], Option<&bald_layout_types::IpltTable>),
    target: InputSymbolId,
) -> Option<GotTarget> {
    let i = target.sym.index();
    let sym = obj.symbols.get(i)?;
    if i >= obj.first_global {
        let gidx = resolution.file_globals[target.file.index()][i - obj.first_global];
        let flags = global_flags[gidx.index()];
        (flags & GF_IFUNC != 0
            && flags & GF_BASE_REL != 0
            && (flags & GF_INTERPOSABLE == 0
                || obj.e_machine == bald_elf_types::EM_PPC64 && obj.e_flags & 3 == 2 && flags & GF_RELAXABLE != 0)
            && !iplt.is_some_and(|table| table.canonical.contains(&GotTarget::global(gidx))))
        .then(|| GotTarget::global(gidx))
    } else {
        (sym.sym_type() == STT_GNU_IFUNC
            && !sym.is_undef()
            && !iplt.is_some_and(|table| table.canonical.contains(&GotTarget::local(target.file, target.sym))))
        .then(|| GotTarget::local(target.file, target.sym))
    }
}
/// An ELFv1 address slot must hold the descriptor returned by its IFUNC.
pub fn ifunc_got_target(files: &[FileRef<'_>], flags: &[u8], target: GotTarget) -> bool {
    match target {
        GotTarget::Global(id) => flags[id.index()] & (GF_IFUNC | GF_BASE_REL) == (GF_IFUNC | GF_BASE_REL),
        GotTarget::Local(file, symbol) => files[file.index()].symbols[symbol.index()].sym_type() == STT_GNU_IFUNC,
    }
}
pub fn ppc64_ifunc_got_count(arch: Arch, files: &[FileRef<'_>], flags: &[u8], got: &GotTable) -> u64 {
    if arch != Arch::Ppc64V1 {
        return 0;
    }
    got.entries
        .iter()
        .filter(|&&(entry, _)| {
            got.address_entry(entry).is_some_and(|(target, a)| a == 0 && ifunc_got_target(files, flags, target))
        })
        .count() as u64
}
/// Does a reference to this global bind through the loader: its definition
/// lives in a DSO, or it is a preemptible export of this shared library?
#[inline]
fn is_interposable(resolution: &Resolution, preemptible: &GlobalSet, gidx: GlobalId) -> bool {
    matches!(resolution.globals[gidx.index()].def, Definition::Dynamic { .. }) || preemptible.contains(&gidx)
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
        || global_flags[gidx.index()] & (GF_IFUNC | GF_INTERPOSABLE) == (GF_IFUNC | GF_INTERPOSABLE)
            && !(global_flags[gidx.index()] & GF_RELAXABLE != 0
                && obj.e_machine == bald_elf_types::EM_PPC64
                && obj.e_flags & 3 == 2)
        || weak_words
            && matches!(resolution.globals[gidx.index()].def, Definition::WeakUndef)
            && global_flags[gidx.index()] & GF_INTERPOSABLE != 0
            && (obj.sections[section].sh_flags & SHF_WRITE != 0 || global_flags[gidx.index()] & GF_NOTEXT_WORD != 0))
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
        match deletions
            .filter(|d| !d.is_empty())
            .and_then(|d| object.sym_real_section(origin.sym.index()).map(|section| (d, section)))
        {
            Some((d, section)) => {
                d.remap_size(InputSectionId::new(origin.file, section), symbol.st_value, symbol.st_size)
            }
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
        Definition::Common { size, .. } => size,
        Definition::Dynamic { source, size, .. } => {
            if source.dso().is_some() {
                size
            } else {
                resolution.discarded_dynamic_sizes.get(&gidx).copied().unwrap_or(size)
            }
        }
        Definition::WeakUndef => resolution.discarded_dynamic_sizes.get(&gidx).copied().unwrap_or(0),
        Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::DeferredUndef
        | Definition::DiscardedCommon { .. } => 0,
    }
}
/// S has already moved with relaxed code. A section symbol's A still names
/// an input offset, so move S+A together; other symbols retain arithmetic A.
#[inline]
pub fn relaxed_addend(object: &ObjectFile, deletions: &Deletions, target: InputSymbolId, addend: i64) -> i64 {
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
#[expect(clippy::wildcard_enum_match_arm)]
pub fn size_site(arch: Arch, rtype: u32) -> bool {
    match arch {
        Arch::X86_64 => matches!(rtype, R_X86_64_SIZE32 | R_X86_64_SIZE64),
        Arch::X86 => rtype == R_386_SIZE32,
        _ => false,
    }
}
/// A site the loader fills with a record of its own type, rather than a
/// word relocation: SIZE, x86 PC-relative fields, and the narrow fields of
/// [`bald_reloc_scan::loader_type_word`].
#[inline]
pub fn loader_type_site(arch: Arch, rtype: u32) -> bool {
    size_site(arch, rtype)
        || arch == Arch::X86_64
            && matches!(rtype, bald_elf_types::R_X86_64_32 | R_X86_64_PC32 | bald_elf_types::R_X86_64_PC64)
        || arch == Arch::Ppc32
            && matches!(
                rtype,
                bald_elf_ppc32::R_PPC_ADDR16..=bald_elf_ppc32::R_PPC_ADDR16_HA | bald_elf_ppc32::R_PPC_UADDR16
            )
        || arch == Arch::X86 && rtype == R_386_PC32
        || arch == Arch::S390x && matches!(rtype, bald_elf_s390x::R_390_PC32 | bald_elf_s390x::R_390_PC64)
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
        && preemptible.is_some_and(|preemptible| interposable_gidx(obj, resolution, preemptible, target).is_some());
    (!loader_bound).then(|| symbol_size(files, obj, resolution, target, Some(deletions)))
}
/// An unconditional jump instruction starts at `start`: x86-64 `jmp rel32`
/// or AArch64 `b` (little-endian on aarch64_be too).
#[expect(clippy::wildcard_enum_match_arm)]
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
#[expect(clippy::wildcard_enum_match_arm)]
fn is_jump(arch: Arch, rtype: u32, offset: u64, bytes: &[u8]) -> bool {
    let Ok(off) = usize::try_from(offset) else {
        return false;
    };
    match arch {
        Arch::X86_64 => matches!(rtype, R_X86_64_PC32 | R_X86_64_PLT32) && off > 0 && jump_opcode(arch, bytes, off - 1),
        Arch::Aarch64 | Arch::Aarch64Be => rtype == R_AARCH64_JUMP26 && jump_opcode(arch, bytes, off),
        _ => false,
    }
}

/// Placed, non-writable executable sections: the only code chaining reads.
fn chained_section(obj: &ObjectFile, placements: &[Placement], si: usize) -> bool {
    obj.sections.get(si).is_some_and(|section| section.sh_flags & (SHF_EXECINSTR | SHF_WRITE) == SHF_EXECINSTR)
        && placements.get(si).is_some_and(|placement| placement.out_sec.output_section().is_some())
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
            && obj.sections.get(si).is_none_or(|section| section.sh_size > TRAMPOLINE_MAX)
        {
            continue;
        }
        let Ok(start) = usize::try_from(symbol.st_value) else {
            continue;
        };
        if chained_section(obj, placements, si) && jump_opcode(arch, obj.section_bytes(si)?, start) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Relocated jumps in one file's placed, non-writable executable sections,
/// for branch chaining. Nothing here depends on addresses, so layout finds
/// these while the pool is otherwise idle and chaining later reads only them.
pub fn jump_sites(arch: Arch, obj: &ObjectFile, placements: &[Placement]) -> Result<Vec<SectionRelocationId>> {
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

pub fn got_target(obj: &ObjectFile, resolution: &Resolution, target: InputSymbolId) -> Result<GotTarget> {
    let i = target.sym.index();
    if i >= obj.symbols.len() {
        bail!("{}: relocation references bad symbol index {i}", obj.name);
    }
    Ok(target_of(
        (i >= obj.first_global).then(|| resolution.file_globals[target.file.index()][i - obj.first_global]),
        target,
    ))
}

/// The exact layout state needed to discover RELR relocation sites.
#[derive(Clone, Copy)]
pub struct RelrLayout<'view, 'link> {
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub synthetic: &'view bald_layout_types::SyntheticLayout,
    pub abs64_sites: &'view [Vec<SectionRelocationId>],
    pub global_flags: &'view [u8],
    pub glob_dat: &'view [GlobalId],
    pub pie: bool,
    pub arch: Arch,
    /// The RELR entry size: 8 for ELFCLASS64, 4 for ELFCLASS32.
    pub word: u64,
    pub memtag: Option<&'view bald_aarch64_memtag::relocations::Tags>,
    pub deletions: &'view Deletions,
}

/// RELR writes a whole ABI word; x86-64's accepted narrow fields stay RELA.
#[inline]
pub fn relr_word_site(arch: Arch, rtype: u32) -> bool {
    rtype != bald_elf_types::R_X86_64_32 || arch != Arch::X86_64
}

/// GNU loaders require bytewise stores for misaligned SPARC/PowerPC words.
#[inline]
pub fn unaligned_dynamic_word(arch: Arch, lld: bool, align: u64, offset: u64) -> bool {
    !lld && matches!(arch, Arch::Sparc64 | Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1)
        && (align < arch.word_size() || !offset.is_multiple_of(arch.word_size()))
}

/// Whether a RELATIVE site `r_offset` bytes into an input section aligned to
/// `align` can go in `.relr.dyn`, which describes even-addressed places.
/// Decided from the input section alone, as lld and mold do, so the
/// `.rela.dyn` sizing sees the same split before addresses exist; the rest
/// stay ordinary R_*_RELATIVE records.
#[inline]
pub fn relr_packable(_align: u64, r_offset: u64, _word: u64) -> bool {
    r_offset & 1 == 0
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
    (output.script_input_policy.subalign()).map_or(natural, |cap| natural.min(cap))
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
            let offset = object.relas_for(section.index())?.at(site.relocation().index()).r_offset;
            let align = object.sections[section.index()].sh_addralign;
            if relr_packable(align, offset, word) != relr_packable(align, deleted.remap(offset), word) {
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
            synthetic: &layout.synthetic,
            abs64_sites: &layout.relocations.abs64_sites,
            global_flags: &layout.relocations.global_flags,
            glob_dat: &dynamic.metadata.glob_dat,
            pie: layout.image.pie,
            arch: layout.target.arch,
            word,
            memtag: dynamic.layout.memtag_globals.as_ref().map(|state| &state.tags),
            deletions: &layout.relocations.deletions,
        },
    )?;
    Ok(bald_elf_relr::encode_relr_words(&mut addrs, word))
}
// Select the deletion-aware loop once per link. Ordinary RELR tables can
// contain millions of sites and must not probe the empty map at each one.
fn relr_input_addresses<const RELAXED: bool, const CAPPED: bool, const TAGGED: bool>(
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelrLayout<'_, '_>,
    tags: &bald_aarch64_memtag::relocations::Tags,
) -> Result<Vec<u64>> {
    let per_file = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| -> Result<Vec<u64>> {
            // Sparse objects keep the direct walk: grouping single-site
            // sections costs more than the metadata lookups it can save.
            if layout.abs64_sites[fi].len() <= obj.sections.len() {
                return relr_sparse_addresses::<RELAXED, CAPPED, TAGGED>(fi, files, resolution, layout, tags);
            }
            let mut addrs = Vec::new();
            // Sites are in section order. Resolve each section's metadata once,
            // including the rare script alignment and legacy-array permutation.
            for run in layout.abs64_sites[fi].chunk_by(|a, b| a.section() == b.section()) {
                let section = run[0].section();
                let shndx = section.index();
                let pl = &layout.placements[fi][shndx];
                if pl.out_sec == bald_layout_placement::EH_FRAME_SEC {
                    continue;
                }
                let osec = &layout.outsecs[pl.out_sec.output_index()];
                let relas = obj.relas_for(shndx)?;
                let align = obj.sections[shndx].sh_addralign;
                let align = if CAPPED { relr_input_alignment(osec, align) } else { align };
                let legacy = if matches!(osec.name.as_ref(), b".init_array" | b".fini_array") {
                    bald_layout_placement::legacy::Array::for_section(obj, shndx, &osec.name)?
                } else {
                    None
                };
                let deleted = if RELAXED {
                    layout.deletions.section(InputSectionId::new(FileId::from_usize_unchecked(fi), section))
                } else {
                    None
                };
                let base = osec.addr + pl.offset;
                for site in run {
                    let rela = &relas.at(site.relocation().index());
                    let offset = deleted.map_or(rela.r_offset, |deleted| deleted.remap(rela.r_offset));
                    if (!TAGGED
                        || tags
                            .size(
                                files,
                                resolution,
                                InputSymbolId::new(FileId::from_usize_unchecked(fi), SymbolId::from_u32(rela.sym())),
                            )
                            .is_none())
                        && relr_word_site(layout.arch, rela.rtype())
                        && relr_packable(align, offset, layout.word)
                        && base_relative_site(
                            obj,
                            resolution,
                            (layout.global_flags, Some(&layout.synthetic.iplt)),
                            InputSymbolId::new(FileId::from_usize_unchecked(fi), SymbolId::from_u32(rela.sym())),
                            layout.arch,
                            (rela.rtype(), rela.r_addend),
                        )
                    {
                        addrs.push(base + legacy.as_ref().map_or(offset, |array| array.offset(offset)));
                    }
                }
            }
            Ok(addrs)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(per_file.concat())
}
// A direct scan for objects with few relocation sites per input section.
fn relr_sparse_addresses<const RELAXED: bool, const CAPPED: bool, const TAGGED: bool>(
    fi: usize,
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelrLayout<'_, '_>,
    tags: &bald_aarch64_memtag::relocations::Tags,
) -> Result<Vec<u64>> {
    let obj = &files[fi];
    let mut addrs = Vec::new();
    for site in &layout.abs64_sites[fi] {
        let section = site.section();
        let shndx = section.index();
        let pl = &layout.placements[fi][shndx];
        if pl.out_sec == bald_layout_placement::EH_FRAME_SEC {
            continue;
        }
        let output = &layout.outsecs[pl.out_sec.output_index()];
        let rela = &obj.relas_for(shndx)?.at(site.relocation().index());
        let align = obj.sections[shndx].sh_addralign;
        let align = if CAPPED { relr_input_alignment(output, align) } else { align };
        let offset = if RELAXED {
            layout.deletions.remap(InputSectionId::new(FileId::from_usize_unchecked(fi), section), rela.r_offset)
        } else {
            rela.r_offset
        };
        if (!TAGGED
            || tags
                .size(
                    files,
                    resolution,
                    InputSymbolId::new(FileId::from_usize_unchecked(fi), SymbolId::from_u32(rela.sym())),
                )
                .is_none())
            && relr_word_site(layout.arch, rela.rtype())
            && relr_packable(align, offset, layout.word)
            && base_relative_site(
                obj,
                resolution,
                (layout.global_flags, Some(&layout.synthetic.iplt)),
                InputSymbolId::new(FileId::from_usize_unchecked(fi), SymbolId::from_u32(rela.sym())),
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
pub fn relr_addresses(files: &[FileRef], resolution: &Resolution, layout: RelrLayout<'_, '_>) -> Result<Vec<u64>> {
    let empty = bald_aarch64_memtag::relocations::Tags::default();
    let tags = layout.memtag.unwrap_or(&empty);
    let mut addrs = if !layout.pie {
        Vec::new()
    } else {
        let capped = layout.outsecs.iter().any(|section| section.script_input_policy.subalign().is_some());
        match (layout.deletions.is_empty(), capped, tags.is_empty()) {
            (true, false, true) => relr_input_addresses::<false, false, false>(files, resolution, layout, tags)?,
            (true, true, true) => relr_input_addresses::<false, true, false>(files, resolution, layout, tags)?,
            (false, false, true) => relr_input_addresses::<true, false, false>(files, resolution, layout, tags)?,
            (false, true, true) => relr_input_addresses::<true, true, false>(files, resolution, layout, tags)?,
            (true, false, false) => relr_input_addresses::<false, false, true>(files, resolution, layout, tags)?,
            (true, true, false) => relr_input_addresses::<false, true, true>(files, resolution, layout, tags)?,
            (false, false, false) => relr_input_addresses::<true, false, true>(files, resolution, layout, tags)?,
            (false, true, false) => relr_input_addresses::<true, true, true>(files, resolution, layout, tags)?,
        }
    };
    // GOT `Addr` slots holding base-relative addresses (any PIC output).
    for &(entry, goff) in &layout.synthetic.got.entries {
        let GotEntry::Addr(target) = entry else {
            continue;
        };
        if layout.arch == Arch::Ppc64V1 && ifunc_got_target(files, layout.global_flags, target) {
            continue;
        }
        let slot_at = layout.synthetic.got_addr + goff;
        match target {
            GotTarget::Global(gidx) => {
                if !layout.glob_dat.contains(&gidx)
                    && layout.global_flags[gidx.index()] & GF_BASE_REL != 0
                    && tags.global_size(files, resolution, gidx).is_none()
                {
                    addrs.push(slot_at);
                }
            }
            GotTarget::Local(f, sidx) => {
                let sym = &files[f.index()].symbols[sidx.index()];
                if !sym.is_abs()
                    && !sym.is_undef()
                    && tags.size(files, resolution, InputSymbolId::new(f, sidx)).is_none()
                {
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
pub fn got_target_dynsym(target: GotTarget, global_flags: &[u8], dynsym_map: &DynsymMap) -> Option<DynamicSymbolId> {
    let GotTarget::Global(global_index) = target else {
        return None;
    };
    let loader_bound = global_flags[global_index.index()] & GF_INTERPOSABLE != 0;
    loader_bound.then(|| dynsym_map.index(global_index))
}
pub fn got_target_value(target: GotTarget, resolution: &Resolution, values: &[&[SymbolValue]]) -> u64 {
    match target {
        GotTarget::Global(global_index) => resolution.globals[global_index.index()].value.resolved_value(),
        GotTarget::Local(file, symbol) => values[file.index()][symbol.index()].resolved_value(),
    }
}
/// GNU imports ignored strong undefineds on RISC-V when a loader runs.
pub fn imports_ignored_strong(files: &[FileRef<'_>], shared: bool, lld: bool, loader: bool) -> bool {
    shared
        || lld
        || loader
            && files
                .iter()
                .find(|file| file.e_machine != 0)
                .is_some_and(|file| file.e_machine == bald_elf_types::EM_RISCV)
}
