//! Architecture-specific relocation classification and demand scanning.

use anyhow::Result;
use bald_elf_types::{
    Arch, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_4_GOTTPOFF, R_X86_64_GOTPCREL,
    R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX, STT_FUNC, STT_GNU_IFUNC,
};
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_types::ImportKind;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashSet;

/// Build a `GotTarget` from a resolved global index or a local symbol.
#[inline]
pub fn target_of(gidx: Option<GlobalId>, target: InputSymbolId) -> GotTarget {
    match gidx {
        Some(g) => GotTarget::global(g),
        None => GotTarget::local(target.file, target.sym),
    }
}

/// Per-file demands discovered while streaming allocated relocations.
pub struct ScanResult {
    pub got: Vec<GotEntry>,
    pub ifunc_targets: Vec<GotTarget>,
    pub canonical_ifuncs: Option<Box<Vec<GotTarget>>>,
    pub imports: Vec<(GlobalId, ImportKind)>,
    /// Every absolute data relocation in this file's scanned sections.
    /// Collecting these here lets layout and both emission passes walk this
    /// short list instead of re-streaming every relocation in the link.
    pub absolute_sites: Vec<SectionRelocationId>,
    /// ppc64: a Power10 call (`R_PPC64_REL24_NOTOC`) goes through the PLT.
    /// Such a call enters with no TOC pointer in r2, so the loader must not
    /// bind it to a local entry point (`DT_PPC64_OPT`'s multi-TOC bit).
    pub notoc_plt: bool,
    /// ppc64: a TOC-relative reference (`R_PPC64_TOC16*`) needs the TOC
    /// base, `.got` + 0x8000, so `.got` must exist even with no slots.
    pub toc_base: bool,
    /// Imports a relaxation consumed: the `__tls_get_addr` call an
    /// executable's general- or local-dynamic TLS sequence drops. The live
    /// section still references them, so they stay in `.dynsym` (LLD marks
    /// them used before relaxing, and GNU ld keeps them too).
    pub relaxed_imports: Vec<GlobalId>,
}

impl ScanResult {
    /// Drop repeated demands, keeping first occurrences so the link-wide slot
    /// assignment is unchanged. Every reference pushes a demand, so a file
    /// that calls one import ten times offers ten identical ones (a debug
    /// Rust link: 64,748 GOT keys for 12,766 entries). Folding them here, in
    /// the parallel per-file scan, keeps that work off the serial merge.
    pub fn deduped(mut self) -> Self {
        dedup(&mut self.got);
        dedup(&mut self.imports);
        dedup(&mut self.ifunc_targets);
        if let Some(targets) = &mut self.canonical_ifuncs {
            dedup(targets);
        }
        dedup(&mut self.relaxed_imports);
        self
    }
}

fn dedup<T: Copy + Eq + std::hash::Hash>(items: &mut Vec<T>) {
    if items.len() > 8 {
        let mut seen = FxHashSet::default();
        items.retain(|item| seen.insert(*item));
    }
}

/// Whether a relocation target's address moves with the load address: a
/// global the image relocates or imports, or a local defined in a section.
#[inline(always)]
pub fn target_moves(
    obj: &ObjectFile,
    global_flags: &[u8],
    gidx: Option<GlobalId>,
    si: usize,
) -> bool {
    match gidx {
        Some(g) => global_flags[g.index()] & (GF_BASE_REL | GF_DYNAMIC) != 0,
        None => obj
            .symbols
            .get(si)
            .is_some_and(|s| !s.is_abs() && !s.is_undef()),
    }
}

/// Whether a relocation target is an object's SHN_ABS symbol: a fixed
/// number, which a PC-relative reference in a position-independent image
/// cannot reach (it would land at the load base plus the value). `flags` are
/// the global's `GF_*` flags. `--defsym` values are not counted: like lld's
/// script-defined symbols, they are left alone.
#[inline]
pub fn target_is_absolute(
    obj: &ObjectFile,
    resolution: &Resolution,
    flags: u8,
    gidx: Option<GlobalId>,
    si: usize,
) -> bool {
    match gidx {
        Some(g) => {
            flags & (GF_BASE_REL | GF_DYNAMIC) == 0
                && matches!(resolution.globals[g.index()].def, Definition::Section(_))
        }
        None => obj.symbols.get(si).is_some_and(|s| s.is_abs()),
    }
}

/// A symbol's name for diagnostics; a section symbol's is its section's.
pub fn symbol_name(obj: &ObjectFile, si: usize) -> String {
    obj.sym_display_name(si).into_owned()
}

/// A relocation against symbol `si` that position-independent code would
/// not have used; `what` says why the output cannot carry it out. `name` is
/// the target's relocation-name table.
pub fn pic_error(
    name: fn(u32) -> String,
    obj: &ObjectFile,
    rtype: u32,
    si: usize,
    what: &str,
) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: {} against `{}` {what}; recompile with -fPIC",
        obj.name,
        name(rtype),
        symbol_name(obj, si),
    ))
}

/// What a general-dynamic access becomes on the targets that relax it this
/// way (s390x, SPARC): the scan and the writer must agree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsForm {
    /// A shared library: the TLS-address call with a tls_index GOT pair.
    GeneralDynamic,
    /// An executable reaching a thread-local the loader places: the TP
    /// offset from a GOT slot.
    InitialExec,
    /// An executable's own thread-local: the TP offset itself.
    LocalExec,
}

/// The form a general-dynamic access takes. `interposable`: the symbol is
/// imported or preemptible.
#[inline]
pub fn tls_form(shared: bool, interposable: bool) -> TlsForm {
    if shared {
        TlsForm::GeneralDynamic
    } else if interposable {
        TlsForm::InitialExec
    } else {
        TlsForm::LocalExec
    }
}

/// Imports named by absolute pointers in `.eh_frame` (a personality routine
/// or LSDA) on targets whose frame data is otherwise PC-relative. An
/// executable supplies an imported routine's address itself, from a
/// canonical PLT entry, as mold does. A PIC image would need a dynamic
/// relocation in the read-only frame data, which bald does not emit, so that
/// is refused.
pub fn scan_eh_frame_absolute(
    common: &ScanCommonInputs<'_>,
    pic: bool,
    obj: &ObjectFile,
    file_idx: FileId,
    shndx: usize,
    absolute: u32,
    imports: &mut Vec<(GlobalId, ImportKind)>,
) -> Result<()> {
    for rela in obj.relas_for(shndx)? {
        if rela.rtype() != absolute {
            continue;
        }
        let si = SymbolId::from_u32(rela.sym()).index();
        if pic {
            return Err(bald_error::unsupported(format!(
                "{}: an absolute pointer to `{}` in .eh_frame needs a dynamic relocation, which \
                 bald does not emit there; recompile with -fPIC",
                obj.name,
                obj.sym_display_name(si)
            )));
        }
        if let Some(index) = si.checked_sub(obj.first_global)
            && let Some(&g) = common.resolution.file_globals[file_idx.index()].get(index)
            && common.global_flags[g.index()] & GF_DYNAMIC != 0
        {
            imports.push((g, ImportKind::Direct));
            imports.push((g, ImportKind::AbsRef));
        }
    }
    Ok(())
}

/// Link-wide state shared by every per-file relocation scan.
#[derive(Clone, Copy)]
pub struct ScanContext<'a> {
    pub arch: Arch,
    pub inputs: ScanInputs<'a>,
    pub x86: X86ScanOptions<'a>,
    pub arm: bald_args_elf::ArmOptions,
    pub lld: bool,
}

/// Inputs consumed by the non-x86 scanners, grouped around the common subset
/// x86-64 consumes too.
#[derive(Clone, Copy)]
pub struct ScanInputs<'a> {
    pub files: &'a [FileRef<'a>],
    pub common: ScanCommonInputs<'a>,
}

/// Inputs every architecture-specific relocation scanner consumes.
#[derive(Clone, Copy)]
pub struct ScanCommonInputs<'a> {
    pub resolution: &'a Resolution<'a>,
    pub section_flags: &'a [u64],
    pub global_flags: &'a [u8],
    pub shared: bool,
    /// A PIE or a shared library.
    pub pic: bool,
    pub has_ifuncs: bool,
    /// Some global is an import or a preemptible export.
    pub has_interposable: bool,
    /// ld.lld's dialect.
    pub lld: bool,
    pub no_copy_reloc: bool,
    /// `-z notext` keeps read-only absolute words dynamic ([`notext_words`]).
    pub notext_words: bool,
    /// GNU ld's position-dependent executable under `-z notext` keeps a
    /// read-only word naming a library's protected symbol a symbolic text
    /// relocation ([`notext_protected_words`]).
    pub notext_protected: bool,
}

/// Under `-z notext`, whether an absolute pointer word in a read-only section
/// stays a symbolic dynamic relocation (a text relocation) as one in writable
/// data does, rather than an import's copy or canonical PLT entry (and, in a
/// PIC image, a loader-bound weak reference's link-time zero, which
/// [`GF_NOTEXT_WORD`] marks): lld's choice everywhere, GNU ld's in a PIC image
/// on targets other than x86-64, and in any LoongArch executable.
#[inline]
pub fn notext_words(arch: Arch, notext: bool, lld: bool, pic: bool) -> bool {
    notext && (lld || (pic || arch.is_loongarch() || arch == Arch::Ppc32) && arch != Arch::X86_64)
}

/// GNU ld's position-dependent RISC-V or ARM executable under `-z notext`:
/// a read-only word naming a shared library's symbol takes a copy or a
/// canonical PLT entry ([`notext_words`] is false), except one naming a
/// protected symbol, which neither can stand for: that stays a symbolic
/// text relocation, as in lld (`ImportKind::NotextDirect`).
#[inline]
pub fn notext_protected_words(arch: Arch, notext: bool, lld: bool, pic: bool) -> bool {
    notext && !lld && !pic && (arch.is_riscv() || arch.is_arm() || arch == Arch::S390x)
}

/// What an executable's read-only absolute word asks of the shared library
/// symbol it names: a copy or canonical PLT entry ([`notext_protected_words`]).
#[inline(always)]
pub fn readonly_word_import(common: &ScanCommonInputs<'_>) -> ImportKind {
    if common.notext_protected {
        ImportKind::NotextDirect
    } else {
        ImportKind::Direct
    }
}

/// GNU ld under `-z nocopyreloc`: an executable's read-only absolute word
/// naming a shared library's object (anything but a function) is a symbolic
/// text relocation rather than a copy, as GNU ld writes it under `-z notext`
/// (under `-z text` it is then refused as one). A protected object is still
/// refused (`ImportKind::TextWord`). lld's rule is [`notext_words`].
#[inline]
pub fn nocopy_object_word(common: &ScanCommonInputs<'_>, global: GlobalId) -> bool {
    !common.lld && common.no_copy_reloc && !dynamic_pc32(common.resolution, global)
}

/// Whether a position-dependent executable's writable words naming a
/// loader-bound undefined weak reference stay symbolic records (ppc64's
/// `.toc` words for crtstuff's `_ITM_*` hooks, as lld leaves them). Not on
/// x86-64, RISC-V or LoongArch, where GNU ld and lld write the link-time
/// value and glibc's loader would leave the word 0, addend and all.
#[inline]
pub fn nopie_weak_words(arch: Arch) -> bool {
    !matches!(
        arch,
        Arch::X86_64 | Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be
    ) && !arch.is_loongarch()
}

/// A field the loader fills with a record of its own type when the scan
/// lists it as an absolute site: ppc64's DTPREL64 and TPREL64, and its
/// narrow or PC-relative fields naming a loader-bound weak reference (GNU
/// ld's position-dependent executable), LoongArch's TLS_DTPREL32/64.
#[inline]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn loader_type_word(arch: Arch, rtype: u32) -> bool {
    use bald_elf_loongarch::{R_LARCH_TLS_DTPREL32, R_LARCH_TLS_DTPREL64};
    use bald_elf_m68k::{R_68K_8, R_68K_16, R_68K_PC32};
    use bald_elf_ppc32::{R_PPC_DTPREL32, R_PPC_REL32, R_PPC_TPREL32};
    use bald_elf_ppc64::{
        R_PPC64_ADDR16, R_PPC64_ADDR32, R_PPC64_DTPREL64, R_PPC64_REL32, R_PPC64_REL64,
        R_PPC64_TPREL64,
    };
    use bald_elf_sh4::R_SH_REL32;
    use bald_elf_sparc64 as sparc;
    match arch {
        Arch::Ppc32 => return matches!(rtype, R_PPC_DTPREL32 | R_PPC_TPREL32 | R_PPC_REL32),
        Arch::M68k => return matches!(rtype, R_68K_8 | R_68K_16 | R_68K_PC32),
        Arch::Sh4 | Arch::Sh4Be => return rtype == R_SH_REL32,
        Arch::Sparc64 => {
            return matches!(
                sparc::r_type(rtype),
                sparc::R_SPARC_8
                    | sparc::R_SPARC_16
                    | sparc::R_SPARC_32
                    | sparc::R_SPARC_UA16
                    | sparc::R_SPARC_UA32
                    | sparc::R_SPARC_5
                    | sparc::R_SPARC_6
                    | sparc::R_SPARC_7
                    | sparc::R_SPARC_10
                    | sparc::R_SPARC_11
                    | sparc::R_SPARC_13
                    | sparc::R_SPARC_22
                    | sparc::R_SPARC_OLO10
                    | sparc::R_SPARC_LO10
                    | sparc::R_SPARC_HI22
                    | sparc::R_SPARC_LOX10
                    | sparc::R_SPARC_HIX22
                    | sparc::R_SPARC_HH22
                    | sparc::R_SPARC_HM10
                    | sparc::R_SPARC_LM22
                    | sparc::R_SPARC_H44
                    | sparc::R_SPARC_M44
                    | sparc::R_SPARC_L44
                    | sparc::R_SPARC_REGISTER
            );
        }
        _ => {}
    }
    arch.is_ppc64()
        && matches!(
            rtype,
            R_PPC64_DTPREL64
                | R_PPC64_TPREL64
                | R_PPC64_ADDR32
                | R_PPC64_ADDR16
                | R_PPC64_REL32
                | R_PPC64_REL64
        )
        || arch.is_loongarch() && matches!(rtype, R_LARCH_TLS_DTPREL32 | R_LARCH_TLS_DTPREL64)
}

/// A ppc64 shared library's R_PPC64_TPREL64 word (GNU ld): never
/// base-relative; naming this module's own variable, its record has no
/// symbol and the variable's offset in the TLS segment as addend.
#[inline(always)]
pub fn tp_word(arch: Arch, rtype: u32) -> bool {
    rtype == bald_elf_ppc64::R_PPC64_TPREL64 && arch.is_ppc64()
        || rtype == bald_elf_ppc32::R_PPC_TPREL32 && arch == Arch::Ppc32
}

/// GNU ld's policy for a narrow absolute field (no dynamic record fills it)
/// in a PIC output against a symbol that does not move.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NarrowField {
    /// Taken: AArch64's checked MOVW groups.
    Accept,
    /// Refused against an undefined weak reference: AArch64 ABS16/ABS32,
    /// RISC-V R_RISCV_32 (and x86-64's narrow words, Y28-2).
    RefuseWeak,
    /// Refused against any global: AArch64 MOVW_UABS_G*_NC and G3, RISC-V
    /// HI20.
    RefuseAll,
}

/// Refuse a narrow absolute field in a PIC output against a global that does
/// not move, as Y28-2 does on x86-64: lld refuses one the loader may bind (an
/// undefined weak reference it leaves to the loader, a shared library's
/// preemptible symbol), GNU ld as `gnu` says.
#[cold]
#[inline(never)]
pub fn check_narrow_field(
    name: fn(u32) -> String,
    (obj, rtype, si): (&ObjectFile, u32, usize),
    flags: u8,
    lld: bool,
    gnu: NarrowField,
) -> Result<()> {
    let refused = if lld {
        flags & GF_INTERPOSABLE != 0
    } else {
        gnu == NarrowField::RefuseAll
            || gnu == NarrowField::RefuseWeak && flags & GF_UNDEFINED_WEAK != 0
    };
    if refused {
        return Err(pic_error(
            name,
            obj,
            rtype,
            si,
            "cannot be used against a symbol the loader may bind in a position-independent \
             output",
        ));
    }
    Ok(())
}

/// Policy used only by the x86-64 relocation scanner.
#[derive(Clone, Copy)]
pub struct X86ScanOptions<'a> {
    pub has_interposable: bool,
    /// Some global is an object's absolute symbol ([`absolute_global`]).
    pub has_absolute: bool,
    pub pie: bool,
    /// `-z noreloc-overflow`: R_X86_64_32 is an absolute word the loader
    /// relocates (R_X86_64_RELATIVE), not a refusal.
    pub no_reloc_overflow: bool,
    /// GOT-load relaxation is on (no `--no-relax`); AArch64's too.
    pub relax: bool,
    /// A relaxable GOT load may keep its slot all the same: without
    /// `relax`, outside PIC (absolute targets), or with `far_got`.
    pub keep_slots: bool,
    /// Targets a relaxed GOT load cannot reach from some site in an earlier
    /// layout (see bald-got-reach): they keep their slots, on AArch64 too.
    pub far_got: Option<&'a FxHashSet<GotTarget>>,
}

/// Instruction-relaxation decision for GOT-relative relocations.
/// Must be a pure function of the input bytes so the scan pass (deciding GOT
/// slot allocation) and the apply pass agree.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotUse {
    /// `mov sym@GOTPCREL(%rip), %reg` → `lea sym(%rip), %reg`
    RelaxMovToLea,
    /// `call *sym@GOTPCREL(%rip)` → `addr32 call sym`
    RelaxCallToDirect,
    RelaxJumpToDirect,
    /// Keep a real GOT slot.
    Slot,
}

/// Whether a GOT-relative load of this target may become a PC-relative
/// address: a defined target the loader cannot preempt, whose value moves
/// with a position-independent image. `global` holds a global target's
/// flags; a local target is `local`. The scan and apply passes both ask.
pub fn gotpcrel_relaxable(
    global: Option<u8>,
    local: &bald_elf_abi::Sym,
    pic: bool,
    ifuncs: bool,
) -> bool {
    match global {
        Some(flags) => {
            flags & GF_RELAXABLE != 0
                && (!pic || flags & GF_BASE_REL != 0)
                && !(pic && ifuncs && flags & GF_IFUNC != 0)
        }
        None => {
            !local.is_undef()
                && !(pic
                    && (local.is_abs()
                        || (ifuncs && local.sym_type() == bald_elf_types::STT_GNU_IFUNC)))
        }
    }
}

/// How a relaxable GOT load ends up once addresses are known, as GNU ld and
/// lld choose it: PC-relative while the target is within ±2 GiB, else (no
/// PIC) an absolute `mov $imm32`, else the GOT slot after all. A non-PIC
/// `mov` of an absolute symbol takes the immediate first, as in GNU ld.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotReach {
    /// `lea sym(%rip), %reg` or `addr32 call sym`.
    PcRelative,
    /// `mov $sym, %reg` (sign-extended 32-bit immediate).
    Immediate,
    /// Out of reach: load the address from the GOT slot.
    Slot,
}

/// Decide [`GotReach`] for a relaxable site of kind `kind` (not
/// [`GotUse::Slot`]) at `place`, its target at `symbol`, the field's addend
/// `addend`. Each distance must stay `margin` inside the 32-bit range: the
/// layout's check passes a margin, so slots it adds absorb the drift of the
/// layout they cause, and the apply pass none.
#[inline]
pub fn gotpcrel_reach(
    kind: GotUse,
    pic: bool,
    absolute: bool,
    (symbol, addend, place): (i64, i64, i64),
    margin: i64,
) -> GotReach {
    let fits = |value: i64| -(1i64 << 31) + margin <= value && value < (1i64 << 31) - margin;
    let pc = fits(symbol.wrapping_add(addend).wrapping_sub(place));
    let imm = kind == GotUse::RelaxMovToLea && !pic && fits(symbol);
    if imm && (absolute || !pc) {
        GotReach::Immediate
    } else if pc {
        GotReach::PcRelative
    } else {
        GotReach::Slot
    }
}

/// Rewrite a relaxable `mov sym@GOTPCREL(%rip), %reg` (legacy REX or APX
/// REX2, whose field is at `off`) to `mov $imm32, %reg`.
pub fn rewrite_mov_to_immediate(dst: &mut [u8], off: usize, apx: bool) {
    let (prefix, modrm) = (dst[off - 3], dst[off - 1]);
    dst[off - 3] = if apx {
        rex2_reg_to_rm(prefix)
    } else {
        // REX.R moves to REX.B: the register is ModRM.rm in the new form.
        0x48 | ((prefix >> 2) & 1)
    };
    dst[off - 2] = 0xc7;
    dst[off - 1] = 0xc0 | ((modrm >> 3) & 7);
}

pub fn classify_gotpcrel(
    rtype: u32,
    sec: &[u8],
    r_offset: u64,
    addend: i64,
    executable: bool,
) -> GotUse {
    // Relaxation requires the standard -4 addend (value points at the end of
    // the 4-byte field, i.e. the next instruction).
    if addend != -4 {
        return GotUse::Slot;
    }
    let Ok(off) = usize::try_from(r_offset) else {
        return GotUse::Slot;
    };
    let Some(prefix) = sec.get(..off) else {
        return GotUse::Slot;
    };
    if sec.len() - off < 4 {
        return GotUse::Slot;
    }
    // Match suffixes of one checked prefix. This proves every instruction
    // byte is in bounds without repeating bounds checks for individual bytes.
    match (rtype, prefix) {
        (R_X86_64_REX_GOTPCRELX, [.., 0x48..=0x4f, 0x8b, modrm]) if modrm & 0xc7 == 0x05 => {
            GotUse::RelaxMovToLea
        }
        // APX REX2 carries W in its payload and needs the complete prefix.
        (R_X86_64_CODE_4_GOTPCRELX, [.., 0xd5, payload, 0x8b, modrm])
            if payload & 0x08 != 0 && modrm & 0xc7 == 0x05 =>
        {
            GotUse::RelaxMovToLea
        }
        (R_X86_64_GOTPCRELX, [.., 0xff, 0x15]) => GotUse::RelaxCallToDirect,
        (R_X86_64_GOTPCRELX, [.., 0xff, 0x25]) => GotUse::RelaxJumpToDirect,
        // Legacy GOTPCREL has no assembler relaxation promise. Only accept
        // the same complete instruction forms in executable sections; callers
        // separately prove local binding and a concrete symbol address.
        (R_X86_64_GOTPCREL, [.., 0xff, 0x15]) if executable => GotUse::RelaxCallToDirect,
        (R_X86_64_GOTPCREL, [.., 0x48..=0x4f, 0x8b, modrm])
            if executable && modrm & 0xc7 == 0x05 =>
        {
            GotUse::RelaxMovToLea
        }
        _ => GotUse::Slot,
    }
}

/// The call-instruction form of a TLSLD sequence (determines rewrite length).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LdForm {
    /// `call __tls_get_addr` (e8 rel32)
    Direct,
    /// `call *__tls_get_addr@GOT(%rip)` (ff 15 rel32)
    Indirect,
    /// The large code model's call through the GOT base (see
    /// [`large_model_call`]).
    Large,
}

/// The call-instruction form of a TLSGD sequence (determines rewrite length).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GdForm {
    /// The small model's 16-byte sequence, direct or indirect call.
    Small,
    /// The large model's 22-byte sequence (see [`large_model_call`]).
    Large,
}

/// gcc's `-mcmodel=large -fPIC` call after a GD/LD `lea ...(%rip), %rdi`
/// whose displacement is at `off`:
///   48 b8 xx*8    movabs $__tls_get_addr@PLTOFF, %rax
///   48|4c 01 xx   add %reg, %rax           (%reg holds the GOT base)
///   ff d0         call *%rax
/// GNU ld and mold rewrite the whole 22 bytes, `lea` included.
fn large_model_call(sec: &[u8], off: usize) -> bool {
    off + 19 <= sec.len()
        && sec[off + 4..off + 6] == [0x48, 0xb8]
        && matches!(sec[off + 14], 0x48 | 0x4c)
        && sec[off + 15] == 0x01
        && sec[off + 16] & 0xc7 == 0xc0
        && sec[off + 17..off + 19] == [0xff, 0xd0]
}

/// Validate a TLSGD code sequence (psABI general-dynamic, small model):
///   66 48 8d 3d xx xx xx xx    data16 lea x@tlsgd(%rip), %rdi
///   66 66 48 e8 xx xx xx xx    data16 data16 rex64 call __tls_get_addr
/// (or 66 48 ff 15 for the indirect-call variant). Both relax to the same
/// 16-byte LE sequence. The large model's sequence is a plain
/// `48 8d 3d` `lea` followed by [`large_model_call`].
pub fn tlsgd_form(sec: &[u8], r_offset: u64) -> Option<GdForm> {
    let off = r_offset as usize;
    if off < 3 || off + 12 > sec.len() {
        return None;
    }
    if off >= 4 && sec[off - 4..off] == [0x66, 0x48, 0x8d, 0x3d] {
        let call = &sec[off + 4..off + 8];
        return (call == [0x66, 0x66, 0x48, 0xe8] || call == [0x66, 0x48, 0xff, 0x15])
            .then_some(GdForm::Small);
    }
    (sec[off - 3..off] == [0x48, 0x8d, 0x3d] && large_model_call(sec, off)).then_some(GdForm::Large)
}

/// Validate a TLSDESC code sequence (-mtls-dialect=gnu2, small model):
///   REX.W [+REX.R] 8d /r    lea x@tlsdesc(%rip), %reg
///
/// The call convention mandates that the descriptor reach %rax, and the
/// paired R_X86_64_TLSDESC_CALL does sit on `call *(%rax)` (ff 10), but the
/// `lea` may land in any register with a `mov` to %rax after it: GCC emits
/// exactly that under register pressure. Requiring %rax here rejected code
/// GNU ld relaxes happily, turning a valid `-mtls-dialect=gnu2` link into an
/// error. Only the addressing form matters — RIP-relative with a 32-bit
/// displacement — because the rewrite preserves whichever register it finds.
/// With `apx` (R_X86_64_CODE_4_GOTPC32_TLSDESC) the prefix is REX2 — `d5`
/// and a payload with W set — reaching %r16-%r31.
pub fn tlsdesc_relaxable(sec: &[u8], r_offset: u64, apx: bool) -> bool {
    let off = r_offset as usize;
    if off < 3 + usize::from(apx) || off + 4 > sec.len() {
        return false;
    }
    let (rex, opcode, modrm) = (sec[off - 3], sec[off - 2], sec[off - 1]);
    // REX.W, optionally REX.R for %r8-%r15; RIP-relative operand (mod 00,
    // rm 101) is what makes the displacement this relocation's field.
    let prefix = if apx {
        sec[off - 4] == 0xd5 && rex & 0x08 != 0
    } else {
        rex == 0x48 || rex == 0x4c
    };
    prefix && opcode == 0x8d && modrm & 0xc7 == 0x05
}

/// The destination register of a validated legacy TLSDESC `lea`, 0-15.
pub fn tlsdesc_register(sec: &[u8], r_offset: u64) -> u8 {
    let off = r_offset as usize;
    let (rex, modrm) = (sec[off - 3], sec[off - 1]);
    ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07)
}

/// How an executable's initial-exec load of a local thread-local becomes
/// local-exec: the TP offset is a link-time constant, so the GOT slot goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotTpRewrite {
    /// `mov x@gottpoff(%rip), %reg` → `mov $tpoff, %reg`
    MovImm,
    /// `add x@gottpoff(%rip), %reg` → `lea tpoff(%reg), %reg`
    LeaDisp,
    /// `add x@gottpoff(%rip), %rsp|%r12` → `add $tpoff, %reg` (`lea` would
    /// need a SIB byte there)
    AddImm,
}

/// The rewrite GNU ld and lld apply to an R_X86_64_GOTTPOFF (and mold to
/// the APX `mov` form), or None when the instruction is not one of them.
pub fn gottpoff_relaxable(rtype: u32, sec: &[u8], r_offset: u64) -> Option<GotTpRewrite> {
    let off = r_offset as usize;
    if off < 3 || off + 4 > sec.len() || sec[off - 1] & 0xc7 != 0x05 {
        return None;
    }
    let (prefix, opcode) = (sec[off - 3], sec[off - 2]);
    if rtype == R_X86_64_CODE_4_GOTTPOFF {
        // REX2 with W, no index/base extensions: only `mov` has a rewrite.
        return (off >= 4 && sec[off - 4] == 0xd5 && prefix & 0xbb == 0x08 && opcode == 0x8b)
            .then_some(GotTpRewrite::MovImm);
    }
    if prefix != 0x48 && prefix != 0x4c {
        return None;
    }
    match opcode {
        0x8b => Some(GotTpRewrite::MovImm),
        0x03 if (sec[off - 1] >> 3) & 7 == 4 => Some(GotTpRewrite::AddImm),
        0x03 => Some(GotTpRewrite::LeaDisp),
        _ => None,
    }
}

/// Rewrite the instruction ahead of a relaxable GOTTPOFF field in `dst` from
/// its input bytes `src`; the caller then stores the TP offset in the field.
/// `apx` marks the REX2 form, which has only the `mov` rewrite.
pub fn rewrite_gottpoff(
    dst: &mut [u8],
    off: usize,
    src: &[u8],
    src_off: usize,
    rewrite: GotTpRewrite,
    apx: bool,
) {
    let (prefix, modrm) = (src[src_off - 3], src[src_off - 1]);
    let reg = (modrm >> 3) & 7;
    dst[off - 3] = if apx {
        rex2_reg_to_rm(prefix)
    } else {
        // REX.R moves to REX.B; `lea` addresses through the register it
        // writes, so it keeps REX.R as well.
        let base = (prefix >> 2) & 1;
        match rewrite {
            GotTpRewrite::LeaDisp => prefix | base,
            GotTpRewrite::MovImm | GotTpRewrite::AddImm => 0x48 | base,
        }
    };
    let (opcode, modrm) = match rewrite {
        GotTpRewrite::MovImm => (0xc7, 0xc0 | reg),
        GotTpRewrite::LeaDisp => (0x8d, 0x80 | (reg << 3) | reg),
        GotTpRewrite::AddImm => (0x81, 0xc0 | reg),
    };
    dst[off - 2] = opcode;
    dst[off - 1] = modrm;
}

/// Move a REX2 payload's ModRM.reg extension bits (R4, R3) to the ModRM.rm
/// ones (B4, B3), keeping W: what `lea m, %reg` → `mov $imm, %reg` needs.
pub fn rex2_reg_to_rm(payload: u8) -> u8 {
    (payload & 0x08) | ((payload >> 2) & 0x10) | ((payload >> 2) & 0x01)
}

/// Validate a TLSLD code sequence (psABI local-dynamic):
///   48 8d 3d xx xx xx xx    lea x@tlsld(%rip), %rdi
///   e8 xx xx xx xx          call __tls_get_addr        (Direct)
///   ff 15 xx xx xx xx       call *__tls_get_addr@GOT   (Indirect)
/// or the large model's [`large_model_call`]                  (Large)
pub fn tlsld_form(sec: &[u8], r_offset: u64) -> Option<LdForm> {
    let off = r_offset as usize;
    if off < 3 || off + 5 > sec.len() || sec[off - 3..off] != [0x48, 0x8d, 0x3d] {
        return None;
    }
    if sec[off + 4] == 0xe8 && off + 9 <= sec.len() {
        Some(LdForm::Direct)
    } else if off + 10 <= sec.len() && sec[off + 4..off + 6] == [0xff, 0x15] {
        Some(LdForm::Indirect)
    } else if large_model_call(sec, off) {
        Some(LdForm::Large)
    } else {
        None
    }
}

/// Resolve a relocation's target to an ifunc canonical-address demand, if
/// its ultimate definition is STT_GNU_IFUNC. `gidx` is the target's global,
/// whose `GF_IFUNC` flag says so without a trip through the defining file's
/// symbol table (a cache miss per relocation in a link with any IFUNC).
#[doc(hidden)]
#[inline(always)]
pub fn ifunc_target(
    obj: &ObjectFile,
    global_flags: &[u8],
    gidx: Option<GlobalId>,
    target: InputSymbolId,
) -> Option<GotTarget> {
    match gidx {
        Some(g) => (global_flags[g.index()] & GF_IFUNC != 0).then(|| GotTarget::global(g)),
        None => (obj.symbols.get(target.sym.index())?.sym_type() == STT_GNU_IFUNC)
            .then(|| GotTarget::local(target.file, target.sym)),
    }
}

/// Per-global flag bits, precomputed once after resolve so the per-relocation
/// scan tests one byte in a dense array instead of chasing
/// file_globals -> globals[gidx].def -> defining symbol (three dependent
/// loads into scattered tables) for every relocation.
pub const GF_INTERPOSABLE: u8 = 1 << 0;
pub const GF_RELAXABLE: u8 = 1 << 1;
pub const GF_BASE_REL: u8 = 1 << 2;
pub const GF_DYNAMIC: u8 = 1 << 3;
pub const GF_IFUNC: u8 = 1 << 4;
/// Resolution found no definition for this weak symbol.
pub const GF_UNDEFINED_WEAK: u8 = 1 << 5;
/// x86 SIZE reference whose as-needed provider was dropped: no loader record.
pub const GF_STATIC_SIZE: u8 = 1 << 6;
/// A loader-bound undefined weak reference whose absolute words stay
/// symbolic in read-only sections too ([`notext_words`] in a PIC image,
/// were it `-z notext`: under `-z text` such a word is refused).
pub const GF_NOTEXT_WORD: u8 = 1 << 7;

/// Whether a global's flags say an object's SHN_ABS symbol defines it and
/// binds it locally: its value does not move with the image, so nothing
/// PC-relative in a position-independent output can reach it. (A section
/// definition bound locally is the only one relaxable and not
/// base-relative.)
#[inline(always)]
pub fn absolute_global(flags: u8) -> bool {
    flags & (GF_RELAXABLE | GF_BASE_REL | GF_DYNAMIC) == GF_RELAXABLE
}

/// A PC-relative relocation against an absolute symbol in a
/// position-independent output, which would resolve to the load address
/// plus the value. GNU ld, lld and mold all refuse it.
#[cold]
pub fn absolute_pc_error(
    name: fn(u32) -> String,
    obj: &ObjectFile,
    rtype: u32,
    si: usize,
) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: relocation {} cannot refer to absolute symbol `{}` in a position-independent output",
        obj.name,
        name(rtype),
        symbol_name(obj, si),
    ))
}

/// Whether an i386 PIE's R_386_PC32 naming `global` is the loader's to
/// fill: non-PIC code's call to, or address of, a shared library's
/// function, whose PLT entry jumps through %ebx, which such code does not
/// set up. GNU ld and lld emit a dynamic R_386_PC32 (a text relocation, so
/// only under `-z notext` in code).
#[inline]
pub fn dynamic_pc32(resolution: &Resolution, global: GlobalId) -> bool {
    matches!(
        resolution.globals[global.index()].def,
        Definition::Dynamic {
            sym_type: STT_FUNC | STT_GNU_IFUNC,
            ..
        }
    )
}

/// Direct addresses of locally bound x86-64 IFUNCs use a canonical IPLT in LLD.
pub fn canonical_ifunc_address(machine: u16, kind: u32) -> bool {
    use bald_elf_types::{
        EM_X86_64, R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
        R_X86_64_GOTOFF64, R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64,
    };
    machine == EM_X86_64
        && matches!(
            kind,
            R_X86_64_64
                | R_X86_64_PC32
                | R_X86_64_PC64
                | R_X86_64_GOTOFF64
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_16
                | R_X86_64_8
                | R_X86_64_PC16
                | R_X86_64_PC8
        )
}
