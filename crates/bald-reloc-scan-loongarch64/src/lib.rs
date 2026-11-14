//! LoongArch relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, a dynamic symbol — and a refusal, by name, for
//! every type bald does not carry out. Also the symbol and instruction
//! predicates the relaxation planner and the relocation writer must agree on.

pub mod tls_models;

use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_loongarch::{
    R_LARCH_32, R_LARCH_32_PCREL, R_LARCH_64, R_LARCH_64_PCREL, R_LARCH_ABS_HI20, R_LARCH_ABS_LO12, R_LARCH_ABS64_HI12,
    R_LARCH_ABS64_LO20, R_LARCH_ADD_ULEB128, R_LARCH_ADD6, R_LARCH_ADD8, R_LARCH_ADD16, R_LARCH_ADD32, R_LARCH_ADD64,
    R_LARCH_ALIGN, R_LARCH_B16, R_LARCH_B21, R_LARCH_B26, R_LARCH_CALL30, R_LARCH_CALL36, R_LARCH_GOT_HI20,
    R_LARCH_GOT_LO12, R_LARCH_GOT_PC_HI20, R_LARCH_GOT_PC_LO12, R_LARCH_GOT_PCADD_HI20, R_LARCH_GOT_PCADD_LO12,
    R_LARCH_GOT64_HI12, R_LARCH_GOT64_LO20, R_LARCH_GOT64_PC_HI12, R_LARCH_GOT64_PC_LO20, R_LARCH_MARK_LA,
    R_LARCH_MARK_PCREL, R_LARCH_NONE, R_LARCH_PCADD_HI20, R_LARCH_PCADD_LO12, R_LARCH_PCALA_HI20, R_LARCH_PCALA_LO12,
    R_LARCH_PCALA64_HI12, R_LARCH_PCALA64_LO20, R_LARCH_PCREL20_S2, R_LARCH_RELAX, R_LARCH_SOP_POP_32_U,
    R_LARCH_SOP_PUSH_PCREL, R_LARCH_SUB_ULEB128, R_LARCH_SUB6, R_LARCH_SUB8, R_LARCH_SUB16, R_LARCH_SUB32,
    R_LARCH_SUB64, R_LARCH_TLS_DESC_CALL, R_LARCH_TLS_DESC_LD, R_LARCH_TLS_DESC_PC_HI20, R_LARCH_TLS_DESC_PC_LO12,
    R_LARCH_TLS_DESC_PCADD_HI20, R_LARCH_TLS_DESC_PCADD_LO12, R_LARCH_TLS_DESC_PCREL20_S2, R_LARCH_TLS_DESC64_PC_HI12,
    R_LARCH_TLS_DESC64_PC_LO20, R_LARCH_TLS_DTPREL32, R_LARCH_TLS_DTPREL64, R_LARCH_TLS_GD_HI20,
    R_LARCH_TLS_GD_PC_HI20, R_LARCH_TLS_GD_PCADD_HI20, R_LARCH_TLS_GD_PCADD_LO12, R_LARCH_TLS_GD_PCREL20_S2,
    R_LARCH_TLS_IE_HI20, R_LARCH_TLS_IE_LO12, R_LARCH_TLS_IE_PC_HI20, R_LARCH_TLS_IE_PC_LO12,
    R_LARCH_TLS_IE_PCADD_HI20, R_LARCH_TLS_IE_PCADD_LO12, R_LARCH_TLS_IE64_HI12, R_LARCH_TLS_IE64_LO20,
    R_LARCH_TLS_IE64_PC_HI12, R_LARCH_TLS_IE64_PC_LO20, R_LARCH_TLS_LD_HI20, R_LARCH_TLS_LD_PC_HI20,
    R_LARCH_TLS_LD_PCADD_HI20, R_LARCH_TLS_LD_PCADD_LO12, R_LARCH_TLS_LD_PCREL20_S2, R_LARCH_TLS_LE_ADD_R,
    R_LARCH_TLS_LE_HI20, R_LARCH_TLS_LE_HI20_R, R_LARCH_TLS_LE_LO12, R_LARCH_TLS_LE_LO12_R, R_LARCH_TLS_LE64_HI12,
    R_LARCH_TLS_LE64_LO20, is_addi_d, is_ld_d, rd, rj,
};
use bald_elf_types::{SHN_ABS, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, STT_GNU_IFUNC};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, FileRef, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::{GlobalSet, ImportKind};
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_INTERPOSABLE, NarrowField, ScanInputs, ScanResult, check_narrow_field};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};
use bald_resolve_types::{Definition, Resolution};
use std::cell::Cell;

/// Relocations that neither need link state nor carry a value of their own
/// worth a symbol lookup: markers, in-section branches, label arithmetic and
/// the low halves of pairs whose high half the scan anchors on.
fn inert(rtype: u32) -> bool {
    matches!(
        rtype,
        R_LARCH_PCADD_LO12
            | R_LARCH_GOT_PC_LO12
            | R_LARCH_GOT_PCADD_LO12
            | R_LARCH_TLS_IE_PCADD_LO12
            | R_LARCH_TLS_LD_PCADD_LO12
            | R_LARCH_TLS_GD_PCADD_LO12
            | R_LARCH_TLS_DESC_PCADD_LO12
            | R_LARCH_NONE
            | R_LARCH_RELAX
            | R_LARCH_ALIGN
            | R_LARCH_MARK_LA
            | R_LARCH_MARK_PCREL
            | R_LARCH_ADD6
            | R_LARCH_ADD8
            | R_LARCH_ADD16
            | R_LARCH_ADD32
            | R_LARCH_ADD64
            | R_LARCH_SUB6
            | R_LARCH_SUB8
            | R_LARCH_SUB16
            | R_LARCH_SUB32
            | R_LARCH_SUB64
            | R_LARCH_ADD_ULEB128
            | R_LARCH_SUB_ULEB128
            | R_LARCH_TLS_DESC_LD
            | R_LARCH_TLS_DESC_CALL
            | R_LARCH_TLS_LE_ADD_R
    )
}

/// Is `relas[i]` blessed by the assembler as relaxable — followed by an
/// `R_LARCH_RELAX` at the same offset?
#[inline]
pub fn relaxable(relas: &Relocations<'_>, i: usize) -> bool {
    relas.get(i + 1).is_some_and(|r| r.rtype() == R_LARCH_RELAX && r.r_offset == relas.at(i).r_offset)
}

fn read32(bytes: &[u8], off: u64) -> Option<u32> {
    let off = usize::try_from(off).ok()?;
    Some(u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?))
}

/// A `pcalau12i` at `relas[i]` and its `lo_type` low half, both relaxable
/// and adjacent, where the low instruction satisfies `is_lo` and reads and
/// writes the register the high half set.
#[inline]
fn relaxable_pair(relas: &Relocations<'_>, i: usize, bytes: &[u8], lo_type: u32, is_lo: fn(u32) -> bool) -> bool {
    let (Some(lo), Some(_)) = (relas.get(i + 2), relas.get(i + 3)) else {
        return false;
    };
    if !relaxable(relas, i)
        || lo.rtype() != lo_type
        || lo.sym() != relas.at(i).sym()
        || lo.r_addend != relas.at(i).r_addend
        || lo.r_offset != relas.at(i).r_offset + 4
        || !relaxable(relas, i + 2)
    {
        return false;
    }
    let (Some(hi), Some(insn)) = (read32(bytes, relas.at(i).r_offset), read32(bytes, lo.r_offset)) else {
        return false;
    };
    is_lo(insn) && rd(hi) == rd(insn) && rd(insn) == rj(insn)
}

/// Adjacent GOT instructions, with optional relaxation markers. LLD's
/// size-preserving GOT-to-PC rewrite does not require those markers.
pub fn got_load_low_index(relas: &Relocations<'_>, i: usize, bytes: &[u8]) -> Option<usize> {
    let hi = relas.get(i)?;
    let low_index = i + if relaxable(relas, i) { 2 } else { 1 };
    let lo = relas.get(low_index)?;
    if hi.rtype() != R_LARCH_GOT_PC_HI20
        || lo.rtype() != R_LARCH_GOT_PC_LO12
        || hi.sym() != lo.sym()
        || hi.r_addend != lo.r_addend
        || hi.r_offset.checked_add(4)? != lo.r_offset
    {
        return None;
    }
    let high = read32(bytes, hi.r_offset)?;
    let low = read32(bytes, lo.r_offset)?;
    (high & 0xfe00_0000 == 0x1a00_0000 && is_ld_d(low) && rd(high) == rd(low) && rd(low) == rj(low))
        .then_some(low_index)
}

/// The `pcalau12i` + `ld.d` GOT load at `relas[i]` that mold rewrites when
/// the symbol's address is a link-time constant.
pub fn relaxable_got_load(relas: &Relocations<'_>, i: usize, bytes: &[u8]) -> bool {
    relaxable_pair(relas, i, bytes, R_LARCH_GOT_PC_LO12, is_ld_d)
}

/// The `pcalau12i` + `addi.d` address computation at `relas[i]` that a
/// `pcaddi` can replace.
pub fn relaxable_pcala(relas: &Relocations<'_>, i: usize, bytes: &[u8]) -> bool {
    relaxable_pair(relas, i, bytes, R_LARCH_PCALA_LO12, is_addi_d)
}

// A same-input-section displacement only shrinks during relaxation. Bound
// |S-P| + |A| rather than |S+A-P|: cancellation with A could otherwise
// turn a smaller symbol gap into a larger displacement. Page rounding at
// any eventual section base is covered by the conservative PCALA margin.
#[inline(always)]
fn same_section_got_reaches(s: Site<'_>) -> bool {
    let sym = if s.si() < s.cx.obj.first_global {
        s.si()
    } else {
        let Some(global) = s.gidx() else { return false };
        let Definition::Section(origin) = s.cx.common.resolution.globals[global.index()].def else { return false };
        if origin.file != s.cx.file {
            return false;
        }
        origin.sym.index()
    };
    let Some(target) = s.cx.obj.symbols.get(sym) else { return false };
    let shndx = target.st_shndx;
    if shndx < SHN_LORESERVE {
        if shndx == SHN_UNDEF || usize::from(shndx) != s.shndx {
            return false;
        }
    } else if shndx != SHN_XINDEX || s.cx.obj.sym_real_section(sym).is_none_or(|section| section.index() != s.shndx) {
        return false;
    }
    target.sym_type() != STT_GNU_IFUNC && bounded_pcala_gap(target.st_value, s.rela.r_offset, s.rela.r_addend)
}
fn bounded_pcala_gap(symbol: u64, place: u64, addend: i64) -> bool {
    symbol.abs_diff(place).checked_add(addend.unsigned_abs()).is_some_and(|span| span <= (1 << 31) - 0x1800)
}

/// Is a symbol's address fixed relative to the code that names it — defined
/// in this output, in a section, not interposable and not an IFUNC? That is
/// what lets a GOT load become an address computation. Absolute and
/// linker-defined symbols are left alone: the former do not slide with a PIE,
/// the latter do not have their final value while relaxation plans.
pub fn pcrel_linktime_const(
    files: &[FileRef],
    obj: &ObjectFile,
    file: FileId,
    resolution: &Resolution,
    preemptible: Option<&GlobalSet>,
    sym: usize,
) -> bool {
    let Some(s) = obj.symbols.get(sym) else {
        return false;
    };
    if sym < obj.first_global {
        return !s.is_undef() && s.st_shndx != SHN_ABS && s.sym_type() != STT_GNU_IFUNC;
    }
    let gidx = resolution.file_globals[file.index()][sym - obj.first_global];
    if preemptible.is_some_and(|p| p.contains(&gidx)) {
        return false;
    }
    match resolution.globals[gidx.index()].def {
        Definition::Section(r) => {
            let def = &files[r.file.index()].symbols[r.sym.index()];
            def.st_shndx != SHN_ABS && def.sym_type() != STT_GNU_IFUNC
        }
        Definition::Common { .. } => true,
        Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => false,
    }
}

/// The planner's mark (in `SectionDels::rebase`, keyed by the high part's
/// input offset) on a `pcalau12i` + `ld.d` GOT load whose address is a
/// link-time constant too far for `pcaddi`: the load becomes an `addi.d`.
/// Nothing is deleted, so without the mark the writer could not tell.
pub const REBASE_GOT_TO_ADDI: u8 = 0xf0;

/// What a TLS descriptor sequence becomes. A shared library keeps the
/// descriptor the loader resolves, unless GNU merged it with an IE access
/// to the same target; an executable knows the thread pointer
/// offset at startup (initial-exec, through a GOT slot) for an imported or
/// preemptible variable, and at link time (local-exec) otherwise.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsDescForm {
    Descriptor,
    InitialExec,
    LocalExec,
}

pub fn tlsdesc_form(shared: bool, interposable: bool, got: &GotTable, target: GotTarget) -> TlsDescForm {
    if shared {
        if got.get(&GotEntry::TlsDesc(target)).is_none() && got.get(&GotEntry::TpOff(target)).is_some() {
            TlsDescForm::InitialExec
        } else {
            TlsDescForm::Descriptor
        }
    } else if interposable {
        TlsDescForm::InitialExec
    } else {
        TlsDescForm::LocalExec
    }
}

/// The label-difference (ADD/SUB) relocations.
fn label_difference(rtype: u32) -> bool {
    matches!(
        rtype,
        R_LARCH_ADD6
            | R_LARCH_ADD8
            | R_LARCH_ADD16
            | R_LARCH_ADD32
            | R_LARCH_ADD64
            | R_LARCH_SUB6
            | R_LARCH_SUB8
            | R_LARCH_SUB16
            | R_LARCH_SUB32
            | R_LARCH_SUB64
            | R_LARCH_ADD_ULEB128
            | R_LARCH_SUB_ULEB128
    )
}

/// Whether the site names a shared library's definition.
#[cold]
#[inline(never)]
fn import(s: &Site<'_>) -> bool {
    s.dso().is_some_and(|g| {
        matches!(
            s.cx.common.resolution.globals[g.index()].def,
            Definition::Dynamic { source, .. } if source.dso().is_some()
        )
    })
}

fn name(rtype: u32) -> String {
    bald_elf_loongarch::rtype_name(rtype).to_owned()
}

#[cold]
fn refuse(obj: &ObjectFile, rtype: u32, why: &str) -> anyhow::Error {
    bald_error::unsupported(format!("{}: {} {why}", obj.name, bald_elf_loongarch::rtype_name(rtype)))
}

#[doc(hidden)]
pub fn scan_file_loongarch64(
    context: &ScanInputs<'_>,
    tls_ie: Option<(&rustc_hash::FxHashSet<bald_got_types::GotTarget>, u64)>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    // The pointer-sized absolute relocation, which takes RELATIVE or symbolic
    // dynamic relocations: R_LARCH_32 on LA32, whose allocated sections have
    // no 64-bit field for R_LARCH_64 to fill.
    let word = if obj.elf32 { R_LARCH_32 } else { R_LARCH_64 };
    let mut arch = LoongArch {
        files: context.files,
        tls_ie,
        tls_models: 0,
        word,
        short_symbol: Cell::new(u32::MAX),
        short_needed: Cell::new(false),
    };
    let mut result = scan_file(&mut arch, &context.common, file_idx, obj, placements)?;
    result.i386_tls_models = arch.tls_models;
    Ok(result)
}

struct LoongArch<'a> {
    tls_models: u8,
    tls_ie: Option<(&'a rustc_hash::FxHashSet<bald_got_types::GotTarget>, u64)>,
    /// For a rare look at a definition's symbol type.
    files: &'a [FileRef<'a>],
    word: u32,
    short_symbol: Cell<u32>,
    short_needed: Cell<bool>,
}

impl RelocScan for LoongArch<'_> {
    type Class = u32;
    type Section<'a> = ();

    const DEBUG: bool = true;

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &Relocations<'_>) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        if matches!(rtype, R_LARCH_B16 | R_LARCH_B21) {
            if alloc && cx.common.gnu_hidden_calls {
                return Ok(Some(rtype));
            }
            if alloc
                && cx.common.pic
                && cx.common.lld
                && cx.global(rela.sym() as usize).map_or_else(
                    || cx.obj.symbols[rela.sym() as usize].is_abs(),
                    |g| bald_reloc_scan::absolute_global(cx.global_flags[g.index()]),
                )
            {
                return Ok(Some(rtype));
            }
            // Short branches need a PLT for symbols the loader binds. Keep
            // local branches inert, while retaining IFUNC collection.
            if !alloc || !cx.has_ifuncs && !cx.common.has_interposable {
                return Ok(None);
            }
            if !cx.has_ifuncs && self.short_symbol.get() != rela.sym() {
                self.short_symbol.set(rela.sym());
                self.short_needed.set(cx.with_flag(cx.global(rela.sym() as usize), GF_INTERPOSABLE).is_some());
            }
            return Ok((cx.has_ifuncs || self.short_needed.get()).then_some(rtype));
        }
        if !cx.common.has_ifuncs
            && inert(rtype)
            // A label difference naming a library's symbol is refused.
            && !(alloc
                && cx.common.has_interposable
                && label_difference(rtype)
                && rela.sym() as usize >= cx.obj.first_global)
        {
            return Ok(None);
        }
        if !alloc {
            // Debug information: link-time values only.
            return match rtype {
                R_LARCH_32 | R_LARCH_64 | R_LARCH_TLS_DTPREL32 | R_LARCH_TLS_DTPREL64 => Ok(None),
                t if inert(t) => Ok(None),
                t => Err(refuse(cx.obj, t, "is not valid in a non-allocated section")),
            };
        }
        Ok(Some(rtype))
    }

    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == self.word
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let shared = s.shared();
        let obj = s.cx.obj;
        match rtype {
            // A data pointer to an interposable symbol: a symbolic dynamic
            // relocation, or in an executable's read-only data a canonical
            // PLT entry or a copy, as on the other targets — except under
            // `-z notext`, where GNU ld and lld write a text relocation.
            t if t == self.word && s.cx.common.notext_words => out.absolute_word(s),
            t if t == self.word => out.absolute_word_or_canonical(s),
            R_LARCH_64 => {
                return Err(refuse(obj, rtype, "has no 64-bit field to fill on LoongArch32"));
            }
            // An absolute address built in registers (non-PIC `la.abs`),
            // or LA64's 32-bit word: no dynamic relocation fills either,
            // so a PIC image cannot point one at anything that moves (lld
            // refuses these too). An executable gets a canonical PLT
            // entry or a copy for an import. Nor can one name a global the
            // loader may bind (GNU ld refuses `la.abs` against any global
            // that does not move, and R_LARCH_32 against a weak one).
            R_LARCH_32 | R_LARCH_ABS_HI20 | R_LARCH_ABS_LO12 | R_LARCH_ABS64_LO20 | R_LARCH_ABS64_HI12 => {
                if s.cx.common.pic && s.gidx().is_some() && !s.moves() {
                    let gnu = match rtype {
                        R_LARCH_32 => NarrowField::RefuseWeak,
                        R_LARCH_ABS_HI20 => NarrowField::RefuseAll,
                        _ => NarrowField::Accept,
                    };
                    let site = (obj, rtype, s.si());
                    check_narrow_field(name, site, s.flags(), s.cx.common.lld, gnu)?;
                }
                out.absolute_field(s, s.cx.common.pic, name)?;
            }
            // An executable that forms an import's address in its own
            // code (a PC-relative `la.pcrel`) is owed one by the linker:
            // a canonical PLT entry for a function, a copy relocation for
            // data. Direct creates it, AbsRef makes it the symbol's
            // process-wide address. Nothing PC-relative reaches an
            // absolute symbol from a PIC image, nor a preemptible one
            // from a shared library (lld refuses these; GNU ld writes the
            // load address plus the value, or a text relocation). The low
            // halves pair with a high one.
            R_LARCH_PCADD_HI20 | R_LARCH_PCALA_HI20 | R_LARCH_PCALA_LO12 | R_LARCH_PCALA64_LO20
            | R_LARCH_PCALA64_HI12 | R_LARCH_PCREL20_S2 => {
                let function = s.gidx().is_some_and(|id| match s.cx.common.resolution.globals[id.index()].def {
                    Definition::Dynamic { sym_type, .. } => sym_type == bald_elf_types::STT_FUNC,
                    Definition::Section(id) => {
                        self.files[id.file.index()].symbols[id.sym.index()].sym_type() == bald_elf_types::STT_FUNC
                    }
                    Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::DiscardedCommon { .. } => false,
                });
                if shared && !s.cx.common.lld && function {
                    out.call(s);
                    return Ok(0);
                }
                let dso = if rtype == R_LARCH_PCALA_LO12 { s.dso() } else { s.pc_relative_dso(name)? };
                if let Some(g) = dso.filter(|_| !shared) {
                    out.import(g, ImportKind::AbsRef);
                    out.import(g, ImportKind::Direct);
                }
            }
            R_LARCH_32_PCREL | R_LARCH_64_PCREL => out.pc_relative(s, name)?,
            // Calls bind through the PLT when the callee is an import
            // or a preemptible export of this library.
            R_LARCH_B26 | R_LARCH_CALL30 | R_LARCH_CALL36 => {
                s.not_absolute(name)?;
                out.call(s);
            }
            R_LARCH_B16 | R_LARCH_B21 => {
                s.not_absolute(name)?;
                out.call(s);
            }
            // The absolute forms name their slot by its link-time address,
            // which a PIC image moves and no dynamic relocation can patch in
            // code (lld refuses them too). The low halves pair with these.
            R_LARCH_GOT_HI20 | R_LARCH_TLS_IE_HI20 | R_LARCH_TLS_GD_HI20 | R_LARCH_TLS_LD_HI20 if s.cx.common.pic => {
                return Err(refuse(
                    obj,
                    rtype,
                    "cannot be used in a position-independent output; recompile with -fPIC",
                ));
            }
            R_LARCH_GOT_PC_HI20
                if s.cx.common.lld
                    && s.interposable().is_none()
                    && same_section_got_reaches(*s)
                    && got_load_low_index(s.relas, s.index, obj.section_bytes(s.shndx)?).is_some() => {}
            R_LARCH_GOT64_PC_LO20
            | R_LARCH_GOT64_PC_HI12
            | R_LARCH_GOT_LO12
            | R_LARCH_GOT64_LO20
            | R_LARCH_GOT64_HI12
                if obj.symbols[s.si()].sym_type() == bald_elf_types::STT_TLS => {}
            R_LARCH_GOT_PCADD_HI20
            | R_LARCH_GOT_PC_HI20
            | R_LARCH_GOT_HI20
            | R_LARCH_GOT64_PC_LO20
            | R_LARCH_GOT64_PC_HI12
            | R_LARCH_GOT_LO12
            | R_LARCH_GOT64_LO20
            | R_LARCH_GOT64_HI12 => {
                // The extreme GD/LD model reuses ordinary GOT lower halves
                // for the tls_index that its TLS high half already requested.
                if obj.symbols[s.si()].sym_type() != bald_elf_types::STT_TLS {
                    out.got_address(s);
                }
            }
            R_LARCH_TLS_IE_PCADD_HI20
            | R_LARCH_TLS_IE_PC_HI20
            | R_LARCH_TLS_IE_HI20
            | R_LARCH_TLS_IE_PC_LO12
            | R_LARCH_TLS_IE64_PC_LO20
            | R_LARCH_TLS_IE64_PC_HI12
            | R_LARCH_TLS_IE_LO12
            | R_LARCH_TLS_IE64_LO20
            | R_LARCH_TLS_IE64_HI12 => {
                if tls_models::marked_ie(s.relas, s.index) {
                    self.tls_models |= 1;
                }
                let bounded = self.tls_ie.is_some_and(|(targets, limit)| {
                    targets.contains(&s.got_target())
                        && u64::try_from(s.rela.r_addend)
                            .ok()
                            .and_then(|a| limit.checked_add(a))
                            .is_some_and(|n| n <= i32::MAX as u64)
                });
                let pair = bounded
                    && [Some(s.index), s.index.checked_sub(1), s.index.checked_sub(2)].into_iter().flatten().any(
                        |hi| {
                            (s.cx.common.lld || relaxable(s.relas, hi))
                                && tls_ie_low_index(s.relas, hi, s.section_bytes().unwrap_or(&[]))
                                    .is_some_and(|lo| hi == s.index || lo == s.index)
                        },
                    );
                if !pair {
                    out.tp_offset(s);
                }
            }
            // The new PCADD local-dynamic form uses a module-base pair,
            // unlike the older LoongArch LD spellings below.
            R_LARCH_TLS_LD_PCADD_HI20 => out.got.push(GotEntry::TlsLdIndex),
            // Local-dynamic code on LoongArch is general-dynamic code:
            // GCC and LLVM emit the same `__tls_get_addr` call returning
            // the variable itself, so each symbol gets its own tls_index.
            R_LARCH_TLS_GD_PCADD_HI20
            | R_LARCH_TLS_GD_PC_HI20
            | R_LARCH_TLS_GD_HI20
            | R_LARCH_TLS_LD_PC_HI20
            | R_LARCH_TLS_LD_HI20
            | R_LARCH_TLS_GD_PCREL20_S2
            | R_LARCH_TLS_LD_PCREL20_S2 => out.tls_index(s),
            R_LARCH_TLS_LE_HI20
            | R_LARCH_TLS_LE_LO12
            | R_LARCH_TLS_LE64_LO20
            | R_LARCH_TLS_LE64_HI12
            | R_LARCH_TLS_LE_HI20_R
            | R_LARCH_TLS_LE_LO12_R => {
                if shared {
                    return Err(refuse(obj, rtype, "cannot be used when making a shared object; recompile with -fPIC"));
                }
                s.local_exec(|rtype| bald_elf_loongarch::rtype_name(rtype).to_owned())?;
            }
            // Any addressing half may stand alone. The demand set dedups
            // complete sequences; `tlsdesc_form` selects their slot kind.
            R_LARCH_TLS_DESC_PC_HI20
            | R_LARCH_TLS_DESC_PCADD_HI20
            | R_LARCH_TLS_DESC_PC_LO12
            | R_LARCH_TLS_DESC64_PC_LO20
            | R_LARCH_TLS_DESC64_PC_HI12 => {
                self.tls_models |= 2;
                out.tls_descriptor(s);
            }
            // lld's one-instruction `pcaddi` form (GNU ld 2.44 cannot link it).
            R_LARCH_TLS_DESC_PCREL20_S2 if s.cx.common.lld => out.tls_descriptor(s),
            // A module's own thread-local's offset in its TLS block, written
            // into data: a link-time constant, or for a preemptible export
            // of a shared library a record of the same type (GNU ld; lld
            // refuses that).
            R_LARCH_TLS_DTPREL32 | R_LARCH_TLS_DTPREL64 => {
                s.module_tls_offset(|| name(rtype))?;
                if let Some(g) = s.interposable() {
                    if s.cx.common.lld {
                        return Err(refuse(
                            obj,
                            rtype,
                            "cannot be used against a preemptible symbol; recompile with -fPIC",
                        ));
                    }
                    out.loader_word(s, g);
                }
            }
            // A shared library's symbol has no address to measure from:
            // GNU ld and LLD 23 write a meaningless value, bald refuses (as
            // GNU ld does on RISC-V).
            t if label_difference(t) && s.dso().is_some() && import(s) => {
                bail!(
                    "{}: unresolvable {} relocation against symbol `{}`, which the loader binds",
                    obj.name,
                    name(rtype),
                    s.symbol_name()
                )
            }
            // A shared library's label difference naming its preemptible
            // IFUNC measures to the IFUNC's PLT entry, as GNU ld does (LLD
            // 23 uses a stand-in address).
            R_LARCH_ADD6 | R_LARCH_ADD8 | R_LARCH_ADD16 | R_LARCH_ADD32 | R_LARCH_ADD64 | R_LARCH_SUB6
            | R_LARCH_SUB8 | R_LARCH_SUB16 | R_LARCH_SUB32 | R_LARCH_SUB64
                if shared && s.interposable().is_some() =>
            {
                let g = s.interposable();
                out.import_if(g.filter(|&g| self.ifunc(s.cx.common.resolution, g)), ImportKind::PltCall);
            }
            t if inert(t) => {}
            R_LARCH_SOP_PUSH_PCREL..=R_LARCH_SOP_POP_32_U => {
                return Err(refuse(obj, rtype, "is a pre-2.40 binutils relocation; reassemble with a newer assembler"));
            }
            other => return Err(refuse(obj, other, "is not supported")),
        }
        Ok(0)
    }

    /// The label differences (ADD/SUB) need nothing; an absolute
    /// personality pointer to an import needs a canonical PLT entry.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, name, |rtype| match rtype {
            R_LARCH_64 | R_LARCH_32 => EhField::Absolute,
            R_LARCH_64_PCREL | R_LARCH_32_PCREL => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}

impl LoongArch<'_> {
    /// Whether this link's definition of `g` is an IFUNC.
    #[cold]
    #[inline(never)]
    fn ifunc(&self, resolution: &Resolution, g: bald_input_types::GlobalId) -> bool {
        matches!(resolution.globals[g.index()].def, Definition::Section(r)
            if self.files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_GNU_IFUNC)
    }
}

/// A complete initial-exec PC-relative load whose two symbol/addend fields
/// can become a local-exec constant without changing instruction count.
pub fn tls_ie_low_index(relas: &Relocations<'_>, i: usize, bytes: &[u8]) -> Option<usize> {
    let high = relas.get(i)?;
    if high.rtype() != R_LARCH_TLS_IE_PC_HI20 {
        return None;
    }
    let low_index = i + if relaxable(relas, i) { 2 } else { 1 };
    let low = relas.get(low_index)?;
    if low.rtype() != R_LARCH_TLS_IE_PC_LO12
        || low.sym() != high.sym()
        || low.r_addend != high.r_addend
        || low.r_offset != high.r_offset.checked_add(4)?
    {
        return None;
    }
    let hi = read32(bytes, high.r_offset)?;
    let lo = read32(bytes, low.r_offset)?;
    (hi & 0xfe00_0000 == 0x1a00_0000
        && matches!(lo & 0xffc0_0000, 0x2880_0000 | 0x28c0_0000)
        && rd(hi) == rd(lo)
        && rd(lo) == bald_elf_loongarch::rj(lo))
    .then_some(low_index)
}

/// The high relocation of either half of a validated IE load pair.
pub fn tls_ie_high_index(relas: &Relocations<'_>, i: usize, bytes: &[u8]) -> Option<usize> {
    if relas.get(i)?.rtype() == R_LARCH_TLS_IE_PC_HI20 {
        return tls_ie_low_index(relas, i, bytes).map(|_| i);
    }
    let high = i.checked_sub(if relas.get(i.checked_sub(1)?)?.rtype() == R_LARCH_RELAX { 2 } else { 1 })?;
    (tls_ie_low_index(relas, high, bytes) == Some(i)).then_some(high)
}

#[cfg(test)]
mod got_reach_tests {
    use super::bounded_pcala_gap;
    #[test]
    fn input_gap_proof_preserves_margin_and_rejects_cancellation_or_overflow() {
        assert!(bounded_pcala_gap(0x2000, 0x1000, -16));
        assert!(bounded_pcala_gap(0x1000, 0x2000, 16));
        assert!(bounded_pcala_gap((1 << 31) - 0x1800, 0, 0));
        assert!(!bounded_pcala_gap((1 << 31) - 0x17ff, 0, 0));
        assert!(!bounded_pcala_gap(1 << 32, 0, -(1 << 32)));
        assert!(!bounded_pcala_gap(u64::MAX, 0, 1));
        assert!(!bounded_pcala_gap(0, 0, i64::MIN));
    }
}
