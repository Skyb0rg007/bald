//! LoongArch relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, a dynamic symbol — and a refusal, by name, for
//! every type bald does not carry out. Also the symbol and instruction
//! predicates the relaxation planner and the relocation writer must agree on.

use anyhow::Result;
use bald_elf::{SHF_ALLOC, SHN_ABS, STT_GNU_IFUNC};
use bald_elf_abi::Rela;
use bald_elf_loongarch::*;
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GlobalSet, GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult, ifunc_target, target_of,
};
use bald_resolve_types::{Definition, Resolution};

/// Relocations that neither need link state nor carry a value of their own
/// worth a symbol lookup: markers, in-section branches, label arithmetic and
/// the low halves of pairs whose high half the scan anchors on.
fn inert(rtype: u32) -> bool {
    matches!(
        rtype,
        R_LARCH_NONE
            | R_LARCH_RELAX
            | R_LARCH_ALIGN
            | R_LARCH_MARK_LA
            | R_LARCH_MARK_PCREL
            | R_LARCH_B16
            | R_LARCH_B21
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
            | R_LARCH_GOT_PC_LO12
            | R_LARCH_GOT64_PC_LO20
            | R_LARCH_GOT64_PC_HI12
            | R_LARCH_GOT_LO12
            | R_LARCH_GOT64_LO20
            | R_LARCH_GOT64_HI12
            | R_LARCH_TLS_IE_PC_LO12
            | R_LARCH_TLS_IE64_PC_LO20
            | R_LARCH_TLS_IE64_PC_HI12
            | R_LARCH_TLS_IE_LO12
            | R_LARCH_TLS_IE64_LO20
            | R_LARCH_TLS_IE64_HI12
            | R_LARCH_TLS_DESC_PC_LO12
            | R_LARCH_TLS_DESC_LD
            | R_LARCH_TLS_DESC_CALL
            | R_LARCH_TLS_LE_ADD_R
    )
}

/// Is `relas[i]` blessed by the assembler as relaxable — followed by an
/// `R_LARCH_RELAX` at the same offset?
#[inline]
pub fn relaxable(relas: &[Rela], i: usize) -> bool {
    relas
        .get(i + 1)
        .is_some_and(|r| r.rtype() == R_LARCH_RELAX && r.r_offset == relas[i].r_offset)
}

fn read32(bytes: &[u8], off: u64) -> Option<u32> {
    let off = usize::try_from(off).ok()?;
    Some(u32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

/// The `pcalau12i` + `ld.d` GOT load at `relas[i]` that mold rewrites when
/// the symbol's address is a link-time constant: both halves relaxable,
/// adjacent, and loading into the register the high half set.
pub fn relaxable_got_load(relas: &[Rela], i: usize, bytes: &[u8]) -> bool {
    let (Some(lo), Some(_)) = (relas.get(i + 2), relas.get(i + 3)) else {
        return false;
    };
    if !relaxable(relas, i)
        || lo.rtype() != R_LARCH_GOT_PC_LO12
        || lo.r_offset != relas[i].r_offset + 4
        || !relaxable(relas, i + 2)
    {
        return false;
    }
    let (Some(hi), Some(ld)) = (read32(bytes, relas[i].r_offset), read32(bytes, lo.r_offset))
    else {
        return false;
    };
    is_ld_d(ld) && rd(hi) == rd(ld) && rd(ld) == rj(ld)
}

/// The `pcalau12i` + `addi.d` address computation at `relas[i]` that a
/// `pcaddi` can replace.
pub fn relaxable_pcala(relas: &[Rela], i: usize, bytes: &[u8]) -> bool {
    let (Some(lo), Some(_)) = (relas.get(i + 2), relas.get(i + 3)) else {
        return false;
    };
    if !relaxable(relas, i)
        || lo.rtype() != R_LARCH_PCALA_LO12
        || lo.r_offset != relas[i].r_offset + 4
        || !relaxable(relas, i + 2)
    {
        return false;
    }
    let (Some(hi), Some(add)) = (read32(bytes, relas[i].r_offset), read32(bytes, lo.r_offset))
    else {
        return false;
    };
    is_addi_d(add) && rd(hi) == rd(add) && rd(add) == rj(add)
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
        _ => false,
    }
}

/// The planner's mark (in `SectionDels::rebase`, keyed by the high part's
/// input offset) on a `pcalau12i` + `ld.d` GOT load whose address is a
/// link-time constant too far for `pcaddi`: the load becomes an `addi.d`.
/// Nothing is deleted, so without the mark the writer could not tell.
pub const REBASE_GOT_TO_ADDI: u8 = 0xf0;

/// What a TLS descriptor sequence becomes. A shared library keeps the
/// descriptor the loader resolves; an executable knows the thread pointer
/// offset at startup (initial-exec, through a GOT slot) for an imported or
/// preemptible variable, and at link time (local-exec) otherwise.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsDescForm {
    Descriptor,
    InitialExec,
    LocalExec,
}

pub fn tlsdesc_form(shared: bool, interposable: bool) -> TlsDescForm {
    if shared {
        TlsDescForm::Descriptor
    } else if interposable {
        TlsDescForm::InitialExec
    } else {
        TlsDescForm::LocalExec
    }
}

#[cold]
fn refuse(obj: &ObjectFile, rtype: u32, why: &str) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: {} {why}",
        obj.name,
        bald_elf_loongarch::rtype_name(rtype)
    ))
}

#[doc(hidden)]
pub fn scan_file_loongarch64(
    context: &ScanInputs<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanInputs {
        files,
        common:
            ScanCommonInputs {
                resolution,
                section_flags: sec_flags,
                global_flags: gflags,
                shared,
                has_ifuncs,
            },
    } = *context;
    let files: &[FileRef] = files;
    let mut keys = Vec::new();
    let mut itargets = Vec::new();
    let mut imports = Vec::new();
    let mut abs64 = Vec::new();
    // The pointer-sized absolute relocation, which takes RELATIVE or symbolic
    // dynamic relocations: R_LARCH_32 on LA32, whose allocated sections have
    // no 64-bit field for R_LARCH_64 to fill.
    let word = if obj.elf32 { R_LARCH_32 } else { R_LARCH_64 };
    for (shndx, placement) in placements.iter().enumerate() {
        if placement.out_sec == DROPPED
            || placement.out_sec == MERGE_SEC
            || placement.out_sec == EH_FRAME_SEC
        {
            continue;
        }
        let alloc = sec_flags[placement.out_sec.output_index()] & SHF_ALLOC != 0;
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = rela.rtype();
            if !has_ifuncs && inert(rtype) {
                continue;
            }
            if !alloc {
                // Debug information: link-time values only.
                match rtype {
                    R_LARCH_32 | R_LARCH_64 | R_LARCH_TLS_DTPREL32 | R_LARCH_TLS_DTPREL64 => {}
                    t if inert(t) => {}
                    t => return Err(refuse(obj, t, "is not valid in a non-allocated section")),
                }
                continue;
            }
            if rtype == word {
                abs64.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
            }
            let si = SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            if has_ifuncs && let Some(t) = ifunc_target(obj, files, resolution, target) {
                itargets.push(t);
            }
            let dso = gidx.filter(|&g| gflags[g.index()] & GF_DYNAMIC != 0);
            let interposable = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0);
            match rtype {
                // A data pointer to an import: a symbolic dynamic relocation.
                t if t == word => {
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                R_LARCH_64 => {
                    return Err(refuse(
                        obj,
                        rtype,
                        "has no 64-bit field to fill on LoongArch32",
                    ));
                }
                // An executable that forms an import's address in its own
                // code (non-PIC `la`, or a PC-relative `la.pcrel`) is owed
                // one by the linker: a canonical PLT entry for a function, a
                // copy relocation for data. Direct creates it, AbsRef makes
                // it the symbol's process-wide address.
                R_LARCH_32 | R_LARCH_ABS_HI20 | R_LARCH_ABS_LO12 | R_LARCH_ABS64_LO20
                | R_LARCH_ABS64_HI12 | R_LARCH_PCALA_HI20 | R_LARCH_PCALA_LO12
                | R_LARCH_PCALA64_LO20 | R_LARCH_PCALA64_HI12 | R_LARCH_PCREL20_S2 => {
                    if let Some(g) = dso.filter(|_| !shared) {
                        imports.push((g, ImportKind::AbsRef));
                        imports.push((g, ImportKind::Direct));
                    }
                }
                R_LARCH_32_PCREL | R_LARCH_64_PCREL => {
                    if let Some(g) = dso.filter(|_| !shared) {
                        imports.push((g, ImportKind::Direct));
                    }
                }
                // Calls bind through the PLT when the callee is an import
                // or a preemptible export of this library.
                R_LARCH_B26 | R_LARCH_CALL36 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                R_LARCH_B16 | R_LARCH_B21 => {}
                R_LARCH_GOT_PC_HI20 | R_LARCH_GOT_HI20 => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                R_LARCH_TLS_IE_PC_HI20 | R_LARCH_TLS_IE_HI20 => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // Local-dynamic code on LoongArch is general-dynamic code:
                // GCC and LLVM emit the same `__tls_get_addr` call returning
                // the variable itself, so each symbol gets its own tls_index.
                R_LARCH_TLS_GD_PC_HI20
                | R_LARCH_TLS_GD_HI20
                | R_LARCH_TLS_LD_PC_HI20
                | R_LARCH_TLS_LD_HI20
                | R_LARCH_TLS_GD_PCREL20_S2
                | R_LARCH_TLS_LD_PCREL20_S2 => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_LARCH_TLS_LE_HI20
                | R_LARCH_TLS_LE_LO12
                | R_LARCH_TLS_LE64_LO20
                | R_LARCH_TLS_LE64_HI12
                | R_LARCH_TLS_LE_HI20_R
                | R_LARCH_TLS_LE_LO12_R => {
                    if shared {
                        return Err(refuse(
                            obj,
                            rtype,
                            "cannot be used when making a shared object; recompile with -fPIC",
                        ));
                    }
                }
                // The descriptor sequence anchors on its first instruction;
                // the other three name the same symbol and slot.
                R_LARCH_TLS_DESC_PC_HI20 => {
                    match tlsdesc_form(shared, interposable.is_some()) {
                        TlsDescForm::Descriptor => {
                            keys.push(GotEntry::TlsDesc(target_of(gidx, target)))
                        }
                        TlsDescForm::InitialExec => {
                            keys.push(GotEntry::TpOff(target_of(gidx, target)))
                        }
                        TlsDescForm::LocalExec => {}
                    }
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                t if inert(t) => {}
                R_LARCH_SOP_PUSH_PCREL..=R_LARCH_SOP_POP_32_U => {
                    return Err(refuse(
                        obj,
                        rtype,
                        "is a pre-2.40 binutils relocation; reassemble with a newer assembler",
                    ));
                }
                other => return Err(refuse(obj, other, "is not supported")),
            }
        }
    }
    // Dedup within the file, keeping first occurrence, as the other scans do.
    if keys.len() > 8 {
        let mut seen = rustc_hash::FxHashSet::default();
        keys.retain(|k| seen.insert(*k));
    }
    if imports.len() > 8 {
        let mut seen = rustc_hash::FxHashSet::default();
        imports.retain(|e| seen.insert(*e));
    }
    if itargets.len() > 8 {
        let mut seen = rustc_hash::FxHashSet::default();
        itargets.retain(|t| seen.insert(*t));
    }
    Ok(ScanResult {
        got: keys,
        ifunc_targets: itargets,
        imports,
        absolute_sites: abs64,
    })
}
