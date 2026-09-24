//! s390x relocation scan: what each relocation needs from the link — a GOT
//! slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
//! every type the s390x writer does not carry out. The classification and
//! the TLS relaxations follow mold's `arch-s390x.cc`.
//!
//! TLS relaxes in an executable: general-dynamic becomes initial-exec for a
//! thread-local the loader places and local-exec otherwise, and
//! local-dynamic becomes local-exec. That is not only an optimization: in a
//! static link `__tls_get_offset` from libc.a just aborts. The writer makes
//! the same choice from the same predicates (`tls_form`).

use anyhow::Result;
use bald_elf::{R_390_64, SHF_ALLOC};
use bald_elf_s390x::*;
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult,
    ifunc_target, target_of,
};

/// What a general-dynamic access becomes: the scan and the writer must agree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsForm {
    /// A shared library: `__tls_get_offset` with a tls_index GOT pair.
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

fn pic_error(obj: &ObjectFile, rtype: u32, si: usize, what: &str) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: {} against `{}` {what}; recompile with -fPIC",
        obj.name,
        rtype_name(rtype),
        String::from_utf8_lossy(obj.sym_name(&obj.symbols[si])),
    ))
}

/// Scan one file's allocated relocations. `pie` matters only to refuse
/// absolute fields no dynamic relocation can fix up.
pub fn scan_file_s390x(
    context: &ScanInputs<'_>,
    pie: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanInputs {
        files: _,
        common:
            ScanCommonInputs {
                resolution,
                section_flags: sec_flags,
                global_flags: gflags,
                shared,
                has_ifuncs,
            },
    } = *context;
    let mut keys = Vec::new();
    let mut itargets = Vec::new();
    let mut imports = Vec::new();
    let mut absolute = Vec::new();
    for (shndx, placement) in placements.iter().enumerate() {
        if placement.out_sec == DROPPED
            || placement.out_sec == MERGE_SEC
            || placement.out_sec == EH_FRAME_SEC
        {
            continue;
        }
        // Debug sections resolve to link-time values only; the writer
        // refuses anything there but absolute and DTP-relative fields.
        if sec_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
            continue;
        }
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = rela.rtype();
            if matches!(
                rtype,
                R_390_NONE | R_390_TLS_LOAD | R_390_TLS_GDCALL | R_390_TLS_LDCALL
            ) {
                continue;
            }
            let si = SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            let dso = gidx.filter(|&g| gflags[g.index()] & GF_DYNAMIC != 0);
            let interposable = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0);
            if has_ifuncs && let Some(t) = ifunc_target(obj, gflags, gidx, target) {
                itargets.push(t);
            }
            // Does the target's address move with the load address?
            let moves = || match gidx {
                Some(g) => gflags[g.index()] & (GF_BASE_REL | GF_DYNAMIC) != 0,
                None => obj
                    .symbols
                    .get(si)
                    .is_some_and(|s| !s.is_abs() && !s.is_undef()),
            };
            match rtype {
                // The pointer-sized word: base-relative in a PIC image,
                // symbolic against an import or a preemptible export.
                R_390_64 => {
                    absolute.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // Narrower absolute fields: no dynamic relocation fills
                // them, so a PIC image cannot point one at anything that
                // moves. An executable gets a canonical PLT or a copy for
                // an import, as for any direct reference.
                R_390_8 | R_390_12 | R_390_16 | R_390_20 | R_390_32 => {
                    if (shared || pie) && moves() {
                        return Err(pic_error(
                            obj,
                            rtype,
                            si,
                            "cannot be used in a position-independent output",
                        ));
                    }
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Direct));
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // PC-relative: an import reached this way from an
                // executable needs a canonical PLT or a copy; a library
                // cannot reach an interposable symbol without the GOT.
                R_390_PC12DBL | R_390_PC16 | R_390_PC16DBL | R_390_PC24DBL | R_390_PC32
                | R_390_PC32DBL | R_390_PC64 => {
                    if shared && interposable.is_some() {
                        return Err(pic_error(
                            obj,
                            rtype,
                            si,
                            "cannot bind to a preemptible symbol in a shared library",
                        ));
                    }
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Direct));
                    }
                }
                // Calls, and PLT-relative words: through the PLT to an import
                // or to an export of this library the loader may interpose.
                R_390_PLT12DBL | R_390_PLT16DBL | R_390_PLT24DBL | R_390_PLT32 | R_390_PLT32DBL
                | R_390_PLT64 | R_390_PLTOFF16 | R_390_PLTOFF32 | R_390_PLTOFF64 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // A GOT slot holding the address. mold treats the GOTPLT
                // forms as plain GOT references, and so does this.
                R_390_GOT12 | R_390_GOT16 | R_390_GOT20 | R_390_GOT32 | R_390_GOT64
                | R_390_GOTPLT12 | R_390_GOTPLT16 | R_390_GOTPLT20 | R_390_GOTPLT32
                | R_390_GOTPLT64 | R_390_GOTENT => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                // Relative to the GOT itself: only its address is needed.
                R_390_GOTOFF16 | R_390_GOTOFF32 | R_390_GOTOFF64 | R_390_GOTPC | R_390_GOTPCDBL => {
                }
                // The slot's absolute address: nothing relocates it.
                R_390_TLS_IE32 | R_390_TLS_IE64 if shared || pie => {
                    return Err(pic_error(
                        obj,
                        rtype,
                        si,
                        "cannot be used in a position-independent output",
                    ));
                }
                // Initial-exec: the TP offset from a GOT slot the loader
                // fills for a thread-local it places.
                R_390_TLS_GOTIE12 | R_390_TLS_GOTIE20 | R_390_TLS_GOTIE32 | R_390_TLS_GOTIE64
                | R_390_TLS_IEENT | R_390_TLS_IE32 | R_390_TLS_IE64 => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_390_TLS_GD32 | R_390_TLS_GD64 => {
                    match tls_form(shared, interposable.is_some()) {
                        TlsForm::GeneralDynamic => {
                            keys.push(GotEntry::TlsIndex(target_of(gidx, target)))
                        }
                        TlsForm::InitialExec => keys.push(GotEntry::TpOff(target_of(gidx, target))),
                        TlsForm::LocalExec => {}
                    }
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_390_TLS_LDM32 | R_390_TLS_LDM64 => {
                    if shared {
                        keys.push(GotEntry::TlsLdIndex);
                    }
                }
                R_390_TLS_LE32 | R_390_TLS_LE64 if shared => {
                    return Err(pic_error(
                        obj,
                        rtype,
                        si,
                        "cannot be used in a shared library",
                    ));
                }
                R_390_TLS_LE32 | R_390_TLS_LE64 | R_390_TLS_LDO32 | R_390_TLS_LDO64 => {}
                other => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} is not supported for s390x",
                        obj.name,
                        rtype_name(other)
                    )));
                }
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
        absolute_sites: absolute,
        notoc_plt: false,
    })
}
