//! SPARC V9 relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
//! every type the SPARC writer does not carry out. The classification and
//! the TLS relaxations follow mold's `arch-sparc64.cc`.
//!
//! TLS relaxes in an executable: general-dynamic becomes initial-exec for a
//! thread-local the loader places and local-exec otherwise, and
//! local-dynamic becomes local-exec — in a static link `__tls_get_addr`
//! does not even exist. A kept general- or local-dynamic call names the
//! thread-local, not `__tls_get_addr`, so the scan asks for that function's
//! PLT entry itself. The writer makes the same choices from the same
//! predicates (`tls_form`, `gotdata_form`).

use anyhow::Result;
use bald_elf::SHF_ALLOC;
use bald_elf_sparc64::*;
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
    /// A shared library: `__tls_get_addr` with a tls_index GOT pair.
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

/// What an `R_SPARC_GOTDATA_OP*` load of a symbol's GOT slot becomes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GotData {
    /// The loader fills the slot: keep the load.
    Slot,
    /// An absolute value (an absolute symbol, or a weak one nothing
    /// defines): the load becomes a `mov` of the value.
    Absolute,
    /// An address fixed relative to the GOT: the load becomes an `add` to
    /// the GOT pointer.
    GotRelative,
}

/// The form a GOT load takes. mold relaxes every load it can, and must: a
/// local symbol's `R_SPARC_GOTDATA_OP` has no addend to name its slot by.
#[inline]
pub fn gotdata_form(interposable: bool, absolute: bool) -> GotData {
    if interposable {
        GotData::Slot
    } else if absolute {
        GotData::Absolute
    } else {
        GotData::GotRelative
    }
}

/// The object's own symbol for `__tls_get_addr`, which the assembler adds
/// beside every general- and local-dynamic call.
pub fn tls_get_addr_symbol(obj: &ObjectFile) -> Option<usize> {
    (obj.first_global..obj.symbols.len())
        .find(|&i| obj.sym_name(&obj.symbols[i]) == b"__tls_get_addr")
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
pub fn scan_file_sparc64(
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
    // Whether a kept general- or local-dynamic call needs `__tls_get_addr`.
    let mut calls_tls_get_addr = false;
    let global_of = |si: usize| -> Option<GlobalId> {
        (si >= obj.first_global && si < obj.symbols.len())
            .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global])
    };
    for (shndx, placement) in placements.iter().enumerate() {
        if placement.out_sec == DROPPED
            || placement.out_sec == MERGE_SEC
            || placement.out_sec == EH_FRAME_SEC
        {
            continue;
        }
        // Debug sections resolve to link-time values only: nothing there
        // needs a GOT slot, a PLT entry or a dynamic relocation.
        if sec_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
            continue;
        }
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = r_type(rela.rtype());
            if matches!(
                rtype,
                R_SPARC_NONE
                    | R_SPARC_TLS_GD_LO10
                    | R_SPARC_TLS_GD_ADD
                    | R_SPARC_TLS_GD_CALL
                    | R_SPARC_TLS_LDM_LO10
                    | R_SPARC_TLS_LDM_ADD
                    | R_SPARC_TLS_LDM_CALL
                    | R_SPARC_TLS_LDO_HIX22
                    | R_SPARC_TLS_LDO_LOX10
                    | R_SPARC_TLS_LDO_ADD
                    | R_SPARC_TLS_IE_LO10
                    | R_SPARC_TLS_IE_LD
                    | R_SPARC_TLS_IE_LDX
                    | R_SPARC_TLS_IE_ADD
                    | R_SPARC_GOTDATA_OP_LOX10
                    | R_SPARC_GOTDATA_OP
                    | R_SPARC_SIZE32
            ) {
                continue;
            }
            let si = SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx = global_of(si);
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
                // The pointer-sized word, aligned or not: base-relative in a
                // PIC image, symbolic against an import or a preemptible
                // export.
                R_SPARC_64 | R_SPARC_UA64 => {
                    absolute.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // Narrower absolute fields and the pieces `sethi`/`or`
                // sequences build an address from: no dynamic relocation
                // fills them, so a PIC image cannot point one at anything
                // that moves. An executable gets a canonical PLT or a copy
                // for an import, as for any direct reference.
                R_SPARC_8 | R_SPARC_5 | R_SPARC_6 | R_SPARC_7 | R_SPARC_10 | R_SPARC_11
                | R_SPARC_13 | R_SPARC_16 | R_SPARC_22 | R_SPARC_32 | R_SPARC_UA16
                | R_SPARC_UA32 | R_SPARC_REGISTER | R_SPARC_OLO10 | R_SPARC_LO10 | R_SPARC_HI22
                | R_SPARC_LOX10 | R_SPARC_HIX22 | R_SPARC_HH22 | R_SPARC_HM10 | R_SPARC_LM22
                | R_SPARC_H44 | R_SPARC_M44 | R_SPARC_L44 => {
                    if (shared || pie) && moves() {
                        return Err(pic_error(
                            obj,
                            rela.rtype(),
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
                // `R_SPARC_GOTDATA_HIX22`/`LOX10` are relative to the GOT,
                // which moves with the code just the same.
                R_SPARC_DISP8
                | R_SPARC_DISP16
                | R_SPARC_DISP32
                | R_SPARC_DISP64
                | R_SPARC_PC10
                | R_SPARC_PC22
                | R_SPARC_PC_LM22
                | R_SPARC_PC_HH22
                | R_SPARC_PC_HM10
                | R_SPARC_WDISP16
                | R_SPARC_WDISP19
                | R_SPARC_WDISP22
                | R_SPARC_GOTDATA_HIX22
                | R_SPARC_GOTDATA_LOX10 => {
                    if shared && interposable.is_some() {
                        return Err(pic_error(
                            obj,
                            rela.rtype(),
                            si,
                            "cannot bind to a preemptible symbol in a shared library",
                        ));
                    }
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Direct));
                    }
                }
                // The absolute PLT forms: nothing relocates them either.
                R_SPARC_HIPLT22 | R_SPARC_LOPLT10 | R_SPARC_PLT32 | R_SPARC_PLT64
                    if (shared || pie) && (moves() || interposable.is_some()) =>
                {
                    return Err(pic_error(
                        obj,
                        rela.rtype(),
                        si,
                        "cannot be used in a position-independent output",
                    ));
                }
                // Calls, and PLT-relative words: through the PLT to an import
                // or to an export of this library the loader may interpose.
                R_SPARC_WDISP30 | R_SPARC_WPLT30 | R_SPARC_PCPLT32 | R_SPARC_PCPLT22
                | R_SPARC_PCPLT10 | R_SPARC_HIPLT22 | R_SPARC_LOPLT10 | R_SPARC_PLT32
                | R_SPARC_PLT64 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // A GOT slot holding the address.
                R_SPARC_GOT10 | R_SPARC_GOT13 | R_SPARC_GOT22 => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                // A GOT load the writer turns into arithmetic unless the
                // loader fills the slot (see `gotdata_form`).
                R_SPARC_GOTDATA_OP_HIX22 => {
                    if let Some(g) = interposable {
                        keys.push(GotEntry::Addr(target_of(gidx, target)));
                        imports.push((g, ImportKind::Got));
                    }
                }
                R_SPARC_TLS_GD_HI22 => {
                    match tls_form(shared, interposable.is_some()) {
                        TlsForm::GeneralDynamic => {
                            keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                            calls_tls_get_addr = true;
                        }
                        TlsForm::InitialExec => keys.push(GotEntry::TpOff(target_of(gidx, target))),
                        TlsForm::LocalExec => {}
                    }
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_SPARC_TLS_LDM_HI22 => {
                    if shared {
                        keys.push(GotEntry::TlsLdIndex);
                        calls_tls_get_addr = true;
                    }
                }
                // Initial-exec: the TP offset from a GOT slot the loader
                // fills for a thread-local it places.
                R_SPARC_TLS_IE_HI22 => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 if shared => {
                    return Err(pic_error(
                        obj,
                        rela.rtype(),
                        si,
                        "cannot be used in a shared library",
                    ));
                }
                R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 => {}
                _ => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} is not supported for sparc64",
                        obj.name,
                        rtype_name(rela.rtype())
                    )));
                }
            }
        }
    }
    if calls_tls_get_addr {
        let Some(g) = tls_get_addr_symbol(obj).and_then(global_of) else {
            return Err(bald_error::unsupported(format!(
                "{}: a general- or local-dynamic TLS call needs `__tls_get_addr`, \
                 which the object does not name",
                obj.name
            )));
        };
        if gflags[g.index()] & GF_INTERPOSABLE != 0 {
            imports.push((g, ImportKind::PltCall));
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
