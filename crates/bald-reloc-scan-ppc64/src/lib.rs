//! ppc64 (ELFv2) relocation scan: which GOT slots, PLT entries and dynamic
//! symbols each relocation needs, and the TLS relaxation decisions the apply
//! pass must repeat exactly.
//!
//! PowerPC position-independent code reaches everything through r2, the TOC
//! pointer: `.toc` entries (plain data with `R_PPC64_ADDR64`) hold addresses,
//! GOT-relative forms name `.got` slots, and calls into another module go
//! through a PLT stub that loads the target from `.plt` and saves r2. A
//! general- or local-dynamic TLS sequence carries marker relocations
//! (`R_PPC64_TLSGD`/`R_PPC64_TLSLD` on its `bl __tls_get_addr`, and
//! `R_PPC64_TLS` on the access that uses an initial-exec offset), and those
//! markers are what make it safe to rewrite the sequence in an executable.

pub mod calls;

use anyhow::Result;
use bald_elf::{SHF_ALLOC, STT_FUNC, STT_GNU_IFUNC};
use bald_elf_abi::Rela;
use bald_elf_ppc64::*;
use bald_input_types::{FileId, FileRef, GlobalId, InputSymbolId, ObjectFile};
use bald_input_types::{SectionRelocationId, SymbolId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, GotTarget, ImportKind};
use bald_reloc_scan::target_of;
use bald_reloc_scan::{GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult};
use bald_resolve_types::{Definition, Resolution};

/// What a TLS access sequence becomes. The scan allocates for the form and
/// the apply pass rewrites to it, so both call the same functions below.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsForm {
    /// Kept as compiled.
    Keep,
    /// Rewritten to load the TP offset from a GOT slot.
    InitialExec,
    /// Rewritten to add a link-time TP offset to r13.
    LocalExec,
}

/// General-dynamic: an executable knows the module, so the call goes away —
/// to initial-exec when another module may supply the variable, to
/// local-exec when this one does. Without markers the calls cannot be found.
#[inline]
pub fn gd_form(shared: bool, interposable: bool, markers: bool) -> TlsForm {
    match (shared || !markers, interposable) {
        (true, _) => TlsForm::Keep,
        (false, true) => TlsForm::InitialExec,
        (false, false) => TlsForm::LocalExec,
    }
}

/// Local-dynamic: an executable's own block is the one at r13.
#[inline]
pub fn ld_form(shared: bool, markers: bool) -> TlsForm {
    if shared || !markers {
        TlsForm::Keep
    } else {
        TlsForm::LocalExec
    }
}

/// Initial-exec: the offset is a link-time constant for an executable's own
/// variable. The access instruction always carries its `R_PPC64_TLS` marker.
#[inline]
pub fn ie_form(shared: bool, interposable: bool) -> TlsForm {
    if shared || interposable {
        TlsForm::Keep
    } else {
        TlsForm::LocalExec
    }
}

/// Can this section's general- and local-dynamic sequences be rewritten?
/// Only when every call carries its marker (GCC and binutils have emitted
/// them since 2009) and no sequence uses the `_HI` forms, which have no
/// rewrite. Both passes ask this of the same relocations.
pub fn section_has_tls_markers(relas: &[Rela]) -> bool {
    let mut markers = false;
    for rela in relas {
        match rela.rtype() {
            R_PPC64_TLSGD | R_PPC64_TLSLD => markers = true,
            R_PPC64_GOT_TLSGD16_HI | R_PPC64_GOT_TLSLD16_HI => return false,
            _ => {}
        }
    }
    markers
}

/// Where a marker's call instruction is: the marker itself for the TOC form,
/// one byte before it for the Power10 PC-relative form (whose markers sit at
/// an odd offset precisely so the two can be told apart).
#[inline]
pub fn marker_insn(r_offset: u64) -> u64 {
    r_offset & !3
}

/// Is the general- or local-dynamic call marked by `relas[at]` a Power10
/// one? Its rewrite is a single instruction, since no TOC-restoring `nop`
/// follows it. GNU as puts the marker on the `bl` and pairs it with
/// `R_PPC64_REL24_NOTOC`; lld's convention is a marker one byte further on.
pub fn pcrel_marker(relas: &[Rela], at: usize) -> bool {
    let insn = marker_insn(relas[at].r_offset);
    relas[at].r_offset & 3 == 1
        || relas[at + 1..]
            .iter()
            .take_while(|rela| marker_insn(rela.r_offset) == insn)
            .any(|rela| rela.rtype() == R_PPC64_REL24_NOTOC)
}

/// Is this relocation a direct `bl` whose target may need a stub?
#[inline]
pub fn is_call(rtype: u32) -> bool {
    matches!(rtype, R_PPC64_REL24 | R_PPC64_REL24_NOTOC)
}

/// Absolute or PC-relative forms that materialize a symbol's address in the
/// instruction stream or in data narrower than a pointer. Against a symbol
/// in a shared library, an executable needs a copy of the data in its own
/// image; nothing can make a library's function address fit.
fn address_form(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_ADDR32
            | R_PPC64_ADDR16
            | R_PPC64_ADDR16_LO
            | R_PPC64_ADDR16_HI
            | R_PPC64_ADDR16_HA
            | R_PPC64_ADDR16_HIGH
            | R_PPC64_ADDR16_HIGHA
            | R_PPC64_ADDR16_HIGHER
            | R_PPC64_ADDR16_HIGHERA
            | R_PPC64_ADDR16_HIGHEST
            | R_PPC64_ADDR16_HIGHESTA
            | R_PPC64_ADDR16_DS
            | R_PPC64_ADDR16_LO_DS
            | R_PPC64_TOC16
            | R_PPC64_TOC16_LO
            | R_PPC64_TOC16_HI
            | R_PPC64_TOC16_HA
            | R_PPC64_TOC16_DS
            | R_PPC64_TOC16_LO_DS
            | R_PPC64_REL32
            | R_PPC64_REL64
            | R_PPC64_REL16
            | R_PPC64_REL16_LO
            | R_PPC64_REL16_HI
            | R_PPC64_REL16_HA
            | R_PPC64_PCREL34
    )
}

/// Relocations that need nothing from the link beyond their symbol's value.
fn inert(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_NONE
            | R_PPC64_REL14
            | R_PPC64_REL14_BRTAKEN
            | R_PPC64_REL14_BRNTAKEN
            | R_PPC64_ADDR14
            | R_PPC64_ADDR14_BRTAKEN
            | R_PPC64_ADDR14_BRNTAKEN
            | R_PPC64_ADDR24
            | R_PPC64_ENTRY
            | R_PPC64_PLTSEQ
            | R_PPC64_PLTSEQ_NOTOC
            | R_PPC64_PLTCALL
            | R_PPC64_PLTCALL_NOTOC
            | R_PPC64_PCREL_OPT
            | R_PPC64_DTPREL16
            | R_PPC64_DTPREL16_LO
            | R_PPC64_DTPREL16_HI
            | R_PPC64_DTPREL16_HA
            | R_PPC64_DTPREL16_DS
            | R_PPC64_DTPREL16_LO_DS
            | R_PPC64_DTPREL16_HIGH
            | R_PPC64_DTPREL16_HIGHA
            | R_PPC64_DTPREL16_HIGHER
            | R_PPC64_DTPREL16_HIGHERA
            | R_PPC64_DTPREL16_HIGHEST
            | R_PPC64_DTPREL16_HIGHESTA
            | R_PPC64_DTPREL34
            | R_PPC64_DTPREL64
    )
}

/// Local-exec forms: only an executable's thread pointer offsets are known.
fn local_exec(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_TPREL16
            | R_PPC64_TPREL16_LO
            | R_PPC64_TPREL16_HI
            | R_PPC64_TPREL16_HA
            | R_PPC64_TPREL16_DS
            | R_PPC64_TPREL16_LO_DS
            | R_PPC64_TPREL16_HIGH
            | R_PPC64_TPREL16_HIGHA
            | R_PPC64_TPREL16_HIGHER
            | R_PPC64_TPREL16_HIGHERA
            | R_PPC64_TPREL16_HIGHEST
            | R_PPC64_TPREL16_HIGHESTA
            | R_PPC64_TPREL34
    )
}

fn name(rtype: u32) -> String {
    rtype_name(rtype).map_or_else(|| format!("ppc64 relocation type {rtype}"), str::to_owned)
}

fn ifunc_target(
    obj: &ObjectFile,
    files: &[FileRef],
    resolution: &Resolution,
    gidx: Option<GlobalId>,
    target: InputSymbolId,
) -> Option<GotTarget> {
    match gidx {
        Some(g) => match resolution.globals[g.index()].def {
            Definition::Section(r)
                if files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_GNU_IFUNC =>
            {
                Some(GotTarget::global(g))
            }
            _ => None,
        },
        None => (obj.symbols.get(target.sym.index())?.sym_type() == STT_GNU_IFUNC)
            .then(|| GotTarget::local(target.file, target.sym)),
    }
}

/// Bits 5-7 of a ppc64 link's per-global flag byte: the defining symbol's
/// `STO_PPC64_LOCAL` field, exactly where st_other keeps it, so
/// `flags & STO_PPC64_LOCAL_MASK` reads back as an st_other. The other
/// targets leave these bits clear.
pub fn record_local_entries(files: &[FileRef], resolution: &Resolution, flags: &mut [u8]) {
    use rayon::prelude::*;
    flags
        .par_iter_mut()
        .zip(&resolution.globals)
        .for_each(|(flag, global)| {
            if let Definition::Section(r) = global.def {
                *flag |=
                    files[r.file.index()].symbols[r.sym.index()].st_other & STO_PPC64_LOCAL_MASK;
            }
        });
}

/// The Power10 forms: PC-relative, TOC-less code that only ELFv2 defines.
fn power10(rtype: u32) -> bool {
    matches!(
        rtype,
        R_PPC64_REL24_NOTOC
            | R_PPC64_PLTSEQ_NOTOC
            | R_PPC64_PLTCALL_NOTOC
            | R_PPC64_PCREL_OPT
            | R_PPC64_PCREL34
            | R_PPC64_GOT_PCREL34
            | R_PPC64_PLT_PCREL34
            | R_PPC64_PLT_PCREL34_NOTOC
            | R_PPC64_TPREL34
            | R_PPC64_DTPREL34
            | R_PPC64_GOT_TLSGD_PCREL34
            | R_PPC64_GOT_TLSLD_PCREL34
            | R_PPC64_GOT_TPREL_PCREL34
    )
}

#[doc(hidden)]
pub fn scan_file_ppc64<A: Abi>(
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
                section_flags,
                global_flags,
                shared,
                has_ifuncs,
            },
    } = *context;
    let mut keys = Vec::new();
    let mut itargets = Vec::new();
    let mut imports = Vec::new();
    let mut abs64 = Vec::new();
    let symbol_name =
        |si: usize| String::from_utf8_lossy(obj.sym_name(&obj.symbols[si])).into_owned();
    for (shndx, placement) in placements.iter().enumerate() {
        if placement.out_sec == DROPPED
            || placement.out_sec == MERGE_SEC
            || placement.out_sec == EH_FRAME_SEC
        {
            continue;
        }
        // Debug sections resolve to link-time values and create no demand.
        if section_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
            continue;
        }
        let relas = obj.relas_for(shndx)?;
        let mut has_markers: Option<bool> = None;
        // The `bl __tls_get_addr` of a sequence being rewritten: its call
        // relocation follows the marker at the same instruction.
        let mut relaxed_call = None;
        for (ri, rela) in relas.iter().enumerate() {
            let rtype = rela.rtype();
            if A::V1 && power10(rtype) {
                return Err(bald_error::unsupported(format!(
                    "{}: {} is Power10 code, which the big-endian ELFv1 ABI does not have",
                    obj.name,
                    name(rtype)
                )));
            }
            if inert(rtype) {
                continue;
            }
            let si = SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            let flags = gidx.map_or(0, |g| global_flags[g.index()]);
            let interposable = flags & GF_INTERPOSABLE != 0;
            let dso = gidx.filter(|_| flags & GF_DYNAMIC != 0);
            if has_ifuncs && let Some(t) = ifunc_target(obj, files, resolution, gidx, target) {
                itargets.push(t);
            }
            let mut markers = || *has_markers.get_or_insert_with(|| section_has_tls_markers(relas));
            match rtype {
                // ELFv1's descriptors hold the TOC pointer as an absolute
                // word, pointed at `.TOC.` when the object was read.
                R_PPC64_ADDR64 | R_PPC64_TOC => {
                    abs64.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                _ if address_form(rtype) => {
                    if let Some(g) = dso {
                        let function = matches!(
                            resolution.globals[g.index()].def,
                            Definition::Dynamic {
                                sym_type: STT_FUNC | STT_GNU_IFUNC,
                                ..
                            }
                        );
                        if shared || function {
                            return Err(bald_error::unsupported(format!(
                                "{}: {} against `{}`, which a shared library defines, cannot \
                                 be resolved at link time; recompile with -fPIC",
                                obj.name,
                                name(rtype),
                                symbol_name(si)
                            )));
                        }
                        // Data: the executable keeps a copy in its own image.
                        imports.push((g, ImportKind::AbsRef));
                        imports.push((g, ImportKind::Direct));
                    }
                }
                R_PPC64_REL24 | R_PPC64_REL24_NOTOC => {
                    if relaxed_call == Some(rela.r_offset) {
                        continue;
                    }
                    if interposable && let Some(g) = gidx {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                R_PPC64_GOT16
                | R_PPC64_GOT16_LO
                | R_PPC64_GOT16_HI
                | R_PPC64_GOT16_HA
                | R_PPC64_GOT16_DS
                | R_PPC64_GOT16_LO_DS
                | R_PPC64_GOT_PCREL34
                | R_PPC64_PLT16_LO
                | R_PPC64_PLT16_HI
                | R_PPC64_PLT16_HA
                | R_PPC64_PLT16_LO_DS
                | R_PPC64_PLT_PCREL34
                | R_PPC64_PLT_PCREL34_NOTOC => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if interposable && let Some(g) = gidx {
                        imports.push((g, ImportKind::Got));
                    }
                }
                R_PPC64_GOT_TPREL16_HA
                | R_PPC64_GOT_TPREL16_LO_DS
                | R_PPC64_GOT_TPREL16_DS
                | R_PPC64_GOT_TPREL_PCREL34 => {
                    if ie_form(shared, interposable) == TlsForm::Keep {
                        keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    }
                    if interposable && let Some(g) = gidx {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // No rewrite exists for the `_HI` half: it keeps its slot.
                R_PPC64_GOT_TPREL16_HI => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if interposable && let Some(g) = gidx {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_PPC64_TLS => {}
                R_PPC64_GOT_TLSGD16
                | R_PPC64_GOT_TLSGD16_LO
                | R_PPC64_GOT_TLSGD16_HI
                | R_PPC64_GOT_TLSGD16_HA
                | R_PPC64_GOT_TLSGD_PCREL34 => {
                    match gd_form(shared, interposable, markers()) {
                        TlsForm::Keep => keys.push(GotEntry::TlsIndex(target_of(gidx, target))),
                        TlsForm::InitialExec => keys.push(GotEntry::TpOff(target_of(gidx, target))),
                        TlsForm::LocalExec => {}
                    }
                    if interposable && let Some(g) = gidx {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_PPC64_GOT_TLSLD16
                | R_PPC64_GOT_TLSLD16_LO
                | R_PPC64_GOT_TLSLD16_HI
                | R_PPC64_GOT_TLSLD16_HA
                | R_PPC64_GOT_TLSLD_PCREL34 => {
                    if ld_form(shared, markers()) == TlsForm::Keep {
                        keys.push(GotEntry::TlsLdIndex);
                    }
                }
                R_PPC64_TLSGD => {
                    if gd_form(shared, interposable, markers()) != TlsForm::Keep {
                        relaxed_call = Some(marker_insn(rela.r_offset));
                    }
                }
                R_PPC64_TLSLD => {
                    if ld_form(shared, markers()) != TlsForm::Keep {
                        relaxed_call = Some(marker_insn(rela.r_offset));
                    }
                }
                _ if local_exec(rtype) => {
                    if shared {
                        return Err(bald_error::unsupported(format!(
                            "{}: {} against `{}` cannot be used when making a shared object; \
                             recompile with -fPIC",
                            obj.name,
                            name(rtype),
                            symbol_name(si)
                        )));
                    }
                }
                other => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} against `{}` is not supported for ppc64",
                        obj.name,
                        name(other),
                        symbol_name(si)
                    )));
                }
            }
        }
    }
    // Dedup within the file, keeping first occurrence, as the other scans do:
    // one file calling an import a hundred times offers a hundred keys.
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
