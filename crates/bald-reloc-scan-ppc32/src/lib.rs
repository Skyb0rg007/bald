//! 32-bit PowerPC relocation scan: what each relocation needs from the link
//! — a GOT slot, a PLT entry, a dynamic relocation — and a refusal, by name,
//! for every type the writer does not carry out. The classification follows
//! mold's `arch-ppc32.cc`, which relaxes no TLS access, and neither does
//! this: a general-dynamic sequence keeps its `__tls_get_addr` call, which
//! libc.a provides for static links too.
//!
//! `-fPIC` code keeps its addresses in a per-object `.got2` table of
//! `R_PPC_ADDR32` words, reached from r30; those are ordinary absolute data
//! here. `-fpic` code uses the GOT proper through `R_PPC_GOT16`.

pub mod calls;

use anyhow::Result;
use bald_elf::SHF_ALLOC;
use bald_elf_ppc32::*;
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult,
    ifunc_target, target_of,
};

/// A relocation's name for diagnostics.
pub fn name(rtype: u32) -> String {
    rtype_name(rtype).map_or_else(|| format!("R_PPC_<{rtype}>"), str::to_owned)
}

/// A symbol's name for diagnostics; a section symbol's is its section's.
pub fn symbol_name(obj: &ObjectFile, si: usize) -> String {
    let name = obj.sym_name(&obj.symbols[si]);
    match obj.sym_real_section(si) {
        Some(section) if name.is_empty() => format!(
            "section {}",
            String::from_utf8_lossy(obj.section_name(&obj.sections[section.index()]))
        ),
        _ => String::from_utf8_lossy(name).into_owned(),
    }
}

fn pic_error(obj: &ObjectFile, rtype: u32, si: usize, what: &str) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: {} against `{}` {what}; recompile with -fPIC",
        obj.name,
        name(rtype),
        symbol_name(obj, si),
    ))
}

/// Scan one file's allocated relocations. `pie` matters only to refuse
/// absolute fields no dynamic relocation can fix up.
pub fn scan_file_ppc32(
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
        // Non-PIC code's CIEs name their personality routine by absolute
        // address (`R_PPC_ADDR32`), not through a `DW.ref` word: an
        // imported one needs a canonical PLT entry to be that address.
        if placement.out_sec == EH_FRAME_SEC {
            for rela in obj.relas_for(shndx)? {
                let si = SymbolId::from_u32(rela.sym()).index();
                if rela.rtype() != R_PPC_ADDR32 || si < obj.first_global || si >= obj.symbols.len()
                {
                    continue;
                }
                let g = resolution.file_globals[file_idx.index()][si - obj.first_global];
                if gflags[g.index()] & GF_DYNAMIC == 0 {
                    continue;
                }
                if shared || pie {
                    return Err(pic_error(
                        obj,
                        R_PPC_ADDR32,
                        si,
                        "in .eh_frame cannot be used in a position-independent output",
                    ));
                }
                imports.push((g, ImportKind::Direct));
                imports.push((g, ImportKind::AbsRef));
            }
            continue;
        }
        if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
            continue;
        }
        // Debug sections resolve to link-time values only; the writer
        // refuses anything there but absolute and DTP-relative words.
        if sec_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
            continue;
        }
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = rela.rtype();
            if matches!(
                rtype,
                R_PPC_NONE | R_PPC_TLS | R_PPC_TLSGD | R_PPC_TLSLD | R_PPC_PLTSEQ | R_PPC_PLTCALL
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
                // The pointer-sized word (`.got2` entries, data): base-relative
                // in a PIC image, symbolic against an import or a preemptible
                // export.
                R_PPC_ADDR32 | R_PPC_UADDR32 => {
                    absolute.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // Halves of an address and absolute branches: no dynamic
                // relocation fills them, so a PIC image cannot point one at
                // anything that moves. An executable gets a canonical PLT or
                // a copy for an import, as for any direct reference.
                R_PPC_ADDR16
                | R_PPC_ADDR16_LO
                | R_PPC_ADDR16_HI
                | R_PPC_ADDR16_HA
                | R_PPC_UADDR16
                | R_PPC_ADDR14
                | R_PPC_ADDR14_BRTAKEN
                | R_PPC_ADDR14_BRNTAKEN
                | R_PPC_ADDR24
                | R_PPC_ADDR30 => {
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
                // PC-relative: an import reached this way from an executable
                // needs a canonical PLT or a copy; a library cannot reach an
                // interposable symbol without the GOT.
                R_PPC_REL14 | R_PPC_REL14_BRTAKEN | R_PPC_REL14_BRNTAKEN | R_PPC_REL16
                | R_PPC_REL16_LO | R_PPC_REL16_HI | R_PPC_REL16_HA | R_PPC_REL32 => {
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
                // Calls: through the PLT to an import, or to an export of this
                // library the loader may interpose. The PLTREL24 addend (r30's
                // offset into `.got2`) is not needed: bald's PLT entries find
                // their slots themselves.
                R_PPC_REL24 | R_PPC_PLTREL24 | R_PPC_PLTREL32 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // `bl x@local` binds to this module's definition.
                // `-mbss-plt` PIC code finds the GOT by calling a `blrl` the
                // linker puts at `_GLOBAL_OFFSET_TABLE_ - 4`, in an
                // executable `.got`; bald, like mold, writes the secure PLT.
                R_PPC_LOCAL24PC if obj.sym_name(&obj.symbols[si]) == b"_GLOBAL_OFFSET_TABLE_" => {
                    return Err(bald_error::unsupported(format!(
                        "{}: R_PPC_LOCAL24PC against `_GLOBAL_OFFSET_TABLE_` (code compiled \
                         with -mbss-plt) is not supported; bald writes only the secure PLT, \
                         so recompile with -msecure-plt",
                        obj.name
                    )));
                }
                R_PPC_LOCAL24PC => {
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Direct));
                    }
                }
                // A GOT slot holding the address; mold resolves the inline-PLT
                // forms (`-mlongcall`, relative to r30) to the same slot.
                R_PPC_GOT16 | R_PPC_GOT16_LO | R_PPC_GOT16_HI | R_PPC_GOT16_HA | R_PPC_PLT16_LO
                | R_PPC_PLT16_HI | R_PPC_PLT16_HA | R_PPC_PLT32 => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                R_PPC_GOT_TLSGD16 | R_PPC_GOT_TLSGD16_LO | R_PPC_GOT_TLSGD16_HI
                | R_PPC_GOT_TLSGD16_HA => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_PPC_GOT_TLSLD16 | R_PPC_GOT_TLSLD16_LO | R_PPC_GOT_TLSLD16_HI
                | R_PPC_GOT_TLSLD16_HA => keys.push(GotEntry::TlsLdIndex),
                R_PPC_GOT_TPREL16 | R_PPC_GOT_TPREL16_LO | R_PPC_GOT_TPREL16_HI
                | R_PPC_GOT_TPREL16_HA => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_PPC_TPREL16 | R_PPC_TPREL16_LO | R_PPC_TPREL16_HI | R_PPC_TPREL16_HA
                    if shared =>
                {
                    return Err(pic_error(
                        obj,
                        rtype,
                        si,
                        "cannot be used in a shared library",
                    ));
                }
                R_PPC_TPREL16 | R_PPC_TPREL16_LO | R_PPC_TPREL16_HI | R_PPC_TPREL16_HA => {
                    if interposable.is_some() {
                        return Err(pic_error(
                            obj,
                            rtype,
                            si,
                            "cannot reach a thread-local another module defines",
                        ));
                    }
                }
                R_PPC_DTPREL16 | R_PPC_DTPREL16_LO | R_PPC_DTPREL16_HI | R_PPC_DTPREL16_HA
                | R_PPC_DTPREL32 => {}
                other => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} is not supported for ppc32",
                        obj.name,
                        name(other)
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
