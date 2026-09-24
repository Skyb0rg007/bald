//! m68k relocation demand scan, following mold's `scan_relocations` for
//! m68k.
//!
//! m68k code is position-independent without much help: it has PC-relative
//! addressing, and PIC code keeps `_GLOBAL_OFFSET_TABLE_` (the start of
//! `.got`) in `%a5` and names slots by their offset from it. Nothing is
//! relaxed — neither mold nor GNU ld rewrites m68k code — so a
//! general-dynamic access stays one even in a static executable, where the
//! GOT pair says module 1. Anything outside the set is refused by name.

use anyhow::Result;
use bald_elf::{SHF_ALLOC, STT_GNU_IFUNC};
use bald_elf_m68k::{GOT_SYMBOL, Op, R_68K_32, R_68K_NONE, R_68K_TLS_LDO32, classify, rtype_name};
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult,
    target_of,
};

fn pic_error(obj: &ObjectFile, rtype: u32, si: usize, what: &str) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: {} against `{}` {what}; recompile with -fPIC",
        obj.name,
        rtype_name(rtype),
        String::from_utf8_lossy(obj.sym_name(&obj.symbols[si])),
    ))
}

/// What each allocated m68k relocation needs from the link: a GOT slot, a
/// PLT entry, a dynamic relocation. `pie` is a position-independent
/// executable; `shared` (from `context`) a shared library.
pub fn scan_file_m68k(
    context: &ScanInputs<'_>,
    pie: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanCommonInputs {
        resolution,
        section_flags,
        global_flags,
        shared,
        has_ifuncs,
    } = context.common;
    let pic = pie || shared;
    let mut keys = Vec::new();
    let mut imports = Vec::new();
    let mut absolute = Vec::new();
    let refuse = |rtype: u32, what: &str| {
        bald_error::unsupported(format!("{}: {} {what}", obj.name, rtype_name(rtype)))
    };
    for (shndx, placement) in placements.iter().enumerate() {
        if placement.out_sec == EH_FRAME_SEC {
            scan_eh_frame(context, pic, obj, file_idx, shndx, &mut imports)?;
            continue;
        }
        if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
            continue;
        }
        let alloc = section_flags[placement.out_sec.output_index()] & SHF_ALLOC != 0;
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = rela.rtype();
            if rtype == R_68K_NONE {
                continue;
            }
            if !alloc {
                // Debug data holds addresses and DTP offsets, nothing else.
                match rtype {
                    R_68K_32 | R_68K_TLS_LDO32 => continue,
                    _ => return Err(refuse(rtype, "is not valid in a non-allocated section")),
                }
            }
            let Some((op, width)) = classify(rtype) else {
                return Err(refuse(rtype, "is not supported on m68k"));
            };
            let si = SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            let flags = gidx.map_or(0, |g| global_flags[g.index()]);
            let dso = gidx.filter(|_| flags & GF_DYNAMIC != 0);
            let interposable = gidx.filter(|_| flags & GF_INTERPOSABLE != 0);
            // mold: "GNU ifunc symbol is not supported on m68k". The psABI
            // has no IRELATIVE for a loader to run a resolver with.
            if has_ifuncs
                && (flags & GF_IFUNC != 0
                    || (gidx.is_none()
                        && obj
                            .symbols
                            .get(si)
                            .is_some_and(|s| s.sym_type() == STT_GNU_IFUNC)))
            {
                return Err(bald_error::unsupported(format!(
                    "{}: GNU ifunc symbol `{}` is not supported on m68k",
                    obj.name,
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[si]))
                )));
            }
            // Does the target's address move with the load address?
            let moves = || match gidx {
                Some(_) => flags & (GF_BASE_REL | GF_DYNAMIC) != 0,
                None => obj
                    .symbols
                    .get(si)
                    .is_some_and(|s| !s.is_abs() && !s.is_undef()),
            };
            match op {
                // A word-sized address: RELATIVE in a PIC image, symbolic for
                // an import, or — in a position-dependent executable, which
                // can supply the address itself — a canonical PLT or a copy
                // relocation (mold's absrel table).
                Op::Abs if width == 4 => {
                    absolute.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
                    if let Some(g) = dso.filter(|_| !pic) {
                        imports.push((g, ImportKind::Direct));
                        imports.push((g, ImportKind::AbsRef));
                    } else if let Some(g) = interposable {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // Narrower absolute fields: no dynamic relocation fills them,
                // so a PIC image cannot point one at anything that moves.
                Op::Abs => {
                    if pic && moves() {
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
                Op::Pc => {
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
                // The GOT's own address, PC-relative: no slot.
                Op::GotPc if obj.sym_name(&obj.symbols[si]) == GOT_SYMBOL => {}
                Op::GotPc | Op::GotOff => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                Op::Plt | Op::PltOff => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                Op::TlsGd => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                Op::TlsLdm => keys.push(GotEntry::TlsLdIndex),
                Op::TlsIe => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                Op::TlsLe if shared => {
                    return Err(pic_error(
                        obj,
                        rtype,
                        si,
                        "cannot be used when making a shared object",
                    ));
                }
                Op::TlsLdo | Op::TlsLe => {}
            }
        }
    }
    dedup(&mut keys);
    dedup(&mut imports);
    Ok(ScanResult {
        got: keys,
        ifunc_targets: Vec::new(),
        imports,
        absolute_sites: absolute,
        notoc_plt: false,
    })
}

/// `.eh_frame` is PC-relative throughout in GCC's m68k output, but a
/// personality routine or LSDA may be named by absolute address. An
/// executable supplies an imported routine's address itself, from a
/// canonical PLT entry, as mold does. A PIC image would need a dynamic
/// relocation in the read-only frame data, which bald does not emit there,
/// so that is refused.
fn scan_eh_frame(
    context: &ScanInputs<'_>,
    pic: bool,
    obj: &ObjectFile,
    file_idx: FileId,
    shndx: usize,
    imports: &mut Vec<(GlobalId, ImportKind)>,
) -> Result<()> {
    let common = context.common;
    for rela in obj.relas_for(shndx)? {
        if rela.rtype() != R_68K_32 {
            continue;
        }
        let si = SymbolId::from_u32(rela.sym()).index();
        if pic {
            return Err(bald_error::unsupported(format!(
                "{}: an absolute pointer to `{}` in .eh_frame needs a dynamic relocation, which \
                 bald does not emit there; recompile with -fPIC",
                obj.name,
                String::from_utf8_lossy(obj.sym_name(&obj.symbols[si]))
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

fn dedup<T: Copy + Eq + std::hash::Hash>(items: &mut Vec<T>) {
    if items.len() > 8 {
        let mut seen = rustc_hash::FxHashSet::default();
        items.retain(|item| seen.insert(*item));
    }
}
