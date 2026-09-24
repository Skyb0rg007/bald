//! SH-4 relocation demand scan, following mold's `scan_relocations` for sh4.
//!
//! SH-4 PIC code addresses everything relative to the GOT (`r12` holds
//! `_GLOBAL_OFFSET_TABLE_`, the start of `.got`), so the relocation set is
//! small and nothing is relaxed: a general-dynamic access stays one in an
//! executable, and a GOT load stays a GOT load. Anything outside the set
//! mold implements is refused by name.

use anyhow::Result;
use bald_elf::{SHF_ALLOC, STT_GNU_IFUNC};
use bald_elf_sh4::{
    R_SH_DIR32, R_SH_GOT32, R_SH_GOTOFF, R_SH_GOTPC, R_SH_NONE, R_SH_PLT32, R_SH_REL32,
    R_SH_TLS_GD_32, R_SH_TLS_IE_32, R_SH_TLS_LD_32, R_SH_TLS_LDO_32, R_SH_TLS_LE_32, rtype_name,
};
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult, target_of,
};

/// What each allocated SH-4 relocation needs from the link: a GOT slot, a
/// PLT entry, a dynamic relocation. `pic` is a PIE or a shared library.
pub fn scan_file_sh4(
    context: &ScanInputs<'_>,
    pic: bool,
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
            if !alloc {
                // Debug data holds addresses and DTP offsets, nothing else.
                match rtype {
                    R_SH_NONE | R_SH_DIR32 | R_SH_TLS_LDO_32 => continue,
                    _ => return Err(refuse(rtype, "is not valid in a non-allocated section")),
                }
            }
            if rtype == R_SH_DIR32 {
                absolute.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
            }
            let si = SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            let flags = gidx.map_or(0, |g| global_flags[g.index()]);
            let dso = gidx.filter(|_| flags & GF_DYNAMIC != 0);
            let interposable = gidx.filter(|_| flags & GF_INTERPOSABLE != 0);
            // mold: "GNU ifunc symbol is not supported on sh4". glibc's SH
            // loader has no IRELATIVE either.
            if has_ifuncs
                && (flags & GF_IFUNC != 0
                    || (gidx.is_none()
                        && obj
                            .symbols
                            .get(si)
                            .is_some_and(|s| s.sym_type() == STT_GNU_IFUNC)))
            {
                return Err(bald_error::unsupported(format!(
                    "{}: GNU ifunc symbol `{}` is not supported on sh4",
                    obj.name,
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[si]))
                )));
            }
            match rtype {
                R_SH_NONE | R_SH_GOTPC | R_SH_GOTOFF | R_SH_TLS_LDO_32 => {}
                // A word-sized address: RELATIVE in a PIC image, symbolic for
                // an import, or — in a position-dependent executable, which
                // can supply the address itself — a canonical PLT or a copy
                // relocation (mold's absrel table).
                R_SH_DIR32 => {
                    if let Some(g) = dso.filter(|_| !pic) {
                        imports.push((g, ImportKind::Direct));
                        imports.push((g, ImportKind::AbsRef));
                    } else if let Some(g) = interposable {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                R_SH_REL32 => {
                    if let Some(g) = dso.filter(|_| !shared) {
                        imports.push((g, ImportKind::Direct));
                    }
                }
                R_SH_PLT32 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                R_SH_GOT32 => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                R_SH_TLS_IE_32 => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_SH_TLS_GD_32 => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_SH_TLS_LD_32 => keys.push(GotEntry::TlsLdIndex),
                R_SH_TLS_LE_32 if shared => {
                    return Err(anyhow::anyhow!(
                        "{}: relocation R_SH_TLS_LE_32 against `{}` can not be used when \
                         making a shared object; recompile with -fPIC",
                        obj.name,
                        String::from_utf8_lossy(obj.sym_name(&obj.symbols[si]))
                    ));
                }
                R_SH_TLS_LE_32 => {}
                other => return Err(refuse(other, "is not supported on sh4")),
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

/// `.eh_frame` from non-PIC code names its personality routine and LSDA
/// with absolute pointers (glibc's own objects do). An executable supplies an
/// imported routine's address itself, from a canonical PLT entry, as mold
/// does. A PIC image would need a dynamic relocation in the read-only frame
/// data, which bald does not emit, so that is refused.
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
        if rela.rtype() != R_SH_DIR32 {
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
