//! 32-bit ARM relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
//! every type the ARM writer does not carry out. The classification follows
//! mold's `arch-arm32.cc`.

use anyhow::Result;
use bald_elf::{R_ARM_ABS32, SHF_ALLOC};
use bald_elf_arm::{
    R_ARM_BASE_PREL, R_ARM_CALL, R_ARM_GOT_BREL, R_ARM_GOT_PREL, R_ARM_GOTOFF32, R_ARM_JUMP24,
    R_ARM_MOVT_ABS, R_ARM_MOVT_PREL, R_ARM_MOVW_ABS_NC, R_ARM_MOVW_PREL_NC, R_ARM_NONE,
    R_ARM_PLT32, R_ARM_PREL31, R_ARM_REL32, R_ARM_TARGET1, R_ARM_TARGET2, R_ARM_THM_CALL,
    R_ARM_THM_JUMP8, R_ARM_THM_JUMP11, R_ARM_THM_JUMP19, R_ARM_THM_JUMP24, R_ARM_THM_MOVT_ABS,
    R_ARM_THM_MOVT_PREL, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVW_PREL_NC, R_ARM_THM_TLS_CALL,
    R_ARM_TLS_CALL, R_ARM_TLS_GD32, R_ARM_TLS_GOTDESC, R_ARM_TLS_IE32, R_ARM_TLS_LDM32,
    R_ARM_TLS_LDO32, R_ARM_TLS_LE32, R_ARM_V4BX,
};
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult,
    ifunc_target, target_of,
};

/// Scan one file's allocated relocations. `pie` matters only to refuse the
/// absolute MOVW/MOVT forms, which no dynamic relocation can fix up.
pub fn scan_file_arm(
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
        // refuses anything there but the absolute and DTP-relative words.
        if sec_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
            continue;
        }
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = rela.rtype();
            if matches!(rtype, R_ARM_NONE | R_ARM_V4BX) {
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
            match rtype {
                // A pointer-sized absolute word: base-relative in a PIC image,
                // symbolic against an import. TARGET1 is ABS32 on Linux; it
                // is what `.init_array` entries use.
                R_ARM_ABS32 | R_ARM_TARGET1 => {
                    absolute.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
                    // Bound by the loader, as aarch64's ABS64: no copy and no
                    // canonical PLT for a word it can simply fill in.
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // A symbol's address built in registers: no dynamic
                // relocation can patch a MOVW/MOVT pair, so a PIC image
                // cannot use one on anything that moves with the load
                // address. An executable gets a canonical PLT or copy for an
                // import, as for any direct reference.
                R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS | R_ARM_THM_MOVW_ABS_NC | R_ARM_THM_MOVT_ABS => {
                    let moves = match gidx {
                        Some(g) => gflags[g.index()] & (GF_BASE_REL | GF_DYNAMIC) != 0,
                        None => obj
                            .symbols
                            .get(si)
                            .is_some_and(|s| !s.is_abs() && !s.is_undef()),
                    };
                    if (shared || pie) && moves {
                        return Err(bald_error::unsupported(format!(
                            "{}: {} against `{}` cannot be used in a position-independent \
                             output; recompile with -fPIC",
                            obj.name,
                            bald_elf_arm::rtype_name(rtype),
                            String::from_utf8_lossy(obj.sym_name(&obj.symbols[si])),
                        )));
                    }
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Direct));
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // `.ARM.extab`'s pointer to the personality routine: code,
                // reached through a PLT entry wherever the loader binds it.
                R_ARM_PREL31 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // PC-relative references: an import reached this way from an
                // executable needs a canonical PLT or a copy.
                R_ARM_REL32
                | R_ARM_MOVW_PREL_NC
                | R_ARM_MOVT_PREL
                | R_ARM_THM_MOVW_PREL_NC
                | R_ARM_THM_MOVT_PREL => {
                    if let Some(g) = dso.filter(|_| !shared) {
                        imports.push((g, ImportKind::Direct));
                    }
                }
                // Calls and tail calls: through the PLT to an import or to an
                // export of this library the loader may interpose.
                R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PLT32 | R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // GOT-relative loads of an address. TARGET2 is GOT_PREL on
                // Linux: the typeinfo pointers of `.ARM.extab`.
                R_ARM_GOT_PREL | R_ARM_GOT_BREL | R_ARM_TARGET2 => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                R_ARM_TLS_GD32 => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_ARM_TLS_LDM32 => keys.push(GotEntry::TlsLdIndex),
                R_ARM_TLS_IE32 => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // TLS descriptors: kept in a shared library, relaxed in an
                // executable to initial-exec for a thread-local the loader
                // places and to local-exec otherwise. The literal word
                // (GOTDESC) anchors the slot; the call names the same one.
                R_ARM_TLS_GOTDESC => {
                    if shared {
                        keys.push(GotEntry::TlsDesc(target_of(gidx, target)));
                    } else if interposable.is_some() {
                        keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    }
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_ARM_TLS_LE32 if shared => {
                    return Err(bald_error::unsupported(format!(
                        "{}: R_ARM_TLS_LE32 against `{}` cannot be used in a shared \
                         library; recompile with -fPIC",
                        obj.name,
                        String::from_utf8_lossy(obj.sym_name(&obj.symbols[si])),
                    )));
                }
                R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL | R_ARM_TLS_LE32 | R_ARM_TLS_LDO32
                | R_ARM_GOTOFF32 | R_ARM_BASE_PREL | R_ARM_THM_JUMP19 | R_ARM_THM_JUMP11
                | R_ARM_THM_JUMP8 => {}
                other => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} is not supported for 32-bit ARM",
                        obj.name,
                        bald_elf_arm::rtype_name(other)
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
