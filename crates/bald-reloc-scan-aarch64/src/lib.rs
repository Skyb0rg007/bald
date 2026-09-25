//! AArch64 relocation scan: what each relocation needs from the link — a
//! GOT slot, a PLT entry, an IRELATIVE target, a dynamic relocation — and a
//! refusal, by name, for every type the AArch64 writer does not carry out.

use anyhow::{Result, bail};
use bald_elf::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC,
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21,
    R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26, R_AARCH64_CONDBR19, R_AARCH64_JUMP26,
    R_AARCH64_LD64_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_LDST8_ABS_LO12_NC,
    R_AARCH64_LDST16_ABS_LO12_NC, R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC,
    R_AARCH64_LDST128_ABS_LO12_NC, R_AARCH64_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC,
    R_AARCH64_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC, R_AARCH64_MOVW_UABS_G2,
    R_AARCH64_MOVW_UABS_G2_NC, R_AARCH64_MOVW_UABS_G3, R_AARCH64_NONE, R_AARCH64_PREL16,
    R_AARCH64_PREL32, R_AARCH64_PREL64, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21,
    R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
    R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, R_AARCH64_TLSLE_ADD_TPREL_HI12,
    R_AARCH64_TLSLE_ADD_TPREL_LO12, R_AARCH64_TLSLE_ADD_TPREL_LO12_NC, R_AARCH64_TSTBR14,
    SHF_ALLOC,
};
use bald_input_types::{
    FileId, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_RELAXABLE, ScanCommonInputs, ScanInputs,
    ScanResult, ifunc_target, target_of,
};

/// Scan one file's allocated relocations.
pub fn scan_file_aarch64(
    context: &ScanInputs<'_>,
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
    let mut abs64 = Vec::new();
    for (shndx, placement) in placements.iter().enumerate() {
        if placement.out_sec == DROPPED
            || placement.out_sec == MERGE_SEC
            || placement.out_sec == EH_FRAME_SEC
        {
            continue;
        }
        // Non-alloc sections (debug info) resolve to link-time values only;
        // their relocations are applied but never create GOT/dynamic needs —
        // skip them without touching their relocation records (they are also
        // exempt from parse's symbol-index validation).
        if sec_flags[placement.out_sec.output_index()] & SHF_ALLOC == 0 {
            continue;
        }
        let relas = obj.relas_for(shndx)?;
        for (ri, rela) in relas.iter().enumerate() {
            if rela.rtype() == R_AARCH64_ABS64 {
                abs64.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
            }
            // Resolve this relocation's global index once — parse validated
            // rela.sym() < symbols.len() for alloc-target relocations — then
            // reuse it across the dynamic / interposable / GOT-target
            // classifications below, instead of each wrapper recomputing it.
            // Mirrors the fused x86 scan.
            let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            // A reference to an STT_GNU_IFUNC symbol resolves to a canonical
            // .iplt stub whose .igot slot the resolver fills (IRELATIVE).
            if has_ifuncs && let Some(t) = ifunc_target(obj, gflags, gidx, target) {
                itargets.push(t);
            }
            // A reference to a symbol defined in a shared object becomes an
            // import: a call routes through the PLT (JUMP_SLOT), a GOT load
            // through a GLOB_DAT slot.
            let dso = gidx.filter(|&g| gflags[g.index()] & GF_DYNAMIC != 0);
            match rela.rtype() {
                // ABS64 against a DSO import: a symbolic dynamic relocation
                // (loader binds it; process-wide pointer equality).
                R_AARCH64_ABS64 if let Some(dso) = dso => {
                    imports.push((dso, ImportKind::AbsRef));
                }
                // Non-PIC code forms a symbol's address with adrp/add, a
                // MOVW sequence or a direct load, and against a DSO import
                // the linker has to supply that address out of the
                // executable's own image: a canonical PLT for a function, a
                // copy relocation for data, exactly as GNU ld does. Recorded
                // as both, because Direct is what creates the copy or the PLT
                // entry and AbsRef is what publishes the stub as the symbol's
                // process-wide address. Without either the reference resolved
                // against nothing — the executable disagreed with the library
                // about a function's address, and a write through an imported
                // data symbol faulted.
                R_AARCH64_ABS32 | R_AARCH64_ABS16
                | R_AARCH64_ADR_PREL_LO21
                | R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC
                | R_AARCH64_ADD_ABS_LO12_NC
                | R_AARCH64_LDST8_ABS_LO12_NC | R_AARCH64_LDST16_ABS_LO12_NC
                | R_AARCH64_LDST32_ABS_LO12_NC | R_AARCH64_LDST64_ABS_LO12_NC
                | R_AARCH64_LDST128_ABS_LO12_NC
                | R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC
                | R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC
                | R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC
                | R_AARCH64_MOVW_UABS_G3
                    if !shared && let Some(dso) = dso =>
                {
                    imports.push((dso, ImportKind::AbsRef));
                    imports.push((dso, ImportKind::Direct));
                }
                R_AARCH64_NONE
                | R_AARCH64_ABS64 | R_AARCH64_ABS32 | R_AARCH64_ABS16
                | R_AARCH64_PREL64 | R_AARCH64_PREL32 | R_AARCH64_PREL16
                | R_AARCH64_ADR_PREL_LO21
                | R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC
                | R_AARCH64_ADD_ABS_LO12_NC
                | R_AARCH64_LDST8_ABS_LO12_NC | R_AARCH64_LDST16_ABS_LO12_NC
                | R_AARCH64_LDST32_ABS_LO12_NC | R_AARCH64_LDST64_ABS_LO12_NC
                | R_AARCH64_LDST128_ABS_LO12_NC
                | R_AARCH64_CONDBR19 | R_AARCH64_TSTBR14
                | R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC
                | R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC
                | R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC
                | R_AARCH64_MOVW_UABS_G3
                // TLS local-exec: the TP-relative offset is patched directly
                // into the instruction at link time; nothing more is needed.
                | R_AARCH64_TLSLE_ADD_TPREL_HI12
                | R_AARCH64_TLSLE_ADD_TPREL_LO12
                | R_AARCH64_TLSLE_ADD_TPREL_LO12_NC => {}
                // TLS initial-exec: a GOT slot holds the TP-relative offset.
                // For a module-local thread-local it is a link-time constant;
                // an imported one needs a TLS_TPREL64 dynamic relocation.
                R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21
                | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // TLS general-dynamic via TLSDESC (clang's default for -fpic).
                // A shared library keeps the 16-byte descriptor the loader
                // resolves via R_AARCH64_TLSDESC. An executable relaxes the
                // sequence: to initial-exec (a TP-offset GOT slot) for an
                // imported thread-local, or to local-exec (no GOT) otherwise.
                // Anchor the GOT need on ADR_PAGE21; the paired relocations
                // reference the same slot and dedup to it.
                R_AARCH64_TLSDESC_ADR_PAGE21 => {
                    let interposable = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0);
                    if shared {
                        keys.push(GotEntry::TlsDesc(target_of(gidx, target)));
                    } else if interposable.is_some() {
                        keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    }
                    // An imported or preemptible thread-local needs a dynsym
                    // entry in either mode: symbolic R_AARCH64_TLSDESC in a
                    // library, or R_AARCH64_TLS_TPREL64 in an executable.
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_AARCH64_TLSDESC_LD64_LO12
                | R_AARCH64_TLSDESC_ADD_LO12
                | R_AARCH64_TLSDESC_CALL => {}
                // A call to an imported function — or, in a shared library, to
                // a preemptible export of this library — routes through a PLT
                // entry so the loader can bind (and interpose) it; a call to a
                // non-preemptible local target stays direct. Keyed on
                // interposable_gidx so intra-DSO calls to exported functions
                // stay interposable (LD_PRELOAD, operator-new replacement).
                R_AARCH64_JUMP26 | R_AARCH64_CALL26 => {
                    if let Some(g) = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0) {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // GOT-relative: the code loads the symbol's address from a
                // GOT slot. For a locally defined non-preemptible target the
                // writer stores the absolute address (or a RELATIVE reloc in a
                // PIE); for an import *or a preemptible export of this shared
                // library* (e.g. a vague-linkage vtable), a GLOB_DAT slot the
                // loader fills — so the address can be interposed and stays
                // consistent process-wide. Keyed on interposable_gidx, not just
                // DSO imports, or the vtable's GOT slot goes unrelocated.
                R_AARCH64_ADR_GOT_PAGE
                | R_AARCH64_LD64_GOT_LO12_NC
                | R_AARCH64_LD64_GOTPAGE_LO15 => {
                    let direct = gidx.map(|g| {
                        gflags[g.index()] & (GF_RELAXABLE | GF_BASE_REL | GF_IFUNC)
                            == GF_RELAXABLE | GF_BASE_REL
                    });
                    let section = obj.section_bytes(shndx)?;
                    if !bald_aarch64_got_relax::relaxed(relas, ri, section, &obj.symbols[si], direct)
                    {
                        keys.push(GotEntry::Addr(target_of(gidx, target)));
                    }
                    if let Some(g) = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0) {
                        imports.push((g, ImportKind::Got));
                    }
                }
                other => bail!(
                    "{}: aarch64 relocation type {} is not yet supported \
                     (TLS/IFUNC forms arrive in a later phase)",
                    obj.name,
                    other
                ),
            }
        }
    }
    // Dedup within the file, keeping first occurrence. Every GOT reference
    // to a symbol pushes a key, so a file that calls one import ten times
    // offers ten identical keys; a debug Rust link hands 64,748 of them to
    // `GotTable::add` for 12,766 distinct entries. That fold is serial, and
    // this runs per file inside the parallel scan — the same work, moved off
    // the critical path. First-occurrence order is preserved, so the global
    // slot assignment is unchanged.
    if keys.len() > 8 {
        let mut seen = rustc_hash::FxHashSet::default();
        keys.retain(|k| seen.insert(*k));
    }
    // Same for the import references, where the redundancy is larger still:
    // the mold self-link offers 159,555 of them for 296 distinct imports,
    // and the fold's only use for each is to OR one flag. Dedup is by
    // (import, kind) because the flags are per kind.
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
        notoc_plt: false,
    })
}
