//! RISC-V (RV64 and RV32) relocation demand scan.

use anyhow::{Result, bail};
use bald_elf::{
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32,
    R_RISCV_ADD64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE, R_RISCV_PCREL_HI20,
    R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX, R_RISCV_RVC_BRANCH,
    R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16,
    R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32,
    R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TLSDESC_ADD_LO12,
    R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_ADD,
    R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S,
};
use bald_input_types::{FileId, ObjectFile, SectionRelocationId};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_DYNAMIC, GF_INTERPOSABLE, ScanCommonInputs, ScanInputs, ScanResult, ifunc_target,
    relocation_symbol, scanned_sections, target_of, with_flag,
};

/// RISC-V relocation scan: collect GOT slots and imports, and validate that
/// every relocation type is one bald implements. Mirrors scan_file_aarch64.
/// `RV32` swaps the machine word: R_RISCV_32 is then the pointer that takes
/// a dynamic relocation, and R_RISCV_64 names a field RV32 does not have.
pub fn scan_file_riscv64<const RV32: bool>(
    context: &ScanInputs<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanCommonInputs {
        resolution,
        section_flags: sec_flags,
        global_flags: gflags,
        shared,
        has_ifuncs,
    } = context.common;
    let mut keys = Vec::new();
    let mut itargets = Vec::new();
    let mut imports = Vec::new();
    let mut abs64 = Vec::new();
    // Non-alloc sections (debug info) resolve to link-time values only; they
    // never create GOT slots or dynamic relocations.
    for (shndx, alloc) in scanned_sections(placements, sec_flags) {
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            // These relocations cannot request a GOT entry or dynamic binding.
            // In particular, RISC-V debug information contains many paired
            // ADD/SUB relocations. Avoid resolving their symbol and global
            // flags merely to discard both. Keep the general path when IFUNC
            // discovery still needs to inspect otherwise inert references.
            if !has_ifuncs
                && matches!(
                    rela.rtype(),
                    R_RISCV_NONE
                        | R_RISCV_RELAX
                        | R_RISCV_ALIGN
                        | R_RISCV_TPREL_ADD
                        | R_RISCV_32_PCREL
                        | R_RISCV_PCREL_HI20
                        | R_RISCV_PCREL_LO12_I
                        | R_RISCV_PCREL_LO12_S
                        | R_RISCV_BRANCH
                        | R_RISCV_JAL
                        | R_RISCV_RVC_BRANCH
                        | R_RISCV_RVC_JUMP
                        | R_RISCV_ADD8
                        | R_RISCV_ADD16
                        | R_RISCV_ADD32
                        | R_RISCV_ADD64
                        | R_RISCV_SUB8
                        | R_RISCV_SUB16
                        | R_RISCV_SUB32
                        | R_RISCV_SUB64
                        | R_RISCV_SET6
                        | R_RISCV_SUB6
                        | R_RISCV_SET8
                        | R_RISCV_SET16
                        | R_RISCV_SET32
                        | R_RISCV_SET_ULEB128
                        | R_RISCV_SUB_ULEB128
                        | R_RISCV_TPREL_HI20
                        | R_RISCV_TPREL_LO12_I
                        | R_RISCV_TPREL_LO12_S
                )
            {
                continue;
            }
            let word = if RV32 { R_RISCV_32 } else { R_RISCV_64 };
            if alloc && rela.rtype() == word {
                abs64.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
            }
            let (_, target, gidx) = relocation_symbol(resolution, file_idx, obj, rela);
            if has_ifuncs && let Some(t) = ifunc_target(obj, gflags, gidx, target) {
                itargets.push(t);
            }
            let dso = with_flag(gflags, gidx, GF_DYNAMIC);
            match rela.rtype() {
                // A data pointer to a DSO import: a symbolic dynamic
                // relocation (loader binds it; process-wide pointer equality).
                kind if kind == word
                    && alloc
                    && let Some(dso) = dso =>
                {
                    imports.push((dso, ImportKind::AbsRef));
                }
                // GOT-relative address load: the code reads the symbol's
                // address from a GOT slot (auipc to the slot's page, then a
                // load). A locally defined non-preemptible target → the writer
                // stores the address (or a RELATIVE reloc in a PIE); an import
                // *or a preemptible export of this shared library* (e.g. a
                // vague-linkage vtable) → a GLOB_DAT slot the loader fills, so
                // interposition works and the address stays process-wide
                // consistent. Keyed on interposable_gidx, not just DSO imports.
                R_RISCV_GOT_HI20 if alloc => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = with_flag(gflags, gidx, GF_INTERPOSABLE) {
                        imports.push((g, ImportKind::Got));
                    }
                }
                // A call to an imported function — or, in a shared library, to
                // a preemptible export of this library — routes through a PLT
                // entry (JUMP_SLOT) so the loader can bind and interpose it; a
                // call to a non-preemptible local target stays direct. Keyed on
                // interposable_gidx so intra-DSO calls to exported functions
                // stay interposable (LD_PRELOAD, operator-new replacement).
                R_RISCV_CALL_PLT | R_RISCV_CALL if alloc => {
                    if let Some(g) = with_flag(gflags, gidx, GF_INTERPOSABLE) {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // TLS initial-exec: a GOT slot holds the symbol's TP-relative
                // offset — a link-time constant for a module-local
                // thread-local, or a loader-filled TLS_TPREL64 for an import.
                R_RISCV_TLS_GOT_HI20 if alloc => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // TLS general-dynamic: a 16-byte tls_index GOT entry
                // (DTPMOD64/DTPREL64) plus a __tls_get_addr call. bald does not
                // relax riscv TLS, so the sequence is kept as emitted.
                R_RISCV_TLS_GD_HI20 if alloc => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // The same gap aarch64 had: lui/addi (and the store form)
                // build an imported symbol's address inside the executable's
                // own image, so the linker owes it one — a canonical PLT for
                // a function, a copy relocation for data. Recorded as Direct
                // and AbsRef together: Direct creates the copy or the PLT
                // entry, AbsRef publishes the stub as the process-wide
                // address.
                R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_32
                    if alloc
                        && !shared
                        && let Some(dso) = dso =>
                {
                    imports.push((dso, ImportKind::AbsRef));
                    imports.push((dso, ImportKind::Direct));
                }
                // TLS descriptors. A shared library keeps the descriptor the
                // loader resolves via R_RISCV_TLSDESC; an executable relaxes
                // the sequence to initial-exec for an imported or preemptible
                // thread-local and to local-exec otherwise, as for aarch64.
                // The low parts name the auipc's label and need no slot.
                R_RISCV_TLSDESC_HI20 if alloc => {
                    let interposable = with_flag(gflags, gidx, GF_INTERPOSABLE);
                    if shared {
                        keys.push(GotEntry::TlsDesc(target_of(gidx, target)));
                    } else if interposable.is_some() {
                        keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    }
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                R_RISCV_TLSDESC_HI20
                | R_RISCV_TLSDESC_LOAD_LO12
                | R_RISCV_TLSDESC_ADD_LO12
                | R_RISCV_TLSDESC_CALL => {}
                R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_ALIGN | R_RISCV_TPREL_ADD | R_RISCV_32
                | R_RISCV_64 | R_RISCV_32_PCREL | R_RISCV_HI20 | R_RISCV_LO12_I
                | R_RISCV_LO12_S | R_RISCV_PCREL_HI20 | R_RISCV_PCREL_LO12_I
                | R_RISCV_PCREL_LO12_S | R_RISCV_CALL | R_RISCV_CALL_PLT | R_RISCV_BRANCH
                | R_RISCV_JAL | R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP | R_RISCV_ADD8
                | R_RISCV_ADD16 | R_RISCV_ADD32 | R_RISCV_ADD64 | R_RISCV_SUB8 | R_RISCV_SUB16
                | R_RISCV_SUB32 | R_RISCV_SUB64 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8
                | R_RISCV_SET16 | R_RISCV_SET32 | R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128
                | R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S
                    // An RV32 image has no 64-bit pointer to relocate; a
                    // 64-bit field in debug data is only arithmetic.
                    if !(RV32 && alloc && rela.rtype() == R_RISCV_64) => {}
                other => bail!(
                    "{}: {} relocation type {} is not supported",
                    obj.name,
                    if RV32 { "riscv32" } else { "riscv64" },
                    other
                ),
            }
        }
    }
    Ok(ScanResult::deduped_from(keys, itargets, imports, abs64))
}
