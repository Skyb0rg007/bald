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
use bald_elf_abi::Rela;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{ScanInputs, ScanResult};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{FileCx, RelocScan, Site, scan_file};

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
    scan_file(
        &mut Riscv::<RV32>,
        &context.common,
        file_idx,
        obj,
        placements,
    )
}

/// Non-alloc sections (debug info) resolve to link-time values only; they
/// never create GOT slots or dynamic relocations, but they are validated.
struct Riscv<const RV32: bool>;

impl<const RV32: bool> Riscv<RV32> {
    const WORD: u32 = if RV32 { R_RISCV_32 } else { R_RISCV_64 };
}

impl<const RV32: bool> RelocScan for Riscv<RV32> {
    type Class = u32;
    type Section<'a> = ();

    const DEBUG: bool = true;

    #[inline(always)]
    fn section(&self, _: &FileCx<'_>, _: usize, _: &[Rela]) -> Result<()> {
        Ok(())
    }

    /// These relocations cannot request a GOT entry or dynamic binding. In
    /// particular, RISC-V debug information contains many paired ADD/SUB
    /// relocations. Avoid resolving their symbol and global flags merely to
    /// discard both. Keep the general path when IFUNC discovery still needs
    /// to inspect otherwise inert references.
    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, _: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        let inert = matches!(
            rtype,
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
        );
        Ok((cx.common.has_ifuncs || !inert).then_some(rtype))
    }

    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == Self::WORD
    }

    #[inline(always)]
    fn scan(&mut self, rtype: u32, s: &Site<'_>, _: &mut (), out: &mut Demands) -> Result<usize> {
        let (alloc, shared) = (s.alloc, s.shared());
        let dso = s.dso();
        match rtype {
            // A data pointer to a DSO import: a symbolic dynamic
            // relocation (loader binds it; process-wide pointer equality).
            kind if kind == Self::WORD
                && alloc
                && let Some(dso) = dso =>
            {
                out.import(dso, ImportKind::AbsRef);
            }
            // GOT-relative address load: the code reads the symbol's
            // address from a GOT slot (auipc to the slot's page, then a
            // load). A locally defined non-preemptible target → the writer
            // stores the address (or a RELATIVE reloc in a PIE); an import
            // *or a preemptible export of this shared library* (e.g. a
            // vague-linkage vtable) → a GLOB_DAT slot the loader fills, so
            // interposition works and the address stays process-wide
            // consistent. Keyed on interposable_gidx, not just DSO imports.
            R_RISCV_GOT_HI20 if alloc => out.got_address(s),
            // A call to an imported function — or, in a shared library, to
            // a preemptible export of this library — routes through a PLT
            // entry (JUMP_SLOT) so the loader can bind and interpose it; a
            // call to a non-preemptible local target stays direct. Keyed on
            // interposable_gidx so intra-DSO calls to exported functions
            // stay interposable (LD_PRELOAD, operator-new replacement).
            R_RISCV_CALL_PLT | R_RISCV_CALL if alloc => out.call(s),
            // TLS initial-exec: a GOT slot holds the symbol's TP-relative
            // offset — a link-time constant for a module-local
            // thread-local, or a loader-filled TLS_TPREL64 for an import.
            R_RISCV_TLS_GOT_HI20 if alloc => {
                out.slot(GotEntry::TpOff(s.got_target()), dso, ImportKind::Tls);
            }
            // TLS general-dynamic: a 16-byte tls_index GOT entry
            // (DTPMOD64/DTPREL64) plus a __tls_get_addr call. bald does not
            // relax riscv TLS, so the sequence is kept as emitted.
            R_RISCV_TLS_GD_HI20 if alloc => {
                out.slot(GotEntry::TlsIndex(s.got_target()), dso, ImportKind::Tls);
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
                out.import(dso, ImportKind::AbsRef);
                out.import(dso, ImportKind::Direct);
            }
            // TLS descriptors, as for aarch64. The low parts name the
            // auipc's label and need no slot.
            R_RISCV_TLSDESC_HI20 if alloc => out.tls_descriptor(s),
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
                if !(RV32 && alloc && rtype == R_RISCV_64) => {}
            other => bail!(
                "{}: {} relocation type {} is not supported",
                s.cx.obj.name,
                if RV32 { "riscv32" } else { "riscv64" },
                other
            ),
        }
        Ok(0)
    }
}
