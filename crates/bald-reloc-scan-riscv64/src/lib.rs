//! RISC-V (RV64 and RV32) relocation demand scan.

use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_types::{
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32,
    R_RISCV_ADD64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE, R_RISCV_PCREL_HI20,
    R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX, R_RISCV_RVC_BRANCH,
    R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16,
    R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32,
    R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TLSDESC_ADD_LO12,
    R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_ADD,
    R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, SHF_WRITE,
};
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::{GotEntry, ImportKind};
use bald_reloc_scan::{
    GF_INTERPOSABLE, ScanInputs, ScanResult, absolute_global, absolute_pc_error, pic_error,
    symbol_name, target_is_absolute,
};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};
use std::cell::Cell;

/// RISC-V relocation scan: collect GOT slots and imports, and validate that
/// every relocation type is one bald implements. Mirrors scan_file_aarch64.
/// `RV32` swaps the machine word: R_RISCV_32 is then the pointer that takes
/// a dynamic relocation, and R_RISCV_64 names a field RV32 does not have.
/// `pie` matters only to refuse references no dynamic relocation can fix up.
pub fn scan_file_riscv64<const RV32: bool>(
    context: &ScanInputs<'_>,
    pie: bool,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    if pie || context.common.shared {
        scan_file(
            &mut Riscv::<RV32, true>::new(),
            &context.common,
            file_idx,
            obj,
            placements,
        )
    } else {
        scan_file(
            &mut Riscv::<RV32, false>::new(),
            &context.common,
            file_idx,
            obj,
            placements,
        )
    }
}

/// Non-alloc sections (debug info) resolve to link-time values only; they
/// never create GOT slots or dynamic relocations, but they are validated.
struct Riscv<const RV32: bool, const PIC: bool> {
    // Binding is fixed for this file, independent of relocation kind/addend.
    // Cache only successful allocated checks; debug metadata must not prime it.
    direct_symbol: Cell<u64>,
}

/// The names of the relocations the scan can refuse.
fn rtype_name(rtype: u32) -> String {
    let name = match rtype {
        R_RISCV_64 => "R_RISCV_64",
        R_RISCV_32 => "R_RISCV_32",
        R_RISCV_32_PCREL => "R_RISCV_32_PCREL",
        R_RISCV_BRANCH => "R_RISCV_BRANCH",
        R_RISCV_JAL => "R_RISCV_JAL",
        R_RISCV_RVC_BRANCH => "R_RISCV_RVC_BRANCH",
        R_RISCV_RVC_JUMP => "R_RISCV_RVC_JUMP",
        R_RISCV_HI20 => "R_RISCV_HI20",
        R_RISCV_LO12_I => "R_RISCV_LO12_I",
        R_RISCV_LO12_S => "R_RISCV_LO12_S",
        R_RISCV_PCREL_HI20 => "R_RISCV_PCREL_HI20",
        R_RISCV_TPREL_HI20 => "R_RISCV_TPREL_HI20",
        R_RISCV_TPREL_LO12_I => "R_RISCV_TPREL_LO12_I",
        R_RISCV_TPREL_LO12_S => "R_RISCV_TPREL_LO12_S",
        _ => return format!("R_RISCV_<{rtype}>"),
    };
    name.to_owned()
}

impl<const RV32: bool, const PIC: bool> Riscv<RV32, PIC> {
    const WORD: u32 = if RV32 { R_RISCV_32 } else { R_RISCV_64 };

    fn new() -> Self {
        Self {
            direct_symbol: Cell::new(u64::MAX),
        }
    }
}

impl<const RV32: bool, const PIC: bool> RelocScan for Riscv<RV32, PIC> {
    type Class = u32;
    /// Whether the section is writable: there a word pointing at an import
    /// stays a symbolic dynamic relocation, as in lld and GNU ld.
    type Section<'a> = bool;

    const DEBUG: bool = true;

    #[inline(always)]
    fn section(&self, cx: &FileCx<'_>, shndx: usize, _: &[Rela]) -> Result<bool> {
        Ok(cx.obj.sections[shndx].sh_flags & SHF_WRITE != 0)
    }

    /// These relocations cannot request a GOT entry or dynamic binding. In
    /// particular, RISC-V debug information contains many paired ADD/SUB
    /// relocations. Avoid resolving their symbol and global flags merely to
    /// discard both. Keep the general path when IFUNC discovery still needs
    /// to inspect otherwise inert references. A PC-relative high part
    /// matters only to a PIC image, and a local-exec one only to a library,
    /// which refuses it.
    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        let inert = match rtype {
            // Only CALL/CALL_PLT request a PLT entry. Direct fields create
            // no demands, but their binding still has to survive loading.
            R_RISCV_32_PCREL | R_RISCV_BRANCH | R_RISCV_JAL | R_RISCV_RVC_BRANCH
            | R_RISCV_RVC_JUMP => {
                // Specialize PIC once per file so static scans keep their
                // old loop. Repeated labels reuse an exact successful check.
                if PIC && alloc {
                    let symbol = u64::from(rela.sym());
                    if symbol != self.direct_symbol.get() {
                        check_direct_binding(cx, rela)?;
                        self.direct_symbol.set(symbol);
                    }
                }
                true
            }
            R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_ALIGN | R_RISCV_TPREL_ADD
            | R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S | R_RISCV_ADD8 | R_RISCV_ADD16
            | R_RISCV_ADD32 | R_RISCV_ADD64 | R_RISCV_SUB8 | R_RISCV_SUB16 | R_RISCV_SUB32
            | R_RISCV_SUB64 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8 | R_RISCV_SET16
            | R_RISCV_SET32 | R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => true,
            R_RISCV_PCREL_HI20 => !PIC,
            // Scanned in a dynamic link, where the thread-local may be a
            // shared library's (`Site::local_exec`).
            R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {
                !cx.shared && !cx.common.has_interposable
            }
            _ => false,
        };
        Ok((cx.has_ifuncs || !inert).then_some(rtype))
    }

    #[inline(always)]
    fn absolute(&self, rtype: u32) -> bool {
        rtype == Self::WORD
    }

    #[inline(always)]
    fn scan(
        &mut self,
        rtype: u32,
        s: &Site<'_>,
        writable: &mut bool,
        out: &mut Demands,
    ) -> Result<usize> {
        let (alloc, shared) = (s.alloc, s.shared());
        let dso = s.dso();
        match rtype {
            // A data pointer to an interposable symbol (an import, a
            // preemptible export, or a weak undefined one the loader may
            // still bind): a symbolic dynamic relocation (process-wide
            // pointer equality). In an executable's read-only data no
            // dynamic relocation may write it, so a DSO function there
            // takes a canonical PLT entry.
            kind if kind == Self::WORD && alloc => {
                out.absolute_word(s);
                if !shared && !*writable {
                    out.import_if(dso, ImportKind::Direct);
                }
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
            // lui/addi (and the store form, and a 32-bit word on RV64)
            // hold an absolute address no dynamic relocation can fill: a
            // PIC image refuses anything that moves, and an executable
            // owes an import a canonical PLT for a function or a copy
            // relocation for data, exactly as for aarch64.
            R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_32
                if alloc && rtype != Self::WORD =>
            {
                out.absolute_field(s, PIC, rtype_name)?;
            }
            // auipc reaches its target PC-relatively: a library cannot
            // reach an interposable symbol that way, and a PIC image
            // cannot reach a fixed address. Scanned only in PIC images.
            R_RISCV_PCREL_HI20
                if alloc
                    && (shared && s.interposable().is_some()
                        || target_is_absolute(
                            s.cx.obj,
                            s.cx.common.resolution,
                            s.flags(),
                            s.gidx(),
                            s.si(),
                        )) =>
            {
                return Err(pc_relative_error(*s, shared));
            }
            // Local-exec TLS: the thread pointer offset is fixed only in
            // the executable. Scanned only in a library.
            R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S if shared => {
                return Err(pic_error(
                    rtype_name,
                    s.cx.obj,
                    rtype,
                    s.si(),
                    "cannot be used in a shared library",
                ));
            }
            R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {
                s.local_exec(rtype_name)?;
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

    /// The label differences (ADD/SUB/SET) need nothing; an absolute
    /// personality pointer to an import needs a canonical PLT entry.
    fn eh_frame(&mut self, cx: &FileCx<'_>, shndx: usize, out: &mut Demands) -> Result<()> {
        scan_eh_frame(cx, shndx, out, rtype_name, |rtype| match rtype {
            R_RISCV_64 | R_RISCV_32 => EhField::Absolute,
            R_RISCV_32_PCREL => EhField::PcRelative,
            _ => EhField::Other,
        })
    }
}

/// Direct jumps and relative words have no loader fixup or PLT indirection.
/// Use prepared global flags; ordinary local labels need only SHN_ABS checked.
#[inline(always)]
fn check_direct_binding(cx: &FileCx<'_>, rela: &Rela) -> Result<()> {
    let si = rela.sym() as usize;
    let absolute = if let Some(global) = cx.global(si) {
        let flags = cx.global_flags[global.index()];
        if cx.shared && flags & GF_INTERPOSABLE != 0 {
            return Err(pic_error(
                rtype_name,
                cx.obj,
                rela.rtype(),
                si,
                "cannot bind to a preemptible symbol in a shared library",
            ));
        }
        absolute_global(flags)
    } else {
        cx.obj.symbols.get(si).is_some_and(|symbol| symbol.is_abs())
    };
    if absolute {
        return Err(absolute_pc_error(rtype_name, cx.obj, rela.rtype(), si));
    }
    Ok(())
}

/// A PC-relative reference a PIC image cannot carry out: to a symbol the
/// loader may interpose (from a library), or to a fixed address.
#[cold]
fn pc_relative_error(s: Site<'_>, shared: bool) -> anyhow::Error {
    if shared && s.interposable().is_some() {
        return pic_error(
            rtype_name,
            s.cx.obj,
            s.rtype(),
            s.si(),
            "cannot bind to a preemptible symbol in a shared library",
        );
    }
    bald_error::unsupported(format!(
        "{}: {} cannot refer to absolute symbol `{}` in a position-independent output",
        s.cx.obj.name,
        rtype_name(s.rtype()),
        symbol_name(s.cx.obj, s.si()),
    ))
}
