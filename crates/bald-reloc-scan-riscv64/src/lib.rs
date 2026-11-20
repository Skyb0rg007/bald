//! RISC-V (RV64 and RV32) relocation demand scan.

use anyhow::{Result, bail};
use bald_elf_abi::Rela;
use bald_elf_types::{
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32, R_RISCV_ADD64, R_RISCV_ALIGN,
    R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20, R_RISCV_GOT32_PCREL, R_RISCV_HI20, R_RISCV_JAL,
    R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S,
    R_RISCV_PLT32, R_RISCV_RELAX, R_RISCV_RVC_BRANCH, R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6,
    R_RISCV_SET8, R_RISCV_SET16, R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16,
    R_RISCV_SUB32, R_RISCV_SUB64, R_RISCV_TLS_DTPREL32, R_RISCV_TLS_DTPREL64, R_RISCV_TLS_GD_HI20,
    R_RISCV_TLS_GOT_HI20, R_RISCV_TLSDESC_ADD_LO12, R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20,
    R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S,
    SHF_WRITE, STT_GNU_IFUNC,
};
use bald_input_types::{FileId, FileRef, ObjectFile};
use bald_layout_placement::Placement;
use bald_layout_types::ImportKind;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{
    GF_DYNAMIC, GF_INTERPOSABLE, GF_RELAXABLE, GF_UNDEFINED_WEAK, NarrowField, ScanInputs, ScanResult, absolute_global,
    absolute_pc_error, check_narrow_field, pic_error, readonly_word_import,
};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, RelocScan, Site, scan_eh_frame, scan_file};
use bald_resolve_types::Definition;
use std::cell::Cell;

/// c.lui's 6-bit high part; not in bald-elf-types.
const R_RISCV_RVC_LUI: u32 = 46;

/// RISC-V relocation scan: collect GOT slots and imports, and validate that
/// every relocation type is one bald implements. Mirrors scan_file_aarch64.
/// `RV32` swaps the machine word: R_RISCV_32 is then the pointer that takes
/// a dynamic relocation; RV32's R_RISCV_64 is a fixed eight-byte field.
/// `pie` matters only to refuse references no dynamic relocation can fix up.
pub fn scan_file_riscv64<const RV32: bool>(
    context: &ScanInputs<'_>,
    (pie, diagnostics): (bool, Option<&bald_args_diagnostics::Diagnostics>),
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let pic = pie || context.common.shared;
    let imports = !context.common.shared && context.common.has_interposable;
    match (pic, imports) {
        (true, true) => scan::<RV32, true, true>(context, diagnostics, file_idx, obj, placements),
        (true, false) => scan::<RV32, true, false>(context, diagnostics, file_idx, obj, placements),
        (false, true) => scan::<RV32, false, true>(context, diagnostics, file_idx, obj, placements),
        (false, false) => scan::<RV32, false, false>(context, diagnostics, file_idx, obj, placements),
    }
}

fn scan<const RV32: bool, const PIC: bool, const IMPORTS: bool>(
    context: &ScanInputs<'_>,
    diagnostics: Option<&bald_args_diagnostics::Diagnostics>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    scan_file(
        &mut Riscv::<RV32, PIC, IMPORTS>::new(obj.first_global, context, diagnostics),
        &context.common,
        file_idx,
        obj,
        placements,
    )
}

/// Non-alloc sections (debug info) resolve to link-time values only; they
/// never create GOT slots or dynamic relocations, but they are validated.
struct Riscv<'a, const RV32: bool, const PIC: bool, const IMPORTS: bool> {
    /// For a rare refusal's look at a definition's symbol type.
    files: &'a [FileRef<'a>],
    dsos: &'a [bald_dynamic::SharedObject<'a>],
    has_ifuncs: bool,
    diagnostics: Option<&'a bald_args_diagnostics::Diagnostics>,
    // Match r_info's high-half symbol index without chasing ObjectFile or
    // extracting the index again for each ordinary local relocation.
    first_global_info: u64,
    // Binding is fixed for this file, independent of relocation kind/addend.
    // Cache only successful allocated checks; debug metadata must not prime it.
    direct_symbol: Cell<u64>,
    direct_import: Cell<bool>,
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
        R_RISCV_RVC_LUI => "R_RISCV_RVC_LUI",
        R_RISCV_LO12_I => "R_RISCV_LO12_I",
        R_RISCV_LO12_S => "R_RISCV_LO12_S",
        R_RISCV_PCREL_HI20 => "R_RISCV_PCREL_HI20",
        R_RISCV_PCREL_LO12_I => "R_RISCV_PCREL_LO12_I",
        R_RISCV_PCREL_LO12_S => "R_RISCV_PCREL_LO12_S",
        R_RISCV_GOT_HI20 => "R_RISCV_GOT_HI20",
        R_RISCV_TLS_GOT_HI20 => "R_RISCV_TLS_GOT_HI20",
        R_RISCV_TLS_GD_HI20 => "R_RISCV_TLS_GD_HI20",
        R_RISCV_TPREL_HI20 => "R_RISCV_TPREL_HI20",
        R_RISCV_TPREL_LO12_I => "R_RISCV_TPREL_LO12_I",
        R_RISCV_TPREL_LO12_S => "R_RISCV_TPREL_LO12_S",
        R_RISCV_TLS_DTPREL32 => "R_RISCV_TLS_DTPREL32",
        R_RISCV_TLS_DTPREL64 => "R_RISCV_TLS_DTPREL64",
        R_RISCV_ADD8 => "R_RISCV_ADD8",
        R_RISCV_ADD16 => "R_RISCV_ADD16",
        R_RISCV_ADD32 => "R_RISCV_ADD32",
        R_RISCV_ADD64 => "R_RISCV_ADD64",
        R_RISCV_SUB8 => "R_RISCV_SUB8",
        R_RISCV_SUB16 => "R_RISCV_SUB16",
        R_RISCV_SUB32 => "R_RISCV_SUB32",
        R_RISCV_SUB64 => "R_RISCV_SUB64",
        R_RISCV_SET6 => "R_RISCV_SET6",
        R_RISCV_SUB6 => "R_RISCV_SUB6",
        R_RISCV_SET8 => "R_RISCV_SET8",
        R_RISCV_SET16 => "R_RISCV_SET16",
        R_RISCV_SET32 => "R_RISCV_SET32",
        R_RISCV_SET_ULEB128 => "R_RISCV_SET_ULEB128",
        R_RISCV_SUB_ULEB128 => "R_RISCV_SUB_ULEB128",
        _ => return format!("R_RISCV_<{rtype}>"),
    };
    name.to_owned()
}

/// Only malformed or explicitly offset pairs enter this policy path.
#[cold]
#[inline(never)]
fn addend_policy(cx: &FileCx<'_>, rela: &Rela, diagnostics: Option<&bald_args_diagnostics::Diagnostics>) -> Result<()> {
    let rtype = rela.rtype();
    match rtype {
        R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S if cx.common.lld => {
            if let Some(diagnostics) = diagnostics {
                diagnostics.warn(format_args!(
                    "{}: {} relocation at {:#x} has a non-zero addend; the addend is ignored",
                    cx.obj.name,
                    rtype_name(rtype),
                    { rela.r_offset }
                ));
            }
        }
        R_RISCV_GOT_HI20 if !cx.common.lld => {
            bail!("{}: dangerous relocation: {} with non-zero addend at {:#x}", cx.obj.name, rtype_name(rtype), {
                rela.r_offset
            });
        }
        _ => {}
    }
    Ok(())
}

impl<'a, const RV32: bool, const PIC: bool, const IMPORTS: bool> Riscv<'a, RV32, PIC, IMPORTS> {
    const WORD: u32 = if RV32 { R_RISCV_32 } else { R_RISCV_64 };

    fn new(
        first_global: usize,
        context: &ScanInputs<'a>,
        diagnostics: Option<&'a bald_args_diagnostics::Diagnostics>,
    ) -> Self {
        Self {
            files: context.files,
            dsos: context.ifunc_dsos.unwrap_or_default(),
            has_ifuncs: context.common.has_ifuncs || context.ifunc_dsos.is_some(),
            diagnostics,
            first_global_info: (first_global as u64) << 32,
            direct_symbol: Cell::new(u64::MAX),
            direct_import: Cell::new(false),
        }
    }
}

impl<const RV32: bool, const PIC: bool, const IMPORTS: bool> RelocScan for Riscv<'_, RV32, PIC, IMPORTS> {
    type Class = u32;
    /// Whether the section is writable: there a word pointing at an import
    /// stays a symbolic dynamic relocation, as in lld and GNU ld (and in any
    /// section under `-z notext`, `bald_reloc_scan::notext_words`).
    type Section<'a> = bool;

    const DEBUG: bool = true;

    #[inline(always)]
    fn section(&self, cx: &FileCx<'_>, shndx: usize, _: &Relocations<'_>) -> Result<bool> {
        Ok(cx.obj.sections[shndx].sh_flags & SHF_WRITE != 0 || cx.common.notext_words)
    }

    /// These relocations cannot request a GOT entry or dynamic binding. In
    /// particular, RISC-V debug information contains many paired ADD/SUB
    /// relocations. Avoid resolving their symbol and global flags merely to
    /// discard both. Keep the general path when IFUNC discovery still needs
    /// to inspect otherwise inert references. PC-relative fields need
    /// binding checks in a PIC image and demands for executable imports;
    /// local-exec fields matter to libraries and imported thread-locals.
    #[inline(always)]
    fn classify(&self, cx: &FileCx<'_>, rela: &Rela, alloc: bool) -> Result<Option<u32>> {
        let rtype = rela.rtype();
        if rela.r_addend != 0 && matches!(rtype, R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S | R_RISCV_GOT_HI20) {
            addend_policy(cx, rela, self.diagnostics)?;
        }
        let inert = match rtype {
            // Direct executable imports need a PLT or copy address too.
            // A library must still bind these fields within its own image.
            R_RISCV_PCREL_HI20 | R_RISCV_32_PCREL | R_RISCV_BRANCH | R_RISCV_JAL | R_RISCV_RVC_BRANCH
            | R_RISCV_RVC_JUMP => {
                if PIC && !cx.common.lld && matches!(rtype, R_RISCV_JAL | R_RISCV_RVC_JUMP) && alloc {
                    // A jump may use a PLT requested elsewhere, but never creates one.
                    // Its final binding is checked by apply after all calls are known.
                    if PIC
                        && cx.global(rela.sym() as usize).map_or_else(
                            || cx.obj.symbols[rela.sym() as usize].is_abs(),
                            |g| absolute_global(cx.global_flags[g.index()]),
                        )
                    {
                        return Err(absolute_pc_error(rtype_name, cx.obj, rtype, rela.sym() as usize));
                    }
                    return Ok(None);
                }
                // Specialize PIC once per file so static scans keep their
                // old loop. Repeated labels reuse an exact successful check.
                if !PIC && IMPORTS && rela.r_info < self.first_global_info {
                    // A local label in a fixed image cannot create an import
                    // or need the moving-image binding check. Skip the cache.
                    true
                } else if (PIC || IMPORTS) && alloc {
                    let symbol = (u64::from(rela.sym()) << 1) | u64::from(gnu_local_direct(cx, rtype));
                    if symbol != self.direct_symbol.get() {
                        let import = check_direct_binding::<PIC>(cx, rela, self.files)?;
                        self.direct_symbol.set(symbol);
                        self.direct_import.set(import);
                    }
                    !self.direct_import.get()
                } else {
                    true
                }
            }
            R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_ALIGN | R_RISCV_TPREL_ADD | R_RISCV_PCREL_LO12_I
            | R_RISCV_PCREL_LO12_S => true,
            // Label differences name local labels, but one naming a global
            // the loader binds is refused (`label_difference`).
            R_RISCV_ADD8 | R_RISCV_ADD16 | R_RISCV_ADD32 | R_RISCV_ADD64 | R_RISCV_SUB8 | R_RISCV_SUB16
            | R_RISCV_SUB32 | R_RISCV_SUB64 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8 | R_RISCV_SET16
            | R_RISCV_SET32 | R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => {
                !(PIC || IMPORTS) || !alloc || rela.r_info < self.first_global_info
            }
            // GCC's DWARF location of a thread-local (`.dtpreldword`): a
            // link-time offset in this module's block.
            R_RISCV_TLS_DTPREL32 | R_RISCV_TLS_DTPREL64 => !alloc,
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
    fn scan(&mut self, rtype: u32, s: &Site<'_>, writable: &mut bool, out: &mut Demands) -> Result<usize> {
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
                // glibc's loader adds the addend to a preemptible IFUNC's
                // resolver, not to its answer; GNU ld refuses the addend.
                if shared && s.rela.r_addend != 0 && self.has_ifuncs && self.ifunc(s) {
                    return Err(ifunc_error(s, "with a non-zero addend"));
                }
                out.absolute_word(s);
                if !shared && !*writable {
                    out.import_if(dso, readonly_word_import(s.cx.common));
                    if PIC && s.cx.common.lld && dso.is_some() {
                        // LLD binds this read-only word to the canonical address,
                        // with no runtime relocation even in a PIE.
                        let _ = out.absolute.pop();
                    }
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
            R_RISCV_GOT_HI20 | R_RISCV_GOT32_PCREL if alloc => {
                // GNU PIC IFUNC loads use the existing local resolver slot;
                // the retained interposable flag applies to data words only.
                if !PIC
                    || s.cx.common.lld
                    || bald_reloc_scan::ifunc_target(s.cx.obj, s.cx.global_flags, s.gidx(), s.target()).is_none()
                {
                    out.got_address(s);
                }
            }
            // A call to an imported function — or, in a shared library, to
            // a preemptible export of this library — routes through a PLT
            // entry (JUMP_SLOT) so the loader can bind and interpose it; a
            // call to a non-preemptible local target stays direct. Keyed on
            // interposable_gidx so intra-DSO calls to exported functions
            // stay interposable (LD_PRELOAD, operator-new replacement).
            // PLT32 (a 32-bit `f@plt - .` word) and GOT32_PCREL (`s@gotpcrel`)
            // are the data forms of a call and of a GOT load.
            R_RISCV_CALL_PLT | R_RISCV_CALL | R_RISCV_PLT32 if alloc => {
                if s.cx.common.lld {
                    s.not_absolute(rtype_name)?;
                }
                out.call(s);
            }
            // TLS initial-exec: a GOT slot holds the symbol's TP-relative
            // offset — a link-time constant for a module-local
            // thread-local, or a loader-filled TLS_TPREL64 for an import.
            R_RISCV_TLS_GOT_HI20 if alloc => {
                out.tp_offset(s);
            }
            // TLS general-dynamic: a 16-byte tls_index GOT entry
            // (DTPMOD64/DTPREL64) plus a __tls_get_addr call. bald does not
            // relax riscv TLS, so the sequence is kept as emitted.
            R_RISCV_TLS_GD_HI20 if alloc => {
                out.tls_index(s);
            }
            // lui/addi (and the store form, and a 32-bit word on RV64)
            // hold an absolute address no dynamic relocation can fill: a
            // PIC image refuses anything that moves, and an executable
            // owes an import a canonical PLT for a function or a copy
            // relocation for data, exactly as for aarch64.
            R_RISCV_HI20 | R_RISCV_RVC_LUI | R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_32 | R_RISCV_64
                if alloc && rtype != Self::WORD =>
            {
                if PIC && s.gidx().is_some() && !s.moves() {
                    let gnu = match rtype {
                        R_RISCV_HI20 => NarrowField::RefuseAll,
                        R_RISCV_32 => NarrowField::RefuseWeak,
                        _ => NarrowField::Accept,
                    };
                    let site = (s.cx.obj, rtype, s.si());
                    check_narrow_field(rtype_name, site, s.flags(), s.cx.common.lld, gnu)?;
                }
                let deferred = PIC
                    && (rtype == R_RISCV_32 || !s.cx.common.lld && matches!(rtype, R_RISCV_LO12_I | R_RISCV_LO12_S))
                    && s.gidx().is_some_and(|g| {
                        matches!(
                            s.cx.common.resolution.globals[g.index()].def,
                            Definition::LinkerDefined | Definition::Absolute { .. }
                        )
                    });
                if !deferred {
                    let low = !s.cx.common.lld && matches!(rtype, R_RISCV_LO12_I | R_RISCV_LO12_S);
                    out.absolute_field(s, PIC && !low, rtype_name)?;
                }
            }
            R_RISCV_ADD8 | R_RISCV_ADD16 | R_RISCV_ADD32 | R_RISCV_ADD64 | R_RISCV_SUB8 | R_RISCV_SUB16
            | R_RISCV_SUB32 | R_RISCV_SUB64 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8 | R_RISCV_SET16
            | R_RISCV_SET32 | R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128
                if alloc && s.interposable().is_some() || !s.cx.common.lld && s.cx.has_ifuncs =>
            {
                if !s.cx.common.lld
                    && (defined_ifunc(s.cx, s.rela, self.files)
                        || s.si() < s.cx.obj.first_global && s.cx.obj.symbols[s.si()].sym_type() == STT_GNU_IFUNC)
                {
                    return Err(ifunc_error(s, "isn't supported"));
                }
                if !PIC && IMPORTS && !(s.cx.common.lld && matches!(rtype, R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128)) {
                    out.import_if(dso, ImportKind::Direct);
                    out.import_if(dso, ImportKind::AbsRef);
                } else {
                    self.label_difference(s, rtype)?;
                }
            }
            // Register-computed addresses and relative words take an
            // import's address: publish a canonical PLT for a function,
            // or a copy for data. Branches only need a callable PLT entry.
            R_RISCV_PCREL_HI20 | R_RISCV_32_PCREL if alloc && (IMPORTS || self.ifunc(s)) => {
                let target = if gnu_ifunc_direct(s.cx, s.rela, self.files) {
                    // Protected IFUNCs use their local resolver stub, while
                    // absolute data words retain the symbol's loader binding.
                    s.interposable().filter(|_| s.flags() & GF_RELAXABLE == 0)
                } else {
                    dso
                };
                out.import_if(target, ImportKind::PltCall);
                if !gnu_ifunc_direct(s.cx, s.rela, self.files) {
                    out.import_if(target, ImportKind::Direct);
                    out.import_if(target, ImportKind::AbsRef);
                }
            }
            R_RISCV_BRANCH | R_RISCV_JAL | R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP if alloc && IMPORTS => {
                if !s.cx.common.lld && s.cx.common.pic && !shared && dso.is_some() {
                    return Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), "is unresolvable in a PIE"));
                }
                out.call(s)
            }
            // Local-exec TLS: the thread pointer offset is fixed only in
            // the executable. Scanned only in a library.
            R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S if shared => {
                return Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), "cannot be used in a shared library"));
            }
            R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {
                s.local_exec(rtype_name)?;
            }
            // TLS descriptors, as for aarch64. The low parts name the
            // auipc's label and need no slot.
            R_RISCV_TLSDESC_HI20 if alloc => out.tls_descriptor(s),
            R_RISCV_TLS_DTPREL32 | R_RISCV_TLS_DTPREL64 if !alloc => {}
            // GNU ld applies one in allocated data too, as a constant offset
            // in this module's block; lld refuses it.
            R_RISCV_TLS_DTPREL32 | R_RISCV_TLS_DTPREL64 if !s.cx.common.lld => {
                s.module_tls_offset(|| rtype_name(rtype))?;
            }
            R_RISCV_TLSDESC_HI20 | R_RISCV_TLSDESC_LOAD_LO12 | R_RISCV_TLSDESC_ADD_LO12 | R_RISCV_TLSDESC_CALL => {}
            R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_ALIGN | R_RISCV_TPREL_ADD | R_RISCV_32 | R_RISCV_64
            | R_RISCV_32_PCREL | R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_PCREL_HI20
            | R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S | R_RISCV_CALL | R_RISCV_CALL_PLT | R_RISCV_BRANCH
            | R_RISCV_JAL | R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP | R_RISCV_ADD8 | R_RISCV_ADD16 | R_RISCV_ADD32
            | R_RISCV_ADD64 | R_RISCV_SUB8 | R_RISCV_SUB16 | R_RISCV_SUB32 | R_RISCV_SUB64 | R_RISCV_SET6
            | R_RISCV_SUB6 | R_RISCV_SET8 | R_RISCV_SET16 | R_RISCV_SET32 | R_RISCV_SET_ULEB128
            | R_RISCV_SUB_ULEB128 | R_RISCV_RVC_LUI => {}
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

impl<const RV32: bool, const PIC: bool, const IMPORTS: bool> Riscv<'_, RV32, PIC, IMPORTS> {
    /// Whether the site names an IFUNC the loader may preempt.
    #[cold]
    #[inline(never)]
    fn ifunc(&self, s: &Site<'_>) -> bool {
        s.interposable().is_some_and(|id| {
            let global = &s.cx.common.resolution.globals[id.index()];
            match global.def {
                Definition::Section(r) => self.files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_GNU_IFUNC,
                Definition::Dynamic { source, .. } => source
                    .dso()
                    .and_then(|id| self.dsos.get(id.index()))
                    .filter(|dso| dso.has_ifunc_definitions)
                    .and_then(|dso| dso.definition(global.name()))
                    .is_some_and(|symbol| symbol.sym_type == STT_GNU_IFUNC),
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::DiscardedCommon { .. } => false,
            }
        })
    }

    /// A label difference or SET field naming a global the loader binds has
    /// no dynamic form. Both modes refuse an import ("unresolvable") or a
    /// preemptible IFUNC, as GNU ld does (LLD 23 computes either from a
    /// stand-in address); ld.lld refuses a ULEB128 field against any.
    #[cold]
    #[inline(never)]
    fn label_difference(&self, s: &Site<'_>, rtype: u32) -> Result<()> {
        // A shared library's definition, not a weak name nothing defines.
        let import = s.dso().is_some_and(|g| {
            matches!(
                s.cx.common.resolution.globals[g.index()].def,
                Definition::Dynamic { source, .. } if source.dso().is_some()
            )
        });
        let refused = import
            || s.shared() && self.ifunc(s)
            || s.cx.common.lld && matches!(rtype, R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128);
        if !refused {
            Ok(())
        } else if import {
            bail!(
                "{}: unresolvable {} relocation against symbol `{}`, which the loader binds",
                s.cx.obj.name,
                rtype_name(rtype),
                s.symbol_name()
            )
        } else if !s.cx.common.lld {
            Err(ifunc_error(s, "isn't supported"))
        } else {
            Err(pic_error(rtype_name, s.cx.obj, rtype, s.si(), "cannot be used against a preemptible symbol"))
        }
    }
}

#[cold]
fn ifunc_error(s: &Site<'_>, what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{}: relocation {} against STT_GNU_IFUNC symbol `{}` {what}",
        s.cx.obj.name,
        rtype_name(s.rtype()),
        s.symbol_name()
    )
}

/// Direct jumps and relative words have no loader fixup or PLT indirection.
/// Use prepared global flags; ordinary local labels need only SHN_ABS checked.
#[inline(always)]
fn check_direct_binding<const PIC: bool>(cx: &FileCx<'_>, rela: &Rela, files: &[FileRef<'_>]) -> Result<bool> {
    let si = rela.sym() as usize;
    let (absolute, imported) = if let Some(global) = cx.global(si) {
        let flags = cx.global_flags[global.index()];
        if PIC
            && flags & (GF_INTERPOSABLE | GF_RELAXABLE) == GF_INTERPOSABLE
            && (cx.shared || flags & GF_UNDEFINED_WEAK != 0)
            && !(gnu_local_direct(cx, rela.rtype())
                && flags & (GF_DYNAMIC | GF_UNDEFINED_WEAK) == 0
                && !defined_ifunc(cx, rela, files))
            && !gnu_ifunc_direct(cx, rela, files)
        {
            return Err(pic_error(
                rtype_name,
                cx.obj,
                rela.rtype(),
                si,
                if cx.shared {
                    "cannot bind to a preemptible symbol in a shared library"
                } else {
                    "cannot bind directly to a loader-bound weak symbol in a position-independent output"
                },
            ));
        }
        let absolute = PIC
            && (absolute_global(flags)
                || rela.rtype() == R_RISCV_PCREL_HI20
                    && gnu_local_direct(cx, rela.rtype())
                    && flags & (bald_reloc_scan::GF_BASE_REL | GF_DYNAMIC | GF_UNDEFINED_WEAK) == 0
                    && match cx.common.resolution.globals[global.index()].def {
                        Definition::Absolute { .. } => true,
                        Definition::Section(origin) => files[origin.file.index()].symbols[origin.sym.index()].is_abs(),
                        Definition::Common { .. }
                        | Definition::LinkerDefined
                        | Definition::WeakUndef
                        | Definition::DeferredUndef
                        | Definition::Dynamic { .. }
                        | Definition::DiscardedCommon { .. } => false,
                    });
        (absolute, flags & GF_DYNAMIC != 0 || gnu_ifunc_direct(cx, rela, files))
    } else {
        (PIC && cx.obj.symbols.get(si).is_some_and(|symbol| symbol.is_abs()), false)
    };
    if absolute {
        return Err(absolute_pc_error(rtype_name, cx.obj, rela.rtype(), si));
    }
    Ok(imported)
}

/// GNU treats these references to definitions in this library as local.
#[inline(always)]
fn gnu_local_direct(cx: &FileCx<'_>, rtype: u32) -> bool {
    cx.shared && !cx.common.lld && matches!(rtype, R_RISCV_PCREL_HI20 | R_RISCV_BRANCH | R_RISCV_RVC_BRANCH)
}

/// An exported IFUNC's PC-relative address is its dynamically bound PLT.
fn gnu_ifunc_direct(cx: &FileCx<'_>, rela: &Rela, files: &[FileRef<'_>]) -> bool {
    gnu_local_direct(cx, rela.rtype()) && rela.rtype() == R_RISCV_PCREL_HI20 && defined_ifunc(cx, rela, files)
}
fn defined_ifunc(cx: &FileCx<'_>, rela: &Rela, files: &[FileRef<'_>]) -> bool {
    cx.has_ifuncs
        && cx.global(rela.sym() as usize).is_some_and(|id| {
            matches!(cx.common.resolution.globals[id.index()].def, Definition::Section(origin)
            if files[origin.file.index()].symbols[origin.sym.index()].sym_type() == STT_GNU_IFUNC)
        })
}
