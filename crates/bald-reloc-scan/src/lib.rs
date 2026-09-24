//! Architecture-specific relocation classification and demand scanning.

use anyhow::{Result, bail};
use bald_elf::{
    Arch, R_386_8, R_386_16, R_386_32, R_386_32PLT, R_386_GOT32, R_386_GOT32X, R_386_GOTOFF,
    R_386_GOTPC, R_386_NONE, R_386_PC8, R_386_PC16, R_386_PC32, R_386_PLT32, R_386_SIZE32,
    R_386_TLS_GD, R_386_TLS_GD_32, R_386_TLS_GD_CALL, R_386_TLS_GD_POP, R_386_TLS_GD_PUSH,
    R_386_TLS_GOTIE, R_386_TLS_IE, R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32,
    R_386_TLS_LDM_CALL, R_386_TLS_LDM_POP, R_386_TLS_LDM_PUSH, R_386_TLS_LDO_32, R_386_TLS_LE,
    R_386_TLS_LE_32, R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC,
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
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32,
    R_RISCV_ADD64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE, R_RISCV_PCREL_HI20,
    R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX, R_RISCV_RVC_BRANCH,
    R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16,
    R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32,
    R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TLSDESC_ADD_LO12,
    R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_ADD,
    R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, R_X86_64_CODE_4_GOTPCRELX,
    R_X86_64_CODE_4_GOTTPOFF, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX,
    SHF_ALLOC, STT_GNU_IFUNC,
};
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolId,
};
use bald_layout_placement::DROPPED;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::GotEntry;
use bald_layout_types::GotTarget;
use bald_layout_types::ImportKind;
use bald_resolve_types::Resolution;

/// Build a `GotTarget` from a resolved global index or a local symbol.
#[inline]
pub fn target_of(gidx: Option<GlobalId>, target: InputSymbolId) -> GotTarget {
    match gidx {
        Some(g) => GotTarget::global(g),
        None => GotTarget::local(target.file, target.sym),
    }
}

/// Per-file demands discovered while streaming allocated relocations.
pub struct ScanResult {
    pub got: Vec<GotEntry>,
    pub ifunc_targets: Vec<GotTarget>,
    pub imports: Vec<(GlobalId, ImportKind)>,
    /// Every absolute data relocation in this file's scanned sections.
    /// Collecting these here lets layout and both emission passes walk this
    /// short list instead of re-streaming every relocation in the link.
    pub absolute_sites: Vec<SectionRelocationId>,
    /// ppc64: a Power10 call (`R_PPC64_REL24_NOTOC`) goes through the PLT.
    /// Such a call enters with no TOC pointer in r2, so the loader must not
    /// bind it to a local entry point (`DT_PPC64_OPT`'s multi-TOC bit).
    pub notoc_plt: bool,
}

/// Link-wide state shared by every per-file relocation scan.
#[derive(Clone, Copy)]
pub struct ScanContext<'a> {
    pub arch: Arch,
    pub inputs: ScanInputs<'a>,
    pub x86: X86ScanOptions,
}

/// Inputs consumed by the non-x86 scanners, grouped around the common subset
/// x86-64 consumes too.
#[derive(Clone, Copy)]
pub struct ScanInputs<'a> {
    pub files: &'a [FileRef<'a>],
    pub common: ScanCommonInputs<'a>,
}

/// Inputs every architecture-specific relocation scanner consumes.
#[derive(Clone, Copy)]
pub struct ScanCommonInputs<'a> {
    pub resolution: &'a Resolution<'a>,
    pub section_flags: &'a [u64],
    pub global_flags: &'a [u8],
    pub shared: bool,
    pub has_ifuncs: bool,
}

/// Policy used only by the x86-64 relocation scanner.
#[derive(Clone, Copy)]
pub struct X86ScanOptions {
    pub has_interposable: bool,
    pub pie: bool,
}

/// Instruction-relaxation decision for GOT-relative relocations.
/// Must be a pure function of the input bytes so the scan pass (deciding GOT
/// slot allocation) and the apply pass agree.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotUse {
    /// `mov sym@GOTPCREL(%rip), %reg` → `lea sym(%rip), %reg`
    RelaxMovToLea,
    /// `call *sym@GOTPCREL(%rip)` → `addr32 call sym`
    RelaxCallToDirect,
    /// Keep a real GOT slot.
    Slot,
}

pub fn classify_gotpcrel(
    rtype: u32,
    sec: &[u8],
    r_offset: u64,
    addend: i64,
    executable: bool,
) -> GotUse {
    // Relaxation requires the standard -4 addend (value points at the end of
    // the 4-byte field, i.e. the next instruction).
    if addend != -4 {
        return GotUse::Slot;
    }
    let off = r_offset as usize;
    if off < 2 || off + 4 > sec.len() {
        return GotUse::Slot;
    }
    match rtype {
        R_X86_64_REX_GOTPCRELX => {
            // REX.W prefix + 8b /r (mov r64, m64) with RIP-relative modrm.
            if off >= 3 {
                let rex = sec[off - 3];
                let opcode = sec[off - 2];
                let modrm = sec[off - 1];
                if (0x48..=0x4f).contains(&rex) && opcode == 0x8b && modrm & 0xc7 == 0x05 {
                    GotUse::RelaxMovToLea
                } else {
                    GotUse::Slot
                }
            } else {
                GotUse::Slot
            }
        }
        // APX: REX2 (d5, payload) + 8b /r with RIP-relative modrm, and the
        // payload's W bit set so `lea` keeps the full 64-bit address.
        R_X86_64_CODE_4_GOTPCRELX => {
            if off >= 4
                && sec[off - 4] == 0xd5
                && sec[off - 3] & 0x08 != 0
                && sec[off - 2] == 0x8b
                && sec[off - 1] & 0xc7 == 0x05
            {
                GotUse::RelaxMovToLea
            } else {
                GotUse::Slot
            }
        }
        R_X86_64_GOTPCRELX => {
            // ff /2 (call m64) with RIP-relative modrm.
            if sec[off - 2] == 0xff && sec[off - 1] == 0x15 {
                GotUse::RelaxCallToDirect
            } else {
                GotUse::Slot
            }
        }
        // Rust's current x86-64 codegen uses legacy GOTPCREL for -fno-plt
        // indirect calls and address loads, even when the final target binds
        // locally. The relocation's opcode is not an assembler promise as it
        // is for GOTPCRELX, so inspect the complete instruction form before
        // applying the same length-preserving rewrites. The caller separately
        // proves the symbol is non-preemptible and has a concrete address.
        R_X86_64_GOTPCREL if executable => {
            if sec[off - 2] == 0xff && sec[off - 1] == 0x15 {
                GotUse::RelaxCallToDirect
            } else if off >= 3 {
                let rex = sec[off - 3];
                let opcode = sec[off - 2];
                let modrm = sec[off - 1];
                if (0x48..=0x4f).contains(&rex) && opcode == 0x8b && modrm & 0xc7 == 0x05 {
                    GotUse::RelaxMovToLea
                } else {
                    GotUse::Slot
                }
            } else {
                GotUse::Slot
            }
        }
        _ => GotUse::Slot,
    }
}

/// The call-instruction form of a TLSLD sequence (determines rewrite length).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LdForm {
    /// `call __tls_get_addr` (e8 rel32)
    Direct,
    /// `call *__tls_get_addr@GOT(%rip)` (ff 15 rel32)
    Indirect,
}

/// Validate a TLSGD code sequence (psABI general-dynamic, small model):
///   66 48 8d 3d xx xx xx xx    data16 lea x@tlsgd(%rip), %rdi
///   66 66 48 e8 xx xx xx xx    data16 data16 rex64 call __tls_get_addr
/// (or 66 48 ff 15 for the indirect-call variant). Both relax to the same
/// 16-byte LE sequence, so only validity matters.
pub fn tlsgd_relaxable(sec: &[u8], r_offset: u64) -> bool {
    let off = r_offset as usize;
    if off < 4 || off + 12 > sec.len() {
        return false;
    }
    if sec[off - 4..off] != [0x66, 0x48, 0x8d, 0x3d] {
        return false;
    }
    let call = &sec[off + 4..off + 8];
    call == [0x66, 0x66, 0x48, 0xe8] || call == [0x66, 0x48, 0xff, 0x15]
}

/// Validate a TLSDESC code sequence (-mtls-dialect=gnu2, small model):
///   REX.W [+REX.R] 8d /r    lea x@tlsdesc(%rip), %reg
///
/// The call convention mandates that the descriptor reach %rax, and the
/// paired R_X86_64_TLSDESC_CALL does sit on `call *(%rax)` (ff 10), but the
/// `lea` may land in any register with a `mov` to %rax after it: GCC emits
/// exactly that under register pressure. Requiring %rax here rejected code
/// GNU ld relaxes happily, turning a valid `-mtls-dialect=gnu2` link into an
/// error. Only the addressing form matters — RIP-relative with a 32-bit
/// displacement — because the rewrite preserves whichever register it finds.
/// With `apx` (R_X86_64_CODE_4_GOTPC32_TLSDESC) the prefix is REX2 — `d5`
/// and a payload with W set — reaching %r16-%r31.
pub fn tlsdesc_relaxable(sec: &[u8], r_offset: u64, apx: bool) -> bool {
    let off = r_offset as usize;
    if off < 3 + usize::from(apx) || off + 4 > sec.len() {
        return false;
    }
    let (rex, opcode, modrm) = (sec[off - 3], sec[off - 2], sec[off - 1]);
    // REX.W, optionally REX.R for %r8-%r15; RIP-relative operand (mod 00,
    // rm 101) is what makes the displacement this relocation's field.
    let prefix = if apx {
        sec[off - 4] == 0xd5 && rex & 0x08 != 0
    } else {
        rex == 0x48 || rex == 0x4c
    };
    prefix && opcode == 0x8d && modrm & 0xc7 == 0x05
}

/// The destination register of a validated legacy TLSDESC `lea`, 0-15.
pub fn tlsdesc_register(sec: &[u8], r_offset: u64) -> u8 {
    let off = r_offset as usize;
    let (rex, modrm) = (sec[off - 3], sec[off - 1]);
    ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07)
}

/// How an executable's initial-exec load of a local thread-local becomes
/// local-exec: the TP offset is a link-time constant, so the GOT slot goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotTpRewrite {
    /// `mov x@gottpoff(%rip), %reg` → `mov $tpoff, %reg`
    MovImm,
    /// `add x@gottpoff(%rip), %reg` → `lea tpoff(%reg), %reg`
    LeaDisp,
    /// `add x@gottpoff(%rip), %rsp|%r12` → `add $tpoff, %reg` (`lea` would
    /// need a SIB byte there)
    AddImm,
}

/// The rewrite GNU ld and lld apply to an R_X86_64_GOTTPOFF (and mold to
/// the APX `mov` form), or None when the instruction is not one of them.
pub fn gottpoff_relaxable(
    rtype: u32,
    sec: &[u8],
    r_offset: u64,
    addend: i64,
) -> Option<GotTpRewrite> {
    let off = r_offset as usize;
    if addend != -4 || off < 3 || off + 4 > sec.len() || sec[off - 1] & 0xc7 != 0x05 {
        return None;
    }
    let (prefix, opcode) = (sec[off - 3], sec[off - 2]);
    if rtype == R_X86_64_CODE_4_GOTTPOFF {
        // REX2 with W, no index/base extensions: only `mov` has a rewrite.
        return (off >= 4 && sec[off - 4] == 0xd5 && prefix & 0xbb == 0x08 && opcode == 0x8b)
            .then_some(GotTpRewrite::MovImm);
    }
    if prefix != 0x48 && prefix != 0x4c {
        return None;
    }
    match opcode {
        0x8b => Some(GotTpRewrite::MovImm),
        0x03 if (sec[off - 1] >> 3) & 7 == 4 => Some(GotTpRewrite::AddImm),
        0x03 => Some(GotTpRewrite::LeaDisp),
        _ => None,
    }
}

/// Rewrite the instruction ahead of a relaxable GOTTPOFF field in `dst` from
/// its input bytes `src`; the caller then stores the TP offset in the field.
/// `apx` marks the REX2 form, which has only the `mov` rewrite.
pub fn rewrite_gottpoff(
    dst: &mut [u8],
    off: usize,
    src: &[u8],
    src_off: usize,
    rewrite: GotTpRewrite,
    apx: bool,
) {
    let (prefix, modrm) = (src[src_off - 3], src[src_off - 1]);
    let reg = (modrm >> 3) & 7;
    dst[off - 3] = if apx {
        rex2_reg_to_rm(prefix)
    } else {
        // REX.R moves to REX.B; `lea` addresses through the register it
        // writes, so it keeps REX.R as well.
        let base = (prefix >> 2) & 1;
        match rewrite {
            GotTpRewrite::LeaDisp => prefix | base,
            _ => 0x48 | base,
        }
    };
    let (opcode, modrm) = match rewrite {
        GotTpRewrite::MovImm => (0xc7, 0xc0 | reg),
        GotTpRewrite::LeaDisp => (0x8d, 0x80 | (reg << 3) | reg),
        GotTpRewrite::AddImm => (0x81, 0xc0 | reg),
    };
    dst[off - 2] = opcode;
    dst[off - 1] = modrm;
}

/// Move a REX2 payload's ModRM.reg extension bits (R4, R3) to the ModRM.rm
/// ones (B4, B3), keeping W: what `lea m, %reg` → `mov $imm, %reg` needs.
pub fn rex2_reg_to_rm(payload: u8) -> u8 {
    (payload & 0x08) | ((payload >> 2) & 0x10) | ((payload >> 2) & 0x01)
}

/// Validate a TLSLD code sequence (psABI local-dynamic):
///   48 8d 3d xx xx xx xx    lea x@tlsld(%rip), %rdi
///   e8 xx xx xx xx          call __tls_get_addr        (Direct)
///   ff 15 xx xx xx xx       call *__tls_get_addr@GOT   (Indirect)
pub fn tlsld_form(sec: &[u8], r_offset: u64) -> Option<LdForm> {
    let off = r_offset as usize;
    if off < 3 || off + 5 > sec.len() || sec[off - 3..off] != [0x48, 0x8d, 0x3d] {
        return None;
    }
    if sec[off + 4] == 0xe8 && off + 9 <= sec.len() {
        Some(LdForm::Direct)
    } else if off + 10 <= sec.len() && sec[off + 4..off + 6] == [0xff, 0x15] {
        Some(LdForm::Indirect)
    } else {
        None
    }
}

/// Resolve a relocation's target to an ifunc canonical-address demand, if
/// its ultimate definition is STT_GNU_IFUNC. `gidx` is the target's global,
/// whose `GF_IFUNC` flag says so without a trip through the defining file's
/// symbol table (a cache miss per relocation in a link with any IFUNC).
#[doc(hidden)]
#[inline(always)]
pub fn ifunc_target(
    obj: &ObjectFile,
    global_flags: &[u8],
    gidx: Option<GlobalId>,
    target: InputSymbolId,
) -> Option<GotTarget> {
    match gidx {
        Some(g) => (global_flags[g.index()] & GF_IFUNC != 0).then(|| GotTarget::global(g)),
        None => (obj.symbols.get(target.sym.index())?.sym_type() == STT_GNU_IFUNC)
            .then(|| GotTarget::local(target.file, target.sym)),
    }
}

/// aarch64 phase-1 scan: a static link needs no GOT/PLT/imports, so this
/// only validates that every relocation is in the implemented static set,
/// rejecting the dynamic/GOT/TLS forms with a clear "not yet" message.
#[doc(hidden)]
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
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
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
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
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

/// i386 relocation scan: what each relocation needs from the link — a GOT
/// slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
/// every type bald's 32-bit target does not carry out.
///
/// The refusal is the point. A relocation type this pass lets through is a
/// relocation the writer has to get right, and an i386 image with a
/// mis-applied GOT reference is a program that runs until it does not.
#[doc(hidden)]
pub fn scan_file_i386(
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
        let alloc = sec_flags[placement.out_sec.output_index()] & SHF_ALLOC != 0;
        let relas = obj.relas_for(shndx)?;
        let mut skip_call = false;
        for (ri, rela) in relas.iter().enumerate() {
            // The `___tls_get_addr` call of a sequence relaxed below is gone.
            if std::mem::take(&mut skip_call) {
                continue;
            }
            let rtype = rela.rtype();
            // An absolute address baked into allocated data: base-relative in
            // a PIC image (R_386_RELATIVE), symbolic when it names an import.
            if alloc && rtype == R_386_32 {
                abs64.push(SectionRelocationId::from_usize_unchecked(shndx, ri));
            }
            let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            let dso = gidx.filter(|&g| gflags[g.index()] & GF_DYNAMIC != 0);
            let interposable = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0);
            // A reference to an STT_GNU_IFUNC symbol resolves to a canonical
            // .iplt stub whose .igot slot the resolver fills.
            if has_ifuncs
                && alloc
                && let Some(t) = ifunc_target(obj, gflags, gidx, target)
            {
                itargets.push(t);
            }
            match rtype {
                R_386_NONE | R_386_GOTPC | R_386_GOTOFF | R_386_SIZE32 | R_386_TLS_LE
                | R_386_TLS_LE_32 | R_386_TLS_LDO_32 => {}
                // A direct absolute or PC-relative reference to an import
                // from an executable: the linker supplies the address out of
                // its own image — a canonical PLT for a function, a copy
                // relocation for data — exactly as it does on x86-64.
                R_386_32 | R_386_16 | R_386_8 | R_386_PC32 | R_386_PC16 | R_386_PC8 => {
                    if let Some(g) = dso.filter(|_| !shared) {
                        imports.push((g, ImportKind::Direct));
                        if rtype == R_386_32 {
                            imports.push((g, ImportKind::AbsRef));
                        }
                    } else if shared
                        && rtype == R_386_32
                        && let Some(g) = interposable
                    {
                        imports.push((g, ImportKind::AbsRef));
                    }
                }
                // A call through the PLT: an import, or an export of this
                // library that the loader may interpose.
                R_386_PLT32 | R_386_32PLT => {
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                R_386_GOT32 | R_386_GOT32X => {
                    keys.push(GotEntry::Addr(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                // Initial-exec: a GOT slot holding the TP-relative offset,
                // filled by the loader for an imported thread-local.
                R_386_TLS_IE | R_386_TLS_IE_32 | R_386_TLS_GOTIE => {
                    keys.push(GotEntry::TpOff(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // General dynamic: a two-word tls_index the loader fills,
                // read by __tls_get_addr.
                // An executable relaxes a local thread-local's sequence (and
                // any LD sequence) to local-exec: no slot, no call.
                R_386_TLS_GD | R_386_TLS_LDM
                    if !shared
                        && (rtype == R_386_TLS_LDM || interposable.is_none())
                        && bald_i386_tls::relaxable(obj.section_bytes(shndx)?, relas, ri)
                            .is_some() =>
                {
                    skip_call = true;
                }
                R_386_TLS_GD | R_386_TLS_GD_32 => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, target)));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // Local dynamic: one tls_index for the module.
                R_386_TLS_LDM | R_386_TLS_LDM_32 => keys.push(GotEntry::TlsLdIndex),
                // The pieces of the GD/LD call sequences that carry no value
                // of their own.
                R_386_TLS_GD_PUSH | R_386_TLS_GD_CALL | R_386_TLS_GD_POP | R_386_TLS_LDM_PUSH
                | R_386_TLS_LDM_CALL | R_386_TLS_LDM_POP => {}
                other => {
                    return Err(bald_error::unsupported(format!(
                        "{}: {} is not implemented for i386",
                        obj.name,
                        bald_elf_i386::rtype_name(other)
                    )));
                }
            }
        }
    }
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
        notoc_plt: false,
    })
}

/// RISC-V relocation scan: collect GOT slots and imports, and validate that
/// every relocation type is one bald implements. Mirrors scan_file_aarch64.
/// `RV32` swaps the machine word: R_RISCV_32 is then the pointer that takes
/// a dynamic relocation, and R_RISCV_64 names a field RV32 does not have.
#[doc(hidden)]
pub fn scan_file_riscv64<const RV32: bool>(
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
        // they never create GOT slots or dynamic relocations.
        let alloc = sec_flags[placement.out_sec.output_index()] & SHF_ALLOC != 0;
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
            // Resolve the global index once and reuse it across the dynamic /
            // interposable / GOT-target classifications, as scan_file_aarch64
            // does (parse validated rela.sym() < symbols.len()).
            let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
            let target = InputSymbolId::new(file_idx, SymbolId::from_usize_unchecked(si));
            let gidx: Option<GlobalId> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx.index()][si - obj.first_global]);
            if has_ifuncs && let Some(t) = ifunc_target(obj, gflags, gidx, target) {
                itargets.push(t);
            }
            let dso = gidx.filter(|&g| gflags[g.index()] & GF_DYNAMIC != 0);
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
                    if let Some(g) = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0) {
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
                    if let Some(g) = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0) {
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
                    let interposable = gidx.filter(|&g| gflags[g.index()] & GF_INTERPOSABLE != 0);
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

/// Per-global flag bits, precomputed once after resolve so the per-
/// relocation scan tests ONE byte in a dense ~100KB array instead of
/// chasing file_globals -> globals[gidx].def -> defining symbol — three
/// dependent loads into megabytes of scattered tables — for every
/// relocation. The bits encode exactly the predicates the scan asks.
pub const GF_INTERPOSABLE: u8 = 1 << 0;
pub const GF_RELAXABLE: u8 = 1 << 1;
pub const GF_BASE_REL: u8 = 1 << 2;
pub const GF_DYNAMIC: u8 = 1 << 3;
pub const GF_IFUNC: u8 = 1 << 4;
