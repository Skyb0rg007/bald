//! Relocation classification and the per-file relocation scan: relaxation
//! decisions (GOTPCREL, TLS GD/LD/DESC), preemptibility-aware target
//! predicates, and GOT/IPLT/import demand collection. Shared by the layout
//! and output crates so the counting and apply passes agree exactly.

use anyhow::{Result, bail};
use bald_elf::*;
use bald_input::{FileRef, ObjectFile};
use bald_layout_types::*;
use bald_resolve::{Definition, Resolution};

/// Per-file relocation scan results: GOT slots, IFUNC targets, imports.
/// (GOT demands, ifunc targets, imports, abs64 sites). The last is every
/// absolute-64 data relocation in this file's scanned (placed, allocated)
/// sections as (section index, relocation index) — collected here because
/// the scan already streams every one of those relocations, so the
/// RELATIVE/symbolic counting pass at layout and BOTH dynamic-relocation
/// emission passes at write walk this short list instead of re-streaming
/// every relocation in the link (three full passes on a PIE link).
pub type ScanResult = (
    Vec<GotEntry>,
    Vec<GotTarget>,
    Vec<(u32, ImportKind)>,
    Vec<(u32, u32)>,
);

/// Link-wide state shared by every per-file relocation scan.
#[derive(Clone, Copy)]
pub struct ScanContext<'a> {
    pub arch: Arch,
    pub files: &'a [FileRef],
    pub resolution: &'a Resolution,
    pub section_flags: &'a [u64],
    pub global_flags: &'a [u8],
    pub has_interposable: bool,
    pub pie: bool,
    pub shared: bool,
    pub has_ifuncs: bool,
}

/// Instruction-relaxation decision for GOT-relative relocations.
/// Must be a pure function of the input bytes so the scan pass (deciding GOT
/// slot allocation) and the apply pass agree.
#[derive(Clone, Copy, PartialEq)]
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
#[derive(Clone, Copy, PartialEq)]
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
pub fn tlsdesc_relaxable(sec: &[u8], r_offset: u64) -> bool {
    let off = r_offset as usize;
    if off < 3 || off + 4 > sec.len() {
        return false;
    }
    let (rex, opcode, modrm) = (sec[off - 3], sec[off - 2], sec[off - 1]);
    // REX.W, optionally REX.R for %r8-%r15; RIP-relative operand (mod 00,
    // rm 101) is what makes the displacement this relocation's field.
    (rex == 0x48 || rex == 0x4c) && opcode == 0x8d && modrm & 0xc7 == 0x05
}

/// The destination register of a validated TLSDESC `lea`, 0-15.
pub fn tlsdesc_register(sec: &[u8], r_offset: u64) -> u8 {
    let off = r_offset as usize;
    let (rex, modrm) = (sec[off - 3], sec[off - 1]);
    ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07)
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
/// its ultimate definition is STT_GNU_IFUNC.
fn ifunc_target(
    file_idx: u32,
    obj: &ObjectFile,
    files: &[FileRef],
    resolution: &Resolution,
    sym_idx: u32,
) -> Option<GotTarget> {
    let i = sym_idx as usize;
    let sym = obj.symbols.get(i)?;
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        if let bald_resolve::Definition::Section(r) = resolution.globals[gidx as usize].def {
            let def = &files[r.file as usize].symbols[r.sym as usize];
            if def.sym_type() == STT_GNU_IFUNC {
                return Some(GotTarget::Global(gidx));
            }
        }
        None
    } else if sym.sym_type() == STT_GNU_IFUNC {
        Some(GotTarget::Local(file_idx, sym_idx))
    } else {
        None
    }
}

/// aarch64 phase-1 scan: a static link needs no GOT/PLT/imports, so this
/// only validates that every relocation is in the implemented static set,
/// rejecting the dynamic/GOT/TLS forms with a clear "not yet" message.
fn scan_file_aarch64(
    context: &ScanContext<'_>,
    file_idx: u32,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanContext {
        files,
        resolution,
        section_flags: sec_flags,
        global_flags: gflags,
        shared,
        has_ifuncs,
        ..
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
        if sec_flags[placement.out_sec as usize] & SHF_ALLOC == 0 {
            continue;
        }
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            if rela.rtype() == R_AARCH64_ABS64 {
                abs64.push((shndx as u32, ri as u32));
            }
            // Resolve this relocation's global index once — parse validated
            // rela.sym() < symbols.len() for alloc-target relocations — then
            // reuse it across the dynamic / interposable / GOT-target
            // classifications below, instead of each wrapper recomputing it.
            // Mirrors the fused x86 scan.
            let si = rela.sym() as usize;
            let gidx: Option<u32> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx as usize][si - obj.first_global]);
            // A reference to an STT_GNU_IFUNC symbol resolves to a canonical
            // .iplt stub whose .igot slot the resolver fills (IRELATIVE).
            if has_ifuncs
                && let Some(t) = ifunc_target(file_idx, obj, files, resolution, rela.sym())
            {
                itargets.push(t);
            }
            // A reference to a symbol defined in a shared object becomes an
            // import: a call routes through the PLT (JUMP_SLOT), a GOT load
            // through a GLOB_DAT slot.
            let dso = gidx.filter(|&g| gflags[g as usize] & GF_DYNAMIC != 0);
            match rela.rtype() {
                // ABS64 against a DSO import: a symbolic dynamic relocation
                // (loader binds it; process-wide pointer equality).
                R_AARCH64_ABS64 if dso.is_some() => {
                    imports.push((dso.unwrap(), ImportKind::AbsRef));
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
                    if !shared && dso.is_some() =>
                {
                    imports.push((dso.unwrap(), ImportKind::AbsRef));
                    imports.push((dso.unwrap(), ImportKind::Direct));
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
                    keys.push(GotEntry::TpOff(target_of(gidx, file_idx, rela.sym())));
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
                    let interposable = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0);
                    if shared {
                        keys.push(GotEntry::TlsDesc(target_of(gidx, file_idx, rela.sym())));
                    } else if interposable.is_some() {
                        keys.push(GotEntry::TpOff(target_of(gidx, file_idx, rela.sym())));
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
                    if let Some(g) = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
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
                    keys.push(GotEntry::Addr(target_of(gidx, file_idx, rela.sym())));
                    if let Some(g) = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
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
    Ok((keys, itargets, imports, abs64))
}

/// riscv64 relocation scan: collect GOT slots and imports, and validate that
/// every relocation type is one bald implements. Mirrors scan_file_aarch64.
/// i386 relocation scan: what each relocation needs from the link — a GOT
/// slot, a PLT entry, a dynamic relocation — and a refusal, by name, for
/// every type bald's 32-bit target does not carry out.
///
/// The refusal is the point. A relocation type this pass lets through is a
/// relocation the writer has to get right, and an i386 image with a
/// mis-applied GOT reference is a program that runs until it does not.
fn scan_file_i386(
    context: &ScanContext<'_>,
    file_idx: u32,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanContext {
        files,
        resolution,
        section_flags: sec_flags,
        global_flags: gflags,
        shared,
        has_ifuncs,
        ..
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
        let alloc = sec_flags[placement.out_sec as usize] & SHF_ALLOC != 0;
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            let rtype = rela.rtype();
            // An absolute address baked into allocated data: base-relative in
            // a PIC image (R_386_RELATIVE), symbolic when it names an import.
            if alloc && rtype == R_386_32 {
                abs64.push((shndx as u32, ri as u32));
            }
            let si = rela.sym() as usize;
            let gidx: Option<u32> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx as usize][si - obj.first_global]);
            let dso = gidx.filter(|&g| gflags[g as usize] & GF_DYNAMIC != 0);
            let interposable = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0);
            // A reference to an STT_GNU_IFUNC symbol resolves to a canonical
            // .iplt stub whose .igot slot the resolver fills.
            if has_ifuncs
                && alloc
                && let Some(t) = ifunc_target(file_idx, obj, files, resolution, rela.sym())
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
                    keys.push(GotEntry::Addr(target_of(gidx, file_idx, rela.sym())));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Got));
                    }
                }
                // Initial-exec: a GOT slot holding the TP-relative offset,
                // filled by the loader for an imported thread-local.
                R_386_TLS_IE | R_386_TLS_IE_32 | R_386_TLS_GOTIE => {
                    keys.push(GotEntry::TpOff(target_of(gidx, file_idx, rela.sym())));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // General dynamic: a two-word tls_index the loader fills,
                // read by __tls_get_addr.
                R_386_TLS_GD | R_386_TLS_GD_32 => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, file_idx, rela.sym())));
                    if let Some(g) = interposable {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // Local dynamic: one tls_index for the module.
                R_386_TLS_LDM | R_386_TLS_LDM_32 => keys.push(GotEntry::TlsLdIndex),
                // The pieces of the GD/LD call sequences that carry no value
                // of their own.
                R_386_TLS_GD_PUSH | R_386_TLS_GD_CALL | R_386_TLS_GD_POP
                | R_386_TLS_LDM_PUSH | R_386_TLS_LDM_CALL | R_386_TLS_LDM_POP => {}
                other => bail!(
                    "{}: {} is not implemented for i386",
                    obj.name,
                    bald_elf::rtype_name_i386(other)
                ),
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
    Ok((keys, itargets, imports, abs64))
}

fn scan_file_riscv64(
    context: &ScanContext<'_>,
    file_idx: u32,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanContext {
        files,
        resolution,
        section_flags: sec_flags,
        global_flags: gflags,
        shared,
        has_ifuncs,
        ..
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
        let alloc = sec_flags[placement.out_sec as usize] & SHF_ALLOC != 0;
        for (ri, rela) in obj.relas_for(shndx)?.iter().enumerate() {
            if alloc && rela.rtype() == R_RISCV_64 {
                abs64.push((shndx as u32, ri as u32));
            }
            // Resolve the global index once and reuse it across the dynamic /
            // interposable / GOT-target classifications, as scan_file_aarch64
            // does (parse validated rela.sym() < symbols.len()).
            let si = rela.sym() as usize;
            let gidx: Option<u32> = (si >= obj.first_global && si < obj.symbols.len())
                .then(|| resolution.file_globals[file_idx as usize][si - obj.first_global]);
            if has_ifuncs
                && let Some(t) = ifunc_target(file_idx, obj, files, resolution, rela.sym())
            {
                itargets.push(t);
            }
            let dso = gidx.filter(|&g| gflags[g as usize] & GF_DYNAMIC != 0);
            match rela.rtype() {
                // A 64-bit data pointer to a DSO import: a symbolic dynamic
                // relocation (loader binds it; process-wide pointer equality).
                R_RISCV_64 if alloc && dso.is_some() => {
                    imports.push((dso.unwrap(), ImportKind::AbsRef));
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
                    keys.push(GotEntry::Addr(target_of(gidx, file_idx, rela.sym())));
                    if let Some(g) = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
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
                    if let Some(g) = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
                        imports.push((g, ImportKind::PltCall));
                    }
                }
                // TLS initial-exec: a GOT slot holds the symbol's TP-relative
                // offset — a link-time constant for a module-local
                // thread-local, or a loader-filled TLS_TPREL64 for an import.
                R_RISCV_TLS_GOT_HI20 if alloc => {
                    keys.push(GotEntry::TpOff(target_of(gidx, file_idx, rela.sym())));
                    if let Some(g) = dso {
                        imports.push((g, ImportKind::Tls));
                    }
                }
                // TLS general-dynamic: a 16-byte tls_index GOT entry
                // (DTPMOD64/DTPREL64) plus a __tls_get_addr call. bald does not
                // relax riscv TLS, so the sequence is kept as emitted.
                R_RISCV_TLS_GD_HI20 if alloc => {
                    keys.push(GotEntry::TlsIndex(target_of(gidx, file_idx, rela.sym())));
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
                    if alloc && !shared && dso.is_some() =>
                {
                    imports.push((dso.unwrap(), ImportKind::AbsRef));
                    imports.push((dso.unwrap(), ImportKind::Direct));
                }
                R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_ALIGN | R_RISCV_TPREL_ADD | R_RISCV_32
                | R_RISCV_64 | R_RISCV_32_PCREL | R_RISCV_HI20 | R_RISCV_LO12_I
                | R_RISCV_LO12_S | R_RISCV_PCREL_HI20 | R_RISCV_PCREL_LO12_I
                | R_RISCV_PCREL_LO12_S | R_RISCV_CALL | R_RISCV_CALL_PLT | R_RISCV_BRANCH
                | R_RISCV_JAL | R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP | R_RISCV_ADD8
                | R_RISCV_ADD16 | R_RISCV_ADD32 | R_RISCV_ADD64 | R_RISCV_SUB8 | R_RISCV_SUB16
                | R_RISCV_SUB32 | R_RISCV_SUB64 | R_RISCV_SET6 | R_RISCV_SUB6 | R_RISCV_SET8
                | R_RISCV_SET16 | R_RISCV_SET32 | R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128
                | R_RISCV_TPREL_HI20 | R_RISCV_TPREL_LO12_I | R_RISCV_TPREL_LO12_S => {}
                other => bail!(
                    "{}: riscv64 relocation type {} is not yet supported \
                     (TLS-dynamic forms arrive in a later phase)",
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
    Ok((keys, itargets, imports, abs64))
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

/// Build the per-global flag array. Each bit must agree exactly with the
/// chain-walking predicate it replaces (`is_interposable`,
/// `gotpcrel_relaxable_global`, `base_relative_global` with no DynInfo,
/// a Definition::Dynamic match, and the ifunc-definition probe).
pub fn build_global_flags(
    files: &[FileRef],
    resolution: &Resolution,
    preemptible: &GlobalSet,
    // Is there a runtime loader that could still bind an undefined symbol?
    // True for a shared library and for an executable linked against one;
    // false for a static link and a static PIE, which relocate themselves
    // and have nobody to ask.
    loader_present: bool,
) -> Vec<u8> {
    use rayon::prelude::*;
    resolution
        .globals
        .par_iter()
        .enumerate()
        .map(|(g, glob)| {
            let preempt = preemptible.contains(&(g as u32));
            let mut f = 0u8;
            match glob.def {
                Definition::Dynamic { .. } => f |= GF_DYNAMIC,
                Definition::Section(r) => {
                    let s = &files[r.file as usize].symbols[r.sym as usize];
                    if !s.is_abs() {
                        f |= GF_BASE_REL;
                    }
                    if s.sym_type() == STT_GNU_IFUNC {
                        f |= GF_IFUNC;
                    }
                    if !preempt {
                        f |= GF_RELAXABLE;
                    }
                }
                Definition::Common { .. } | Definition::LinkerDefined => {
                    f |= GF_BASE_REL;
                    if !preempt {
                        f |= GF_RELAXABLE;
                    }
                }
                // A weak undefined symbol is not nothing: with a loader in
                // the picture some other object may define it, which is how
                // `__gmon_start__` and the `_ITM_*` hooks work. Resolving it
                // to zero at link time and dropping it from .dynsym made
                // those hooks permanently unbindable — a preloaded definition
                // was ignored where GNU ld's output called it.
                // Hidden/protected/internal weak undefineds are locally bound
                // to zero. Only a default-visible weak name can be supplied
                // by the process-wide dynamic scope.
                Definition::WeakUndef if loader_present && glob.visibility() == 0 => {
                    f |= GF_INTERPOSABLE
                }
                Definition::Absolute(_) | Definition::WeakUndef | Definition::DeferredUndef => {}
            }
            if f & GF_DYNAMIC != 0 || preempt {
                f |= GF_INTERPOSABLE;
            }
            f
        })
        .collect()
}

/// Per-file relocation scan: validate relocation types, validate TLS
/// sequences we will relax, and collect GOT and IPLT needs.
/// Does this global's resolved value slide with the image base? Decides
/// R_X86_64_RELATIVE emission in PIE — must give identical answers in the
/// scan (counting) and apply (emitting) passes.
pub fn base_relative_global(
    files: &[FileRef],
    resolution: &Resolution,
    dyn_info: Option<&DynInfo>,
    gidx: u32,
) -> bool {
    // A preemptible export's address is chosen by the loader (it may be
    // interposed): a symbolic dynamic relocation binds it, never RELATIVE.
    if dyn_info.is_some_and(|d| d.preemptible.contains(&gidx)) {
        return false;
    }
    match resolution.globals[gidx as usize].def {
        Definition::Section(r) => !files[r.file as usize].symbols[r.sym as usize].is_abs(),
        Definition::Common { .. } | Definition::LinkerDefined => true,
        // An absolute --defsym value is fixed, like SHN_ABS: not base-relative.
        Definition::Absolute(_) => false,
        Definition::WeakUndef | Definition::DeferredUndef => false,
        // Canonical PLT and COPY addresses are image-relative; GLOB_DAT
        // slots are loader-filled instead. In a shared library an import is
        // never baked in as a canonical address — a 64-bit reference becomes a
        // symbolic dynamic relocation so pointer equality holds process-wide.
        Definition::Dynamic { .. } => dyn_info.is_some_and(|d| {
            !d.shared && (d.plt_map.contains_key(&gidx) || d.copies.iter().any(|(g, _)| *g == gidx))
        }),
    }
}

/// Same question for an arbitrary relocation target symbol.
pub fn base_relative_target(
    files: &[FileRef],
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    dyn_info: Option<&DynInfo>,
    sym_idx: u32,
) -> bool {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        base_relative_global(files, resolution, dyn_info, gidx)
    } else {
        let sym = &obj.symbols[i];
        !sym.is_undef() && !sym.is_abs()
    }
}

/// `base_relative_target` using the final dense global flags produced after
/// dynamic layout settled canonical PLT/COPY and preemption decisions.
#[inline]
pub fn base_relative_target_cached(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    global_flags: &[u8],
    sym_idx: u32,
) -> bool {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        global_flags[gidx as usize] & GF_BASE_REL != 0
    } else {
        let sym = &obj.symbols[i];
        !sym.is_undef() && !sym.is_abs()
    }
}

/// May a GOTPCREL reference to this symbol be relaxed to `lea`/direct? Only
/// when the target has a concrete link-time address. Undefined-weak symbols
/// (value 0, guarded by `test;je` in the caller) must keep the GOT slot: a
/// relaxed `lea` would compute base+0 in a PIE, not 0, defeating the guard.
/// Imports and preemptible exports keep the slot too (loader-filled).
/// Shared by scan and apply.
/// Core of `interposable_gidx` once the global index is known: does a reference
/// to this global bind through the loader — its definition lives in a DSO, or
/// it is a preemptible export of this shared library? Sharing this with the
/// wrapper lets the scan pass resolve `gidx` once per relocation and reuse it.
#[inline]
pub fn is_interposable(resolution: &Resolution, preemptible: &GlobalSet, gidx: u32) -> bool {
    matches!(
        resolution.globals[gidx as usize].def,
        bald_resolve::Definition::Dynamic { .. }
    ) || preemptible.contains(&gidx)
}

/// Core of `gotpcrel_relaxable` for a global whose index is already known.
#[inline]
pub fn gotpcrel_relaxable_global(
    resolution: &Resolution,
    preemptible: Option<&GlobalSet>,
    gidx: u32,
) -> bool {
    if preemptible.is_some_and(|p| p.contains(&gidx)) {
        return false;
    }
    matches!(
        resolution.globals[gidx as usize].def,
        Definition::Section(_) | Definition::Common { .. } | Definition::LinkerDefined
    )
}

pub fn gotpcrel_relaxable(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    preemptible: Option<&GlobalSet>,
    sym_idx: u32,
) -> bool {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        gotpcrel_relaxable_global(resolution, preemptible, gidx)
    } else {
        !obj.symbols[i].is_undef()
    }
}

/// If the relocation target resolves to a DSO definition, its global index.
pub fn dynamic_gidx(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    sym_idx: u32,
) -> Option<u32> {
    let i = sym_idx as usize;
    if i < obj.first_global || i >= obj.symbols.len() {
        return None;
    }
    let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
    matches!(
        resolution.globals[gidx as usize].def,
        bald_resolve::Definition::Dynamic { .. }
    )
    .then_some(gidx)
}

/// Like `dynamic_gidx`, but also matches preemptible exports: symbols whose
/// references must stay loader-mediated (PLT / GLOB_DAT / symbolic reloc)
/// whether the definition lives in a DSO or in this shared library itself.
pub fn interposable_gidx(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    preemptible: &GlobalSet,
    sym_idx: u32,
) -> Option<u32> {
    let i = sym_idx as usize;
    if i < obj.first_global || i >= obj.symbols.len() {
        return None;
    }
    let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
    is_interposable(resolution, preemptible, gidx).then_some(gidx)
}

#[allow(clippy::too_many_arguments)]
// Per-type class byte, so the x86-64 scan settles most relocations with
// one table load: the overwhelming majority of relocations (PC32, PLT32,
// plain 64 outside the abs64/pie cases...) contribute nothing to the
// scan on a link with no interposable symbols, yet each was paying the
// gidx derivation and full match dispatch. RC_KNOWN doubles as the
// validation set — it lists EXACTLY the types the match accepts, so the
// unsupported-type error is unchanged in both trigger and text.
const RC_KNOWN: u8 = 1 << 0;
const RC_ABS64: u8 = 1 << 1;
const RC_PIE_ABS: u8 = 1 << 2;
/// Types with a real match arm (GOT/TLS forms; TPOFF in shared).
const RC_FULL: u8 = 1 << 3;
// High nibble: what an INTERPOSABLE target means for a fast-path type —
// the import-kind arms of the scan's match, baked per (type, shared).
const RK_SHIFT: u8 = 4;
const RK_NONE: u8 = 0;
const RK_DIRECT: u8 = 1;
const RK_ABSREF: u8 = 2;
const RK_PLTCALL: u8 = 3;
/// Imported-TLS access form that the match rejects outright.
const RK_TLSERR: u8 = 4;
/// DTPOFF in a shared library: fine unless the definition is a DSO's.
const RK_DTPOFF_SH: u8 = 5;
/// Direct reference that also takes the symbol's address (an absolute form in
/// an executable): it needs everything Direct does, plus the canonical PLT
/// that makes this executable's stub the symbol's process-wide address.
const RK_ABSDIRECT: u8 = 6;

const fn build_rclass(pie: bool, shared: bool) -> [u8; 256] {
    let mut rclass = [0u8; 256];
    macro_rules! set {
        ($t:expr, $bits:expr, $kind:expr) => {
            rclass[$t as usize] = $bits | RC_KNOWN | ($kind << RK_SHIFT);
        };
    }
    // Fast-path types, with their interposable import kind (the match's
    // default arm is Direct; NONE/GOTOFF64 push nothing).
    set!(R_X86_64_NONE, 0, RK_NONE);
    set!(
        R_X86_64_64,
        RC_ABS64,
        if shared { RK_ABSREF } else { RK_ABSDIRECT }
    );
    set!(R_X86_64_PC32, 0, RK_DIRECT);
    set!(
        R_X86_64_PLT32,
        0,
        if shared { RK_PLTCALL } else { RK_DIRECT }
    );
    set!(R_X86_64_PC64, 0, RK_DIRECT);
    set!(R_X86_64_PC16, 0, RK_DIRECT);
    set!(R_X86_64_PC8, 0, RK_DIRECT);
    set!(R_X86_64_GOTPC32, 0, RK_DIRECT);
    set!(R_X86_64_GOTPC64, 0, RK_DIRECT);
    set!(R_X86_64_GOTOFF64, 0, RK_NONE);
    set!(
        R_X86_64_PLTOFF64,
        0,
        if shared { RK_PLTCALL } else { RK_DIRECT }
    );
    let pie_abs = if pie { RC_PIE_ABS } else { 0 };
    let abs_direct = if shared { RK_DIRECT } else { RK_ABSDIRECT };
    set!(R_X86_64_32, pie_abs, abs_direct);
    set!(R_X86_64_32S, pie_abs, abs_direct);
    set!(R_X86_64_16, pie_abs, RK_DIRECT);
    set!(R_X86_64_8, pie_abs, RK_DIRECT);
    set!(
        R_X86_64_DTPOFF32,
        0,
        if shared { RK_DTPOFF_SH } else { RK_TLSERR }
    );
    set!(
        R_X86_64_DTPOFF64,
        0,
        if shared { RK_DTPOFF_SH } else { RK_TLSERR }
    );
    // Local-exec TLS: a bail arm in a shared library (full path); against
    // an imported thread-local it is the imported-TLS error.
    set!(
        R_X86_64_TPOFF32,
        if shared { RC_FULL } else { 0 },
        RK_TLSERR
    );
    set!(
        R_X86_64_TPOFF64,
        if shared { RC_FULL } else { 0 },
        RK_TLSERR
    );
    // Full-path types (GOT/TLS arms; kind nibble unused there).
    let full = [
        R_X86_64_GOT64,
        R_X86_64_GOTPCREL,
        R_X86_64_GOTPCRELX,
        R_X86_64_REX_GOTPCRELX,
        R_X86_64_GOTTPOFF,
        R_X86_64_TLSGD,
        R_X86_64_TLSLD,
        R_X86_64_GOTPC32_TLSDESC,
        R_X86_64_TLSDESC_CALL,
    ];
    let mut i = 0;
    while i < full.len() {
        set!(full[i], RC_FULL, RK_NONE);
        i += 1;
    }
    rclass
}

/// All four (pie, shared) class tables, baked at compile time.
static RCLASS: [[[u8; 256]; 2]; 2] = [
    [build_rclass(false, false), build_rclass(false, true)],
    [build_rclass(true, false), build_rclass(true, true)],
];

/// Resolve a symbol-table index through a file's already-hoisted global map.
/// The map itself supplies the upper bound, so malformed non-allocated input
/// remains safe without reloading `obj.symbols.len()` on the hot path.
#[inline(always)]
fn mapped_global(file_globals: &[u32], first_global: usize, sym_idx: usize) -> Option<u32> {
    if sym_idx < first_global {
        None
    } else {
        file_globals.get(sym_idx - first_global).copied()
    }
}

/// `NOCROSSREFS(.a .b)`: none of these output sections may reference
/// another; `NOCROSSREFS_TO(.to .from...)`: none of the `from` sections may
/// reference `.to`. An overlay is the reason the command exists — only one
/// member is resident, so a call into another lands on whatever is loaded
/// there instead. The check is a walk over the relocations of the sections
/// named, and runs only for a link whose script asked for it.
pub fn check_no_cross_refs(
    files: &[FileRef],
    resolution: &Resolution,
    placements: &[&'static mut [Placement]],
    outsec_name: &dyn Fn(u32) -> &'static [u8],
    groups: &[(bool, Vec<Vec<u8>>)],
) -> Result<()> {
    for (to_only, sections) in groups {
        // Output section indices in this group, by their position in it.
        let member = |osec: u32| -> Option<usize> {
            let name = outsec_name(osec);
            sections.iter().position(|s| s.as_slice() == name)
        };
        for (fi, obj) in files.iter().enumerate() {
            let file_globals = &resolution.file_globals[fi];
            for (shndx, placement) in placements[fi].iter().enumerate() {
                if placement.out_sec >= MERGE_SEC {
                    continue;
                }
                let Some(from) = member(placement.out_sec) else {
                    continue;
                };
                // Under NOCROSSREFS_TO only the sections after the first may
                // not reference it, and only it.
                if *to_only && from == 0 {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = rela.sym() as usize;
                    // Where the target lives: a global's definition, or the
                    // local symbol's own section.
                    let target = match mapped_global(file_globals, obj.first_global, si) {
                        Some(g) => match resolution.globals[g as usize].def {
                            Definition::Section(r) => files[r.file as usize]
                                .sym_real_shndx(r.sym as usize)
                                .and_then(|s| placements[r.file as usize].get(s as usize)),
                            _ => None,
                        },
                        None => obj
                            .sym_real_shndx(si)
                            .and_then(|s| placements[fi].get(s as usize)),
                    };
                    let Some(target) = target.filter(|p| p.out_sec < MERGE_SEC) else {
                        continue;
                    };
                    let Some(to) = member(target.out_sec) else {
                        continue;
                    };
                    if to == from || (*to_only && to != 0) {
                        continue;
                    }
                    let sym = obj
                        .symbols
                        .get(si)
                        .map(|s| String::from_utf8_lossy(obj.sym_name(s)).into_owned())
                        .unwrap_or_default();
                    bail!(
                        "{}: NOCROSSREFS: `{}` in section {} references `{sym}` in section {}",
                        obj.name,
                        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx])),
                        String::from_utf8_lossy(outsec_name(placement.out_sec)),
                        String::from_utf8_lossy(outsec_name(target.out_sec)),
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn scan_file(
    context: &ScanContext<'_>,
    file_idx: u32,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    let ScanContext {
        arch,
        resolution,
        section_flags: sec_flags,
        global_flags: gflags,
        has_interposable,
        pie,
        shared,
        has_ifuncs,
        ..
    } = *context;
    if arch == Arch::Aarch64 {
        return scan_file_aarch64(context, file_idx, obj, placements);
    }
    if arch == Arch::X86 {
        return scan_file_i386(context, file_idx, obj, placements);
    }
    if arch == Arch::Riscv64 {
        return scan_file_riscv64(context, file_idx, obj, placements);
    }
    // Per-type class byte (see build_rclass): the loop below settles most
    // relocations with one table load. The table depends only on
    // (pie, shared), so all four variants are built at COMPILE TIME —
    // every scan_file call was rebuilding the 256-entry table at runtime.
    let rclass: &[u8; 256] = &RCLASS[pie as usize][shared as usize];
    let file_globals = &resolution.file_globals[file_idx as usize];
    let mut keys = Vec::new();
    let mut itargets = Vec::new();
    let mut imports = Vec::new();
    let mut abs64 = Vec::new();
    // A file usually references only a handful of imports but may reference
    // each one from hundreds of call sites. Suppress the common repeats
    // before growing `imports` and before its exact HashSet dedup below. A
    // collision merely lets a duplicate through, so first-occurrence order
    // and correctness remain owned by the exact final pass.
    let mut import_filter = [u64::MAX; 128];
    let mut push_import = |g: u32, kind: ImportKind| {
        let key = ((g as u64) << 3) | kind as u64;
        let slot = (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 57) as usize;
        if import_filter[slot] != key {
            import_filter[slot] = key;
            imports.push((g, kind));
        }
    };
    for (shndx, placement) in placements.iter().enumerate() {
        // SHF_MERGE sections carry no relocations of their own.
        if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
            continue;
        }
        // .eh_frame content is copied and relocated by the fragment writer, not
        // the generic relocation loop — but its relocations can still create
        // imports. A no-PIC CIE references the personality routine with a
        // *direct* absolute relocation (e.g. R_X86_64_32 against
        // `__gxx_personality_v0`), and that is often the only reference to it in
        // the entire link. If we skipped it wholesale the personality would
        // never be imported, never get a canonical PLT, and the field would be
        // written as 0 — leaving the runtime unwinder with a null personality
        // so it runs no landing pad and every `catch` is missed. Scan for such
        // imports here; the fragment writer still does the actual byte writes.
        if placement.out_sec == EH_FRAME_SEC {
            for rela in obj.relas_for(shndx)? {
                let si = rela.sym() as usize;
                let Some(gidx) = mapped_global(file_globals, obj.first_global, si)
                    .filter(|&g| gflags[g as usize] & GF_DYNAMIC != 0)
                else {
                    continue;
                };
                match rela.rtype() {
                    R_X86_64_64 if shared => push_import(gidx, ImportKind::AbsRef),
                    // An absolutely-encoded personality routine is the
                    // unwinder reading this symbol's address out of data, so
                    // it needs the canonical PLT the comment above describes.
                    R_X86_64_64 | R_X86_64_32 | R_X86_64_32S => {
                        push_import(gidx, ImportKind::AbsRef);
                        push_import(gidx, ImportKind::Direct);
                    }
                    R_X86_64_PC32 => push_import(gidx, ImportKind::Direct),
                    _ => {}
                }
            }
            continue;
        }
        // Non-alloc sections (debug info) never enter the loadable image, so
        // their relocations cannot create GOT slots, imports, dynamic
        // relocations, or position-independence diagnostics. Do not stream
        // them here merely to validate their type: apply_relocations is the
        // authoritative validator and necessarily visits each copied debug
        // section during output (including the pre-compression assembly
        // path). A failure still rejects the link; it just does so at the
        // point that consumes the relocation instead of in a duplicate pass.
        if sec_flags[placement.out_sec as usize] & SHF_ALLOC == 0 {
            continue;
        }
        let relas = obj.relas_for(shndx)?;
        if relas.is_empty() {
            continue;
        }
        let sec = obj.section_bytes(shndx)?;
        let mut i = 0;
        while i < relas.len() {
            // SAFETY: the loop condition proves `i < relas.len()`.
            let rela = unsafe { relas.get_unchecked(i) };
            let rt = rela.rtype();
            let cls = if rt < 256 { rclass[rt as usize] } else { 0 };
            if cls & RC_KNOWN == 0 {
                bail!(
                    "{}: unsupported relocation {} against {}",
                    obj.name,
                    rtype_name(rt),
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[rela.sym() as usize]))
                );
            }
            if cls & RC_ABS64 != 0 {
                abs64.push((shndx as u32, i as u32));
            }
            i += 1;
            // Fast path: no GOT/TLS arm and no PIE absolute check apply to
            // this type. The only remaining work — the ifunc probe and the
            // interposable import push — is done here from the class byte's
            // baked import kind, with exactly the match arms' outcomes.
            if cls & (RC_FULL | RC_PIE_ABS) == 0 {
                if has_interposable || has_ifuncs {
                    let si = rela.sym() as usize;
                    let gidx = mapped_global(file_globals, obj.first_global, si);
                    if has_ifuncs {
                        match gidx {
                            Some(g) if gflags[g as usize] & GF_IFUNC != 0 => {
                                itargets.push(GotTarget::Global(g));
                            }
                            None if si < obj.first_global
                                && si < obj.symbols.len()
                                && obj.symbols[si].sym_type() == STT_GNU_IFUNC =>
                            {
                                itargets.push(GotTarget::Local(file_idx, rela.sym()));
                            }
                            _ => {}
                        }
                    }
                    if let Some(g) = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
                        match cls >> RK_SHIFT {
                            RK_DIRECT => push_import(g, ImportKind::Direct),
                            RK_ABSREF => push_import(g, ImportKind::AbsRef),
                            RK_ABSDIRECT => {
                                push_import(g, ImportKind::AbsRef);
                                push_import(g, ImportKind::Direct);
                            }
                            RK_PLTCALL => push_import(g, ImportKind::PltCall),
                            RK_DTPOFF_SH => {
                                if gflags[g as usize] & GF_DYNAMIC != 0 {
                                    bail!(
                                        "{}: TLS access form {} against imported `{}` is not supported \
                                         (only GD/IE for imported thread-locals)",
                                        obj.name,
                                        rtype_name(rt),
                                        String::from_utf8_lossy(
                                            obj.sym_name(&obj.symbols[rela.sym() as usize])
                                        )
                                    );
                                }
                            }
                            RK_TLSERR => bail!(
                                "{}: TLS access form {} against imported `{}` is not supported \
                                 (only GD/IE for imported thread-locals)",
                                obj.name,
                                rtype_name(rt),
                                String::from_utf8_lossy(
                                    obj.sym_name(&obj.symbols[rela.sym() as usize])
                                )
                            ),
                            _ => {}
                        }
                    }
                }
                continue;
            }
            let sym_idx = rela.sym();
            let si = sym_idx as usize;
            // Resolve the target's global index once (None for a local symbol or
            // an out-of-range index); the interposition, relaxation, and GOT-key
            // decisions below all reuse it instead of re-deriving it from the
            // symbol table per predicate.
            let gidx = mapped_global(file_globals, obj.first_global, si);
            if has_ifuncs {
                // Same answer as `ifunc_target`, via one flag byte for
                // globals; local ifuncs read their own symbol directly.
                match gidx {
                    Some(g) if gflags[g as usize] & GF_IFUNC != 0 => {
                        itargets.push(GotTarget::Global(g));
                    }
                    None if si < obj.first_global
                        && si < obj.symbols.len()
                        && obj.symbols[si].sym_type() == STT_GNU_IFUNC =>
                    {
                        itargets.push(GotTarget::Local(file_idx, sym_idx));
                    }
                    _ => {}
                }
            }
            // Absolute 32-bit relocations cannot be made position-independent
            // (there is nowhere to store a full runtime address). PIE input is
            // compiled -fPIE precisely to avoid these.
            if pie
                && matches!(
                    rela.rtype(),
                    R_X86_64_32 | R_X86_64_32S | R_X86_64_16 | R_X86_64_8
                )
                && match gidx {
                    // Same answer as `base_relative_target` with no DynInfo.
                    Some(g) => gflags[g as usize] & GF_BASE_REL != 0,
                    None => {
                        si < obj.first_global && si < obj.symbols.len() && {
                            let s = &obj.symbols[si];
                            !s.is_undef() && !s.is_abs()
                        }
                    }
                }
            {
                bail!(
                    "{}: absolute relocation {} against `{}` cannot be used in a \
                     position-independent executable (recompile with -fPIE)",
                    obj.name,
                    rtype_name(rela.rtype()),
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[rela.sym() as usize]))
                );
            }
            if let Some(gidx) = gidx.filter(|&g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
                match rela.rtype() {
                    R_X86_64_GOTPCREL
                    | R_X86_64_GOTPCRELX
                    | R_X86_64_REX_GOTPCRELX
                    | R_X86_64_GOT64 => {
                        push_import(gidx, ImportKind::Got);
                    }
                    // GOTOFF64 is inherently module-local (an offset from the
                    // GOT base to the symbol in this module), so it binds
                    // directly to the local definition — no interposition.
                    R_X86_64_GOTOFF64 => {}
                    // Imported thread-locals: initial-exec. GOTTPOFF is
                    // already IE; TLSGD (general-dynamic) and TLSDESC relax
                    // to IE since a startup DSO's TLS block gets a static TP
                    // offset.
                    R_X86_64_GOTTPOFF | R_X86_64_TLSGD | R_X86_64_GOTPC32_TLSDESC => {
                        push_import(gidx, ImportKind::Tls);
                    }
                    // Local-dynamic forms bind within the defining module even
                    // when the symbol is exported (preemptible): they are fine
                    // in a shared library and only impossible against symbols
                    // whose definition genuinely lives in another DSO.
                    R_X86_64_TLSLD | R_X86_64_DTPOFF32 | R_X86_64_DTPOFF64
                        if shared && gflags[gidx as usize] & GF_DYNAMIC == 0 => {}
                    R_X86_64_TLSLD | R_X86_64_TPOFF32 | R_X86_64_TPOFF64 | R_X86_64_DTPOFF32
                    | R_X86_64_DTPOFF64 => bail!(
                        "{}: TLS access form {} against imported `{}` is not supported \
                         (only GD/IE for imported thread-locals)",
                        obj.name,
                        rtype_name(rela.rtype()),
                        String::from_utf8_lossy(obj.sym_name(&obj.symbols[rela.sym() as usize]))
                    ),
                    // TLSDESC_CALL marks the descriptor call we rewrite to a
                    // nop; it never creates an import of its own.
                    R_X86_64_NONE | R_X86_64_TLSDESC_CALL => {}
                    // A shared library resolves calls through a PLT and data
                    // pointers through a symbolic relocation; an executable
                    // uses a canonical PLT / COPY for both.
                    R_X86_64_PLT32 | R_X86_64_PLTOFF64 if shared => {
                        push_import(gidx, ImportKind::PltCall)
                    }
                    R_X86_64_64 if shared => push_import(gidx, ImportKind::AbsRef),
                    // An executable still needs the Direct classification (it
                    // drives the PLT entry, and COPY for data), but an
                    // absolute reference is additionally the only form that
                    // takes the symbol's address, which is the question the
                    // canonical-PLT protocol answers. A call or a PC-relative
                    // reference is satisfied by this object's own stub, which
                    // is how GNU ld resolves it too.
                    R_X86_64_64 | R_X86_64_32 | R_X86_64_32S => {
                        push_import(gidx, ImportKind::AbsRef);
                        push_import(gidx, ImportKind::Direct);
                    }
                    _ => push_import(gidx, ImportKind::Direct),
                }
            }
            match rela.rtype() {
                // Local-exec TLS bakes a link-time TP offset into the code;
                // a shared library's TLS block gets its TP offset at load.
                R_X86_64_TPOFF32 | R_X86_64_TPOFF64 if shared => bail!(
                    "{}: local-exec TLS access against `{}` cannot be used in a shared \
                     library (recompile with -fPIC)",
                    obj.name,
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[rela.sym() as usize]))
                ),
                R_X86_64_NONE
                | R_X86_64_64
                | R_X86_64_PC32
                | R_X86_64_PLT32
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_16
                | R_X86_64_PC16
                | R_X86_64_8
                | R_X86_64_PC8
                | R_X86_64_PC64
                | R_X86_64_GOTPC32
                // Large code model: GOTPC64 computes the GOT base, GOTOFF64 a
                // GOT-relative symbol offset, PLTOFF64 a GOT-relative PLT entry
                // offset — none need a GOT slot of their own.
                | R_X86_64_GOTPC64
                | R_X86_64_GOTOFF64
                | R_X86_64_PLTOFF64
                | R_X86_64_TPOFF32
                | R_X86_64_TPOFF64
                | R_X86_64_DTPOFF32
                | R_X86_64_DTPOFF64 => {}
                // Large-model 64-bit GOT slot reference: needs a GOT entry.
                R_X86_64_GOT64 => {
                    keys.push(GotEntry::Addr(target_of(gidx, file_idx, sym_idx)));
                }
                rt @ (R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX) => {
                    // Keep the GOT slot unless the target is relaxable: imports
                    // (loader-filled), preemptible exports, and undefined-weak
                    // symbols (guarded 0) must retain the indirection.
                    let relaxable = match gidx {
                        Some(g) => gflags[g as usize] & GF_RELAXABLE != 0,
                        None => si < obj.first_global && !obj.symbols[si].is_undef(),
                    };
                    if !relaxable
                        || classify_gotpcrel(
                            rt,
                            sec,
                            rela.r_offset,
                            rela.r_addend,
                            obj.sections[shndx].sh_flags & SHF_EXECINSTR != 0,
                        ) == GotUse::Slot
                    {
                        keys.push(GotEntry::Addr(target_of(gidx, file_idx, sym_idx)));
                    }
                }
                R_X86_64_GOTTPOFF => {
                    keys.push(GotEntry::TpOff(target_of(gidx, file_idx, sym_idx)));
                }
                // In an executable, GD relaxes to LE for local thread-locals
                // or to IE for imported ones (consuming the paired
                // __tls_get_addr call). A shared library keeps the real
                // general-dynamic sequence: the lea targets a 16-byte
                // tls_index GOT entry (DTPMOD64/DTPOFF64) and the call binds
                // to __tls_get_addr through the PLT.
                R_X86_64_TLSGD => {
                    if shared {
                        keys.push(GotEntry::TlsIndex(target_of(gidx, file_idx, sym_idx)));
                        // The call reloc is processed normally (PLT import).
                    } else {
                        if !tlsgd_relaxable(sec, rela.r_offset) || i >= relas.len() {
                            bail!(
                                "{}: unrecognized TLSGD code sequence for {} (cannot relax)",
                                obj.name,
                                String::from_utf8_lossy(
                                    obj.sym_name(&obj.symbols[rela.sym() as usize])
                                )
                            );
                        }
                        if gidx.is_some_and(|g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
                            keys.push(GotEntry::TpOff(target_of(gidx, file_idx, sym_idx)));
                        }
                        i += 1; // consume the __tls_get_addr call reloc
                    }
                }
                R_X86_64_TLSLD => {
                    // Executables relax LD to LE (consuming the call); a
                    // shared library keeps the sequence against the shared
                    // module-id tls_index entry.
                    if shared {
                        keys.push(GotEntry::TlsLdIndex);
                    } else {
                        if tlsld_form(sec, rela.r_offset).is_none() || i >= relas.len() {
                            bail!(
                                "{}: unrecognized TLSLD code sequence (cannot relax to LE)",
                                obj.name
                            );
                        }
                        i += 1; // consume the __tls_get_addr call reloc
                    }
                }
                // Executables relax TLSDESC: LE for thread-locals with a
                // link-time TP offset, IE (TpOff GOT slot) for imports. A
                // shared library keeps the sequence against a real 16-byte
                // descriptor the loader fills via R_X86_64_TLSDESC — lazy,
                // and no static-TLS requirement.
                R_X86_64_GOTPC32_TLSDESC => {
                    if shared {
                        keys.push(GotEntry::TlsDesc(target_of(gidx, file_idx, sym_idx)));
                    } else {
                        if !tlsdesc_relaxable(sec, rela.r_offset) {
                            bail!(
                                "{}: unrecognized TLSDESC code sequence for {} (cannot relax)",
                                obj.name,
                                String::from_utf8_lossy(
                                    obj.sym_name(&obj.symbols[rela.sym() as usize])
                                )
                            );
                        }
                        if gidx.is_some_and(|g| gflags[g as usize] & GF_INTERPOSABLE != 0) {
                            keys.push(GotEntry::TpOff(target_of(gidx, file_idx, sym_idx)));
                        }
                    }
                }
                R_X86_64_TLSDESC_CALL => {
                    let off = rela.r_offset as usize;
                    if !shared && (off + 2 > sec.len() || sec[off..off + 2] != [0xff, 0x10]) {
                        bail!(
                            "{}: unrecognized TLSDESC call (expected `call *(%rax)`)",
                            obj.name
                        );
                    }
                }
                other => bail!(
                    "{}: unsupported relocation {} against {}",
                    obj.name,
                    rtype_name(other),
                    String::from_utf8_lossy(obj.sym_name(&obj.symbols[rela.sym() as usize]))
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
    Ok((keys, itargets, imports, abs64))
}

pub fn got_target(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    sym_idx: u32,
) -> Result<GotTarget> {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        bail!("{}: relocation references bad symbol index {i}", obj.name);
    }
    Ok(target_of(
        (i >= obj.first_global)
            .then(|| resolution.file_globals[file_idx as usize][i - obj.first_global]),
        file_idx,
        sym_idx,
    ))
}

/// Build a `GotTarget` from a resolved global index (or `None` for a local
/// symbol). The scan pass resolves the index once per relocation and threads it
/// here, avoiding the repeated `file_globals` lookups `got_target` would do.
#[inline]
pub fn target_of(gidx: Option<u32>, file_idx: u32, sym_idx: u32) -> GotTarget {
    match gidx {
        Some(g) => GotTarget::Global(g),
        None => GotTarget::Local(file_idx, sym_idx),
    }
}

/// The addresses of every R_*_RELATIVE dynamic relocation site, sorted,
/// for RELR packing. THE SINGLE SOURCE for which sites are relative: both
/// `.relr.dyn` sizing (the layout two-pass) and `.relr.dyn` content (the
/// writer) call this, so the two can never disagree — an emit/size mismatch
/// would corrupt the reloc stream. It mirrors the RELATIVE walks in
/// `write_dynamic` exactly, keeping only the site address (the value is
/// already written in place — apply writes S+A for R_*_64 even in PIE, so
/// the loader's in-place bias add produces the final value).
pub fn relr_addresses(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &Layout,
) -> Result<Vec<u64>> {
    let Some(d) = &layout.dynamic else {
        return Ok(Vec::new());
    };
    let mut addrs: Vec<u64> = Vec::new();
    // Absolute 64-bit data sites that resolve base-relative (PIE only).
    if layout.pie {
        for (fi, obj) in files.iter().enumerate() {
            for &(shndx, ri) in &layout.abs64_sites[fi] {
                let shndx = shndx as usize;
                let pl = &layout.placements[fi][shndx];
                let osec = &layout.outsecs[pl.out_sec as usize];
                let rela = &obj.relas_for(shndx)?[ri as usize];
                if base_relative_target_cached(
                    fi as u32,
                    obj,
                    resolution,
                    &layout.global_flags,
                    rela.sym(),
                ) {
                    addrs.push(osec.addr + pl.offset + rela.r_offset);
                }
            }
        }
    }
    // GOT `Addr` slots holding base-relative addresses (any PIC output).
    for &(entry, goff) in &layout.got.entries {
        let GotEntry::Addr(target) = entry else {
            continue;
        };
        let slot_at = layout.got_addr + goff;
        match target {
            GotTarget::Global(gidx) => {
                if !d.glob_dat.contains(&gidx)
                    && layout.global_flags[gidx as usize] & GF_BASE_REL != 0
                {
                    addrs.push(slot_at);
                }
            }
            GotTarget::Local(f, sidx) => {
                let sym = &files[f as usize].symbols[sidx as usize];
                if !sym.is_abs() && !sym.is_undef() {
                    addrs.push(slot_at);
                }
            }
        }
    }
    addrs.sort_unstable();
    Ok(addrs)
}
