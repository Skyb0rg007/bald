//! Relocation windows shared by fingerprinting and byte-copy planning.
use bald_binary_read::read_u64_le as rd_u64;
use bald_elf_types::{
    Arch, R_386_32, R_386_NONE, R_386_PC32, R_386_PLT32, R_AARCH64_ABS16, R_AARCH64_ABS32,
    R_AARCH64_ABS64, R_AARCH64_NONE, R_AARCH64_PREL16, R_AARCH64_PREL32, R_AARCH64_PREL64,
    R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16, R_RISCV_ADD32,
    R_RISCV_ADD64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE, R_RISCV_PCREL_HI20,
    R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX, R_RISCV_RVC_BRANCH,
    R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16,
    R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32,
    R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TLSDESC_ADD_LO12,
    R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20, R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_ADD,
    R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I, R_RISCV_TPREL_LO12_S, R_X86_64_32, R_X86_64_32S,
    R_X86_64_64, R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_SIZE32, R_X86_64_SIZE64,
};
/// Window a relocation may have rewritten: relaxations touch a few bytes
/// before the reloc (opcode/modrm rewrites reach back 4; TLS sequences 8
/// is safe) and up to 16 after (12-byte TLS rewrite + trailing imm32).
fn win_range(off: usize, len: usize) -> (usize, usize) {
    (
        off.saturating_sub(8).min(len),
        (off.saturating_add(16)).min(len),
    )
}

/// Bytes a non-allocated section's relocation writes, or `None` for a type
/// whose width this table does not know.
fn field_width(arch: Arch, rtype: u32) -> Option<usize> {
    Some(match (arch, rtype) {
        (Arch::X86, R_386_NONE)
        | (Arch::X86_64, R_X86_64_NONE)
        | (Arch::Aarch64, R_AARCH64_NONE)
        | (Arch::Riscv64, R_RISCV_NONE) => 0,
        // SET6/SUB6 rewrite the low six bits of a byte whose top two the
        // window then covers as input.
        (
            Arch::Riscv64,
            R_RISCV_ADD8 | R_RISCV_SUB8 | R_RISCV_SET8 | R_RISCV_SET6 | R_RISCV_SUB6,
        ) => 1,
        (Arch::Aarch64, R_AARCH64_ABS16 | R_AARCH64_PREL16)
        | (Arch::Riscv64, R_RISCV_ADD16 | R_RISCV_SUB16 | R_RISCV_SET16) => 2,
        (Arch::X86, R_386_32 | R_386_PC32 | R_386_PLT32)
        | (Arch::X86_64, R_X86_64_32 | R_X86_64_32S | R_X86_64_PC32 | R_X86_64_DTPOFF32)
        | (Arch::Aarch64, R_AARCH64_ABS32 | R_AARCH64_PREL32)
        | (
            Arch::Riscv64,
            R_RISCV_32 | R_RISCV_32_PCREL | R_RISCV_ADD32 | R_RISCV_SUB32 | R_RISCV_SET32,
        ) => 4,
        (Arch::X86_64, R_X86_64_64 | R_X86_64_PC64 | R_X86_64_DTPOFF64)
        | (Arch::Aarch64, R_AARCH64_ABS64 | R_AARCH64_PREL64)
        | (Arch::Riscv64, R_RISCV_64 | R_RISCV_ADD64 | R_RISCV_SUB64) => 8,
        _ => return None,
    })
}

/// Allocated RISC-V windows cover exactly the relocated instruction or
/// `auipc+jalr` pair. Relaxation rewrites/deletes only those bytes; ALIGN
/// covers the NOP run sized by its addend.
fn riscv_alloc_width(rtype: u32) -> Option<usize> {
    Some(match rtype {
        R_RISCV_RELAX => 0,
        R_RISCV_CALL | R_RISCV_CALL_PLT => 8,
        R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP => 2,
        R_RISCV_BRANCH
        | R_RISCV_JAL
        | R_RISCV_HI20
        | R_RISCV_LO12_I
        | R_RISCV_LO12_S
        | R_RISCV_PCREL_HI20
        | R_RISCV_PCREL_LO12_I
        | R_RISCV_PCREL_LO12_S
        | R_RISCV_GOT_HI20
        | R_RISCV_TLS_GOT_HI20
        | R_RISCV_TLS_GD_HI20
        | R_RISCV_TPREL_HI20
        | R_RISCV_TPREL_ADD
        | R_RISCV_TPREL_LO12_I
        | R_RISCV_TPREL_LO12_S
        | R_RISCV_TLSDESC_HI20
        | R_RISCV_TLSDESC_LOAD_LO12
        | R_RISCV_TLSDESC_ADD_LO12
        | R_RISCV_TLSDESC_CALL => 4,
        // The longest ULEB128 a 64-bit value takes; its own continuation
        // bits, inside the window, say where it ends.
        R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => 10,
        _ => return field_width(Arch::Riscv64, rtype),
    })
}

pub fn relocation_windows_tracking(
    arch: Arch,
    records: &[u8],
    section_len: usize,
    alloc: bool,
    size_relocations: &mut bool,
) -> Option<Vec<(usize, usize)>> {
    let records = records.as_chunks::<24>().0;
    windows_of(
        arch,
        records.iter().map(|record| {
            Some((
                rd_u64(record, 0)?,
                rd_u64(record, 8)? as u32,
                rd_u64(record, 16)?,
            ))
        }),
        section_len,
        alloc,
        size_relocations,
    )
}

/// `relocation_windows` over (offset, type, addend) triples.
pub fn windows_of(
    arch: Arch,
    relocations: impl ExactSizeIterator<Item = Option<(u64, u32, u64)>>,
    section_len: usize,
    alloc: bool,
    size_relocations: &mut bool,
) -> Option<Vec<(usize, usize)>> {
    // Dispatch once per table so the common allocated x86-64 loop does not
    // repeatedly select an architecture or load unused explicit addends.
    if arch == Arch::X86_64 && alloc {
        windows_for::<true>(arch, relocations, section_len, alloc, size_relocations)
    } else {
        windows_for::<false>(arch, relocations, section_len, alloc, size_relocations)
    }
}

fn windows_for<const X86_ALLOC: bool>(
    arch: Arch,
    relocations: impl ExactSizeIterator<Item = Option<(u64, u32, u64)>>,
    section_len: usize,
    alloc: bool,
    size_relocations: &mut bool,
) -> Option<Vec<(usize, usize)>> {
    let arch = if X86_ALLOC { Arch::X86_64 } else { arch };
    let alloc = alloc || X86_ALLOC;
    let mut saw_sizes = false;
    let mut ordered = true;
    let max_windows = relocations.len();
    let mut windows: Vec<(usize, usize)> = Vec::with_capacity(max_windows.min(8));
    // Most tables walk adjacent fields in address order. Collapse those runs
    // before storing every record; only backward windows need the final
    // sort and union. Otherwise the collected union is already disjoint.
    let mut push = |range: (usize, usize)| {
        if let Some(last) = windows.last_mut() {
            if range.0 < last.0 {
                ordered = false;
            } else if range.0 <= last.1 {
                last.1 = last.1.max(range.1);
                return;
            }
        }
        // Fragmented tables grow once to their original worst-case bound.
        if windows.len() == windows.capacity() {
            windows.reserve_exact(max_windows - windows.len());
        }
        windows.push(range);
    };
    for relocation in relocations {
        let (offset, rtype, addend) = relocation?;
        saw_sizes |= arch == Arch::X86_64 && matches!(rtype, R_X86_64_SIZE32 | R_X86_64_SIZE64);
        let offset = usize::try_from(offset).ok()?;
        if alloc && arch == Arch::Riscv64 && rtype == R_RISCV_ALIGN {
            let end = usize::try_from(addend)
                .ok()
                .and_then(|padding| offset.checked_add(padding))
                .filter(|&end| end <= section_len)?;
            if end > offset {
                push((offset, end));
            }
            continue;
        }
        let riscv_alloc = alloc && arch == Arch::Riscv64;
        let exact = if alloc && arch == Arch::Ppc64 {
            Some(bald_elf_ppc64::patch::window(rtype, offset, section_len))
        } else if alloc && arch == Arch::X86_64 {
            Some(bald_elf_x86_64::patch_window(rtype, offset, section_len))
        } else {
            None
        };
        if let Some(window) = exact {
            if let Some(range) = window {
                push(range);
            }
            continue;
        }
        let width = if riscv_alloc {
            riscv_alloc_width(rtype)
        } else {
            (!alloc || arch == Arch::X86)
                .then(|| field_width(arch, rtype))
                .flatten()
        };
        push(match width {
            Some(0) => continue,
            Some(10) if riscv_alloc && offset < section_len => {
                (offset, offset.saturating_add(10).min(section_len))
            }
            Some(width) => {
                let end = offset
                    .checked_add(width)
                    .filter(|&end| end <= section_len)?;
                (offset, end)
            }
            None => win_range(offset, section_len),
        });
    }
    *size_relocations |= saw_sizes;
    if ordered {
        return Some(windows);
    }
    windows.sort_unstable();
    // Fingerprints and copy plans need the same union of protected bytes.
    // Coalesce adjacency too: it adds no bytes to the proof or restored range.
    windows.dedup_by(|current, previous| {
        if current.0 <= previous.1 {
            previous.1 = previous.1.max(current.1);
            true
        } else {
            false
        }
    });
    Some(windows)
}
