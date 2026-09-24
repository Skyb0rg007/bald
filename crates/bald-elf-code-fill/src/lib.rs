//! The no-op padding an executable section's gaps are filled with.

use bald_elf::Arch;
use bald_elf_loongarch as la;

/// Fill padding inside an executable section with no-ops.
///
/// Zeroes are not padding in a code section: a disassembler walking the
/// bytes decodes them (`add %al,(%rax)` on x86-64) and, when the gap is not
/// a multiple of that instruction's length, walks off the end of it and
/// desynchronises from the real instructions that follow. The kernel's
/// objtool reads `vmlinux.o` exactly that way and reported "can't find
/// starting instruction" for the first function after such a gap. ld fills
/// with the architecture's no-ops, and so does this.
pub fn code_fill(arch: Arch, dst: &mut [u8]) {
    match arch {
        // The multi-byte no-ops binutils emits, longest first. Ten is the
        // longest form it uses, and a 13-byte gap comes out as 10 + 3 —
        // which is what ld writes.
        Arch::X86_64 | Arch::X86 => {
            const NOPS: [&[u8]; 10] = [
                &[0x90],
                &[0x66, 0x90],
                &[0x0f, 0x1f, 0x00],
                &[0x0f, 0x1f, 0x40, 0x00],
                &[0x0f, 0x1f, 0x44, 0x00, 0x00],
                &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
                &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
                &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
                &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
                &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            ];
            let mut at = 0;
            while at < dst.len() {
                let take = (dst.len() - at).min(NOPS.len());
                let nop = NOPS[take - 1];
                dst[at..at + nop.len()].copy_from_slice(nop);
                at += nop.len();
            }
        }
        // Fixed-width instructions: a whole number of no-ops, and anything
        // left over (which a 4-byte-aligned section never has) stays zero.
        // Their big-endian forms too: aarch64 and RISC-V instructions are
        // little-endian in either, and a BE8 armeb image's code is.
        Arch::Aarch64
        | Arch::Aarch64Be
        | Arch::Riscv64
        | Arch::Riscv32
        | Arch::Riscv64Be
        | Arch::Riscv32Be
        | Arch::Arm
        | Arch::ArmBe
        | Arch::LoongArch64
        | Arch::LoongArch32
        | Arch::Ppc64
        | Arch::Ppc64V1
        | Arch::Ppc32 => {
            let nop: [u8; 4] = match arch {
                Arch::Aarch64 | Arch::Aarch64Be => 0xd503_201fu32.to_le_bytes(),
                // ARM `nop`. Padding between Thumb functions is never
                // executed either; mapping symbols tell a reader what it is.
                Arch::Arm | Arch::ArmBe => 0xe320_f000u32.to_le_bytes(),
                Arch::LoongArch64 | Arch::LoongArch32 => la::NOP.to_le_bytes(),
                Arch::Ppc64 => bald_elf_ppc64::NOP.to_le_bytes(),
                Arch::Ppc64V1 => bald_elf_ppc64::NOP.to_be_bytes(),
                Arch::Ppc32 => bald_elf_ppc32::NOP.to_be_bytes(),
                _ => 0x0000_0013u32.to_le_bytes(),
            };
            let mut chunks = dst.chunks_exact_mut(4);
            for c in &mut chunks {
                c.copy_from_slice(&nop);
            }
            // riscv has a two-byte no-op; aarch64 has nothing to say here.
            let tail = chunks.into_remainder();
            if arch.is_riscv() && tail.len() >= 2 {
                tail[..2].copy_from_slice(&[0x01, 0x00]);
            }
        }
        // SH's nop is 0x0009, and its instructions are two bytes wide.
        Arch::Sh4 => dst
            .chunks_exact_mut(2)
            .for_each(|c| c.copy_from_slice(&[0x09, 0x00])),
        Arch::Sh4Be => dst
            .chunks_exact_mut(2)
            .for_each(|c| c.copy_from_slice(&[0x00, 0x09])),
        // `nopr` (bcr 0,0): s390x instructions are halfword-aligned, and
        // crti/crtn's `.init` and `.fini` pieces fall through the padding
        // between them, which is why mold fills those with it too.
        Arch::S390x => dst
            .chunks_exact_mut(2)
            .for_each(|c| c.copy_from_slice(&[0x07, 0x00])),
        // SPARC's big-endian `nop`.
        Arch::Sparc64 => dst
            .chunks_exact_mut(4)
            .for_each(|c| c.copy_from_slice(&bald_elf_sparc64::NOP.to_be_bytes())),
        // m68k `nop`, big-endian; instructions are whole halfwords.
        Arch::M68k => dst
            .chunks_exact_mut(2)
            .for_each(|c| c.copy_from_slice(&[0x4e, 0x71])),
    }
}

/// `code_fill` for a relocatable output, whose code is in the objects'
/// order: an armeb object is BE32, and only a final `--be8` link turns its
/// instructions little-endian.
pub fn code_fill_object(arch: Arch, dst: &mut [u8]) {
    code_fill(arch, dst);
    if arch == Arch::ArmBe {
        dst.chunks_exact_mut(4).for_each(<[u8]>::reverse);
    }
}
