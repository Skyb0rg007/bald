//! The no-op padding an executable section's gaps are filled with.

use bald_elf::Arch;
use bald_elf_loongarch as la;

/// Fill padding inside an executable section with no-ops.
///
/// Zeroes are not padding in a code section: a disassembler decodes them
/// (`add %al,(%rax)` on x86-64) and, when the gap is not a multiple of that
/// instruction's length, desynchronises from the real instructions that
/// follow (objtool on `vmlinux.o`: "can't find starting instruction"). ld
/// fills with the architecture's no-ops, and so does this.
///
/// `at` is `dst`'s file offset (or any position with its alignment): the
/// no-ops start on an instruction boundary. A gap after Thumb code ending on
/// a halfword got an ARM no-op straddling that boundary, whose first half
/// stayed in front of the code written over the rest; bytes before the
/// first boundary, and after the last whole no-op, are zeroed.
pub fn code_fill(arch: Arch, dst: &mut [u8], at: u64) {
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
        // left over is zeroed: the output may be an old image's mapping.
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
            let (lead, dst) = unaligned_lead(dst, at, 4);
            let (chunks, tail) = dst.as_chunks_mut::<4>();
            for c in chunks {
                *c = nop;
            }
            tail.fill(0);
            // riscv has a two-byte no-op.
            for part in [lead, tail] {
                if arch.is_riscv() && part.len() >= 2 {
                    part[..2].copy_from_slice(&[0x01, 0x00]);
                }
            }
        }
        // SH's nop is 0x0009, and its instructions are two bytes wide.
        Arch::Sh4 => {
            let dst = unaligned_lead(dst, at, 2).1;
            let (chunks, tail) = dst.as_chunks_mut::<2>();
            tail.fill(0);
            for c in chunks {
                *c = [0x09, 0x00];
            }
        }
        Arch::Sh4Be => {
            let dst = unaligned_lead(dst, at, 2).1;
            let (chunks, tail) = dst.as_chunks_mut::<2>();
            tail.fill(0);
            for c in chunks {
                *c = [0x00, 0x09];
            }
        }
        // `nopr` (bcr 0,0): s390x instructions are halfword-aligned, and
        // crti/crtn's `.init` and `.fini` pieces fall through the padding
        // between them, which is why mold fills those with it too.
        Arch::S390x => {
            let dst = unaligned_lead(dst, at, 2).1;
            let (chunks, tail) = dst.as_chunks_mut::<2>();
            tail.fill(0);
            for c in chunks {
                *c = [0x07, 0x00];
            }
        }
        // SPARC's big-endian `nop`.
        Arch::Sparc64 => {
            let dst = unaligned_lead(dst, at, 4).1;
            let (chunks, tail) = dst.as_chunks_mut::<4>();
            tail.fill(0);
            for c in chunks {
                *c = bald_elf_sparc64::NOP.to_be_bytes();
            }
        }
        // m68k `nop`, big-endian; instructions are whole halfwords.
        Arch::M68k => {
            let dst = unaligned_lead(dst, at, 2).1;
            let (chunks, tail) = dst.as_chunks_mut::<2>();
            tail.fill(0);
            for c in chunks {
                *c = [0x4e, 0x71];
            }
        }
    }
}

/// Split off and zero the bytes of `dst` (at `at`) before the first
/// `width`-aligned position; the rest is aligned.
fn unaligned_lead(dst: &mut [u8], at: u64, width: u64) -> (&mut [u8], &mut [u8]) {
    let lead = (at.wrapping_neg() & (width - 1)).min(dst.len() as u64) as usize;
    let (lead, rest) = dst.split_at_mut(lead);
    lead.fill(0);
    (lead, rest)
}

/// `code_fill` for a relocatable output, whose code is in the objects'
/// order: an armeb object is BE32, and only a final `--be8` link turns its
/// instructions little-endian.
pub fn code_fill_object(arch: Arch, dst: &mut [u8], at: u64) {
    code_fill(arch, dst, at);
    if arch == Arch::ArmBe {
        let (chunks, tail) = dst.as_chunks_mut::<4>();
        tail.fill(0);
        for c in chunks {
            c.reverse();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::code_fill;
    use bald_elf::Arch;

    #[test]
    fn no_ops_start_on_an_instruction_boundary_and_partial_ones_are_zeroed() {
        let mut gap = [0xff; 6];
        code_fill(Arch::Arm, &mut gap, 0x100b6);
        assert_eq!(gap, [0, 0, 0x00, 0xf0, 0x20, 0xe3]);
        let mut gap = [0xff; 6];
        code_fill(Arch::Arm, &mut gap, 0x100b8);
        assert_eq!(gap, [0x00, 0xf0, 0x20, 0xe3, 0, 0]);
        let mut gap = [0xff; 2];
        code_fill(Arch::Arm, &mut gap, 0x100b6);
        assert_eq!(gap, [0, 0]);
        let mut gap = [0xff; 4];
        code_fill(Arch::Sh4, &mut gap, 1);
        assert_eq!(gap, [0, 0x09, 0x00, 0]);
        let mut gap = [0xff; 9];
        code_fill(Arch::Riscv64, &mut gap, 2);
        assert_eq!(gap, [0x01, 0x00, 0x13, 0, 0, 0, 0x01, 0x00, 0]);
        let mut gap = [0xff; 3];
        code_fill(Arch::X86_64, &mut gap, 3);
        assert_eq!(gap, [0x0f, 0x1f, 0x00]);
    }
}
