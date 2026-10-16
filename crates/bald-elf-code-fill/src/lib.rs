//! The no-op padding an executable section's gaps are filled with.

use bald_elf_loongarch as la;
use bald_elf_types::Arch;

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
        // 32-bit ARM code is padded with zeros, as GNU ld pads it: an ARM
        // no-op would sit after Thumb code too, and in a relocatable armeb
        // (BE32) object its bytes would also be in the wrong order.
        Arch::Arm | Arch::ArmBe => dst.fill(0),
        // Fixed-width instructions: a whole number of no-ops, and anything
        // left over is zeroed: the output may be an old image's mapping.
        // Their big-endian forms too: aarch64 and RISC-V instructions are
        // little-endian in either.
        Arch::Aarch64
        | Arch::Aarch64Be
        | Arch::Riscv64
        | Arch::Riscv32
        | Arch::Riscv64Be
        | Arch::Riscv32Be
        | Arch::LoongArch64
        | Arch::LoongArch32
        | Arch::Ppc64
        | Arch::Ppc64Be
        | Arch::Ppc64V1
        | Arch::Ppc32 => {
            let nop: [u8; 4] = match arch {
                Arch::Aarch64 | Arch::Aarch64Be => 0xd503_201fu32.to_le_bytes(),
                Arch::LoongArch64 | Arch::LoongArch32 => la::NOP.to_le_bytes(),
                Arch::Ppc64 => bald_elf_ppc64::NOP.to_le_bytes(),
                Arch::Ppc64V1 | Arch::Ppc64Be => bald_elf_ppc64::NOP.to_be_bytes(),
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

/// Fill the gaps before and between executable contents in a relocatable
/// output. `contents` are (output section, start, end) within the section,
/// in any order (an input may be placed before one copied earlier);
/// `offsets` are the sections' file offsets. `None` if a gap is out of range.
pub fn fill_gaps(
    arch: Arch,
    out: &mut [u8],
    mut contents: Vec<(usize, u64, u64)>,
    offsets: &[u64],
) -> Option<()> {
    contents.sort_unstable();
    let mut reached = (usize::MAX, 0);
    for (section, start, end) in contents {
        let at = if reached.0 == section { reached.1 } else { 0 };
        if start > at {
            let from = usize::try_from(offsets.get(section)?.checked_add(at)?).ok()?;
            let to = from.checked_add(usize::try_from(start - at).ok()?)?;
            code_fill(arch, out.get_mut(from..to)?, at);
        }
        reached = (section, at.max(end));
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::{code_fill, fill_gaps};
    use bald_elf_types::Arch;

    #[test]
    fn no_ops_start_on_an_instruction_boundary_and_partial_ones_are_zeroed() {
        let mut gap = [0xff; 6];
        code_fill(Arch::Aarch64, &mut gap, 0x100b6);
        assert_eq!(gap, [0, 0, 0x1f, 0x20, 0x03, 0xd5]);
        let mut gap = [0xff; 6];
        code_fill(Arch::Aarch64, &mut gap, 0x100b8);
        assert_eq!(gap, [0x1f, 0x20, 0x03, 0xd5, 0, 0]);
        for arch in [Arch::Arm, Arch::ArmBe] {
            let mut gap = [0xff; 6];
            code_fill(arch, &mut gap, 0x100b6);
            assert_eq!(gap, [0; 6]);
        }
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

    #[test]
    fn relocatable_gaps_are_found_whatever_order_inputs_were_copied_in() {
        // The second input is copied first: no-ops must not start from 0.
        let mut out = [0xaa; 16];
        assert_eq!(
            fill_gaps(Arch::Aarch64, &mut out, vec![(0, 8, 12), (0, 0, 2)], &[0]),
            Some(())
        );
        assert_eq!(out[..8], [0xaa, 0xaa, 0, 0, 0x1f, 0x20, 0x03, 0xd5]);
        assert_eq!(out[8..], [0xaa; 8]);
    }
}
