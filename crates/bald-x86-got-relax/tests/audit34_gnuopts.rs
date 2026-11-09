//! Audit 34 (GNUOPTS): GOTPCRELX instruction forms GNU ld relaxes.
use bald_elf_types::R_X86_64_GOTPCRELX;
use bald_x86_got_relax::{GotUse, classify_gotpcrel_for};

/// Severity: wrong-output (low: a GOT slot and a memory load where GNU ld
/// writes an immediate).
/// Reference: GNU ld (bfd elf64-x86-64.c `elf_x86_64_convert_load_reloc`)
/// converts a non-PIC `R_X86_64_GOTPCRELX` (no REX prefix) `test`/binop
/// (`testl %ecx, foo@GOTPCREL(%rip)`, `xorl foo@GOTPCREL(%rip), %ecx`,
/// `addl`, `cmpl`, ...) to the immediate form `test $foo, %ecx` /
/// `xor $foo, %ecx` with `R_X86_64_32`, as it does for the REX forms.
/// GNU ld 2.42 and 2.44 both do it; LLD does not (its "test/binop
/// instructions without a REX prefix" are left alone).
/// Repro: `printf '.globl _start\n_start: testl %%ecx, g@GOTPCREL(%%rip)\n
/// xorl g@GOTPCREL(%%rip), %%ecx\ng: ret\n' | as -mrelax-relocations=yes
/// -o t.o; ld t.o -o x; objdump -d x` → GNU `f7 c1 <imm32>` / `81 f1
/// <imm32>`, no `.got`; bald keeps `85 0d`/`33 0d` GOT loads and a `.got`.
/// Offender: bald-x86-got-relax `classify_gotpcrel`, whose
/// `RelaxAluToImmediate` arms only accept a REX/REX2 prefix.
#[test]
fn a34_gnuopts_06_gnu_relaxes_non_rex_test_and_binop() {
    // testl %ecx, g@GOTPCREL(%rip); xorl g@GOTPCREL(%rip), %ecx; addl ...,%eax; cmpl ...,%edx
    for bytes in [[0x85, 0x0d], [0x33, 0x0d], [0x03, 0x05], [0x3b, 0x15]] {
        let section = [bytes[0], bytes[1], 0, 0, 0, 0];
        let kind = classify_gotpcrel_for(R_X86_64_GOTPCRELX, &section, 2, -4, true, false);
        assert!(kind != GotUse::Slot, "{bytes:02x?}: GNU ld relaxes this GOTPCRELX form to an immediate");
    }
}
