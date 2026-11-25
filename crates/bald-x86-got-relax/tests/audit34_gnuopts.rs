//! GOTPCRELX instruction forms GNU ld relaxes.
use bald_elf_types::R_X86_64_GOTPCRELX;
use bald_x86_got_relax::{GotUse, classify_gotpcrel_for};

/// GNU ld (`elf_x86_64_convert_load_reloc`) converts a non-PIC, non-REX
/// `R_X86_64_GOTPCRELX` test/binop to its immediate form with
/// `R_X86_64_32`, as for the REX forms. LLD leaves non-REX forms alone.
#[test]
fn a34_gnuopts_06_gnu_relaxes_non_rex_test_and_binop() {
    // testl %ecx, g@GOTPCREL(%rip); xorl g@GOTPCREL(%rip), %ecx; addl ...,%eax; cmpl ...,%edx
    for bytes in [[0x85, 0x0d], [0x33, 0x0d], [0x03, 0x05], [0x3b, 0x15]] {
        let section = [bytes[0], bytes[1], 0, 0, 0, 0];
        let kind = classify_gotpcrel_for(R_X86_64_GOTPCRELX, &section, 2, -4, true, false);
        assert!(kind != GotUse::Slot, "{bytes:02x?}: GNU ld relaxes this GOTPCRELX form to an immediate");
    }
}
