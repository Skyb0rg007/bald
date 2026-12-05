use bald_elf_types::{R_X86_64_GOTPCREL, R_X86_64_REX_GOTPCRELX};
use bald_x86_got_relax::{GotUse, classify_gotpcrel_for};
#[test]
fn both_dialects_relax_only_complete_legacy_load_and_call_instructions() {
    for bytes in [&[0x48, 0x8b, 0x05, 0, 0, 0, 0][..], &[0xff, 0x15, 0, 0, 0, 0][..]] {
        let offset = bytes.len() as u64 - 4;
        for lld in [false, true] {
            assert!(classify_gotpcrel_for(R_X86_64_GOTPCREL, bytes, offset, -4, true, lld) != GotUse::Slot);
            assert!(classify_gotpcrel_for(R_X86_64_GOTPCREL, bytes, offset, -3, true, lld) == GotUse::Slot);
            // Outside code the bytes promise no instruction.
            assert!(classify_gotpcrel_for(R_X86_64_GOTPCREL, bytes, offset, -4, false, lld) == GotUse::Slot);
        }
    }
    let bytes = [0x48, 0x8b, 0x05, 0, 0, 0, 0];
    for lld in [false, true] {
        assert!(classify_gotpcrel_for(R_X86_64_REX_GOTPCRELX, &bytes, 3, -4, true, lld) == GotUse::RelaxMovToLea);
    }
}

#[test]
fn immediate_rewrites_preserve_rex_width_and_extended_destination() {
    use bald_elf_types::{R_X86_64_CODE_4_GOTPCRELX, R_X86_64_GOTPCRELX};
    use bald_x86_got_relax::rewrite_immediate;
    // GNU/LLD immediate encodings: movl $imm,%r9d; subl $imm,%r11d;
    // testl $imm,%r10d; APX movl $imm,%r25d.
    for (rtype, input, expected) in [
        (R_X86_64_REX_GOTPCRELX, vec![0x44, 0x8b, 0x0d], vec![0x41, 0xc7, 0xc1]),
        (R_X86_64_REX_GOTPCRELX, vec![0x44, 0x2b, 0x1d], vec![0x41, 0x81, 0xeb]),
        (R_X86_64_REX_GOTPCRELX, vec![0x44, 0x85, 0x15], vec![0x41, 0xf7, 0xc2]),
        (R_X86_64_CODE_4_GOTPCRELX, vec![0xd5, 0x44, 0x8b, 0x0d], vec![0xd5, 0x11, 0xc7, 0xc1]),
        // A previous instruction ending with a REX-like byte is untouched.
        (R_X86_64_GOTPCRELX, vec![0x44, 0x2b, 0x1d], vec![0x44, 0x81, 0xeb]),
    ] {
        let mut bytes = input;
        let offset = bytes.len();
        bytes.extend_from_slice(&[0; 4]);
        // The last case's preceding byte is outside the classified instruction;
        // classify it separately, just as the scanner does at its boundary.
        let kind = if rtype == R_X86_64_GOTPCRELX {
            GotUse::RelaxAlu32ToImmediate
        } else {
            classify_gotpcrel_for(rtype, &bytes, offset as u64, -4, true, false)
        };
        assert!(kind != GotUse::Slot);
        rewrite_immediate(&mut bytes, offset, kind, rtype);
        assert_eq!(&bytes[..offset], expected);
    }
}
