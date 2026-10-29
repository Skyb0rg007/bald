use bald_elf_types::{R_X86_64_GOTPCREL, R_X86_64_REX_GOTPCRELX};
use bald_x86_got_relax::{GotUse, classify_gotpcrel_for};
#[test]
fn only_bfd_relaxes_complete_legacy_load_and_call_instructions() {
    for bytes in [
        &[0x48, 0x8b, 0x05, 0, 0, 0, 0][..],
        &[0xff, 0x15, 0, 0, 0, 0][..],
    ] {
        let offset = bytes.len() as u64 - 4;
        assert!(
            classify_gotpcrel_for(R_X86_64_GOTPCREL, bytes, offset, -4, true, false)
                != GotUse::Slot
        );
        assert!(
            classify_gotpcrel_for(R_X86_64_GOTPCREL, bytes, offset, -4, true, true) == GotUse::Slot
        );
        assert!(
            classify_gotpcrel_for(R_X86_64_GOTPCREL, bytes, offset, -3, true, false)
                == GotUse::Slot
        );
    }
    let bytes = [0x48, 0x8b, 0x05, 0, 0, 0, 0];
    for lld in [false, true] {
        assert!(
            classify_gotpcrel_for(R_X86_64_REX_GOTPCRELX, &bytes, 3, -4, true, lld)
                == GotUse::RelaxMovToLea
        );
    }
}
