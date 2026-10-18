use super::field_fits;
use bald_elf_types::{R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_64};

#[test]
fn relocation_fields_reject_wrapping_offsets() {
    for rtype in [R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_64] {
        for off in [usize::MAX, usize::MAX - 1, usize::MAX - 3, usize::MAX - 7] {
            assert!(!field_fits(&[0; 16], off, rtype), "{rtype}: {off}");
        }
    }
}

#[test]
fn relocation_fields_accept_exact_width_at_section_end() {
    for (rtype, width) in [
        (R_X86_64_8, 1),
        (R_X86_64_16, 2),
        (R_X86_64_32, 4),
        (R_X86_64_64, 8),
    ] {
        assert!(field_fits(&[0; 16], 16 - width, rtype));
        assert!(!field_fits(&[0; 16], 17 - width, rtype));
        assert!(!field_fits(&[], 0, rtype));
        assert!(!field_fits(&[0; 16], 17, rtype));
    }
}
