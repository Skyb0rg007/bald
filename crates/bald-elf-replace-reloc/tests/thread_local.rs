use bald_elf_replace_reloc::{Context, Target, apply};
use bald_elf_types::{R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_TPOFF64};

/// A full link writes `x@dtpoff` in data from the TLS block's start, which a
/// patch is not given: it declines rather than write a thread-pointer
/// offset. Code keeps it, and `x@tpoff` anywhere is the thread-pointer one.
#[test]
fn dtpoff_in_data_declines_and_tpoff_is_from_the_thread_pointer() {
    let context = Context { thread_pointer: Some(0x3010), pie: true, shared: false, relax: true, lld: false };
    let target = Target { address: 0x3004, ..Target::default() };
    for kind in [R_X86_64_DTPOFF32, R_X86_64_DTPOFF64] {
        let mut field = [0u8; 8];
        assert!(apply(&mut field, 0x4000, false, (kind, 0, 0), &target, &context).is_err(), "{kind}");
        assert_eq!(field, [0; 8]);
    }
    let mut field = [0u8; 8];
    assert_eq!(apply(&mut field, 0x4000, true, (R_X86_64_DTPOFF64, 0, 0), &target, &context), Ok(None));
    assert_eq!(i64::from_le_bytes(field), -12);
    let mut field = [0u8; 8];
    assert_eq!(apply(&mut field, 0x4000, false, (R_X86_64_TPOFF64, 0, 4), &target, &context), Ok(None));
    assert_eq!(i64::from_le_bytes(field), -8);
}
