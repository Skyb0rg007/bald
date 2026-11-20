use bald_elf_replace_reloc::{Context, Paired, Target};
use bald_elf_replace_reloc_riscv64::apply;
use bald_elf_types::{R_RISCV_SET32, R_RISCV_SUB32};

#[test]
fn set_sub_pairs_retain_differences_across_signed_and_word_boundaries() {
    for lld in [false, true] {
        let context = Context { pie: false, shared: false, relax: false, lld, thread_pointer: None };
        for (high, low, expected) in
            [(0x80001004, 0x80001000, 4u32), (0x180001004, 0x180001000, 4), (0, 1, u32::MAX), (u64::MAX, 0, u32::MAX)]
        {
            let mut bytes = [0xa5; 8];
            let high = Target { address: high, ..Target::default() };
            let low = Target { address: low, ..Target::default() };
            let paired = Paired::default();
            assert_eq!(apply(&mut bytes, 0, (R_RISCV_SET32, 2, 0), &high, &context, &paired).unwrap(), None);
            assert_eq!(apply(&mut bytes, 0, (R_RISCV_SUB32, 2, 0), &low, &context, &paired).unwrap(), None);
            assert_eq!(&bytes[2..6], &expected.to_le_bytes());
            assert_eq!(&bytes[..2], &[0xa5; 2]);
            assert_eq!(&bytes[6..], &[0xa5; 2]);
        }
    }
}
