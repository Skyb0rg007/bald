use bald_elf_types::{EM_PPC64, EM_RISCV, EM_X86_64};
use bald_layout_default_names::small_rank;

#[test]
fn lld_riscv_small_data_stays_between_data_and_bss() {
    let rank = |name: &[u8], input| small_rank(name, EM_RISCV, true, input);
    assert!(rank(b".data", 35) < rank(b".sdata", 35));
    assert!(rank(b".sdata", 35) < rank(b".sbss", 40));
    assert!(rank(b".sbss", 40) < rank(b".bss", 40));
    for machine in [EM_X86_64, EM_PPC64] {
        assert_eq!(small_rank(b".sdata", machine, true, 35), 140);
        assert_eq!(small_rank(b".sbss", machine, true, 40), 160);
    }
    assert_eq!(small_rank(b".sbss", EM_RISCV, false, 40), 156);
}
