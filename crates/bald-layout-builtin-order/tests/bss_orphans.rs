use bald_elf_types::{EM_RISCV, EM_X86_64, SHF_ALLOC, SHF_WRITE, SHT_NOBITS};
use bald_layout_builtin_order::sort;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_section_init::empty_section;

#[test]
fn insert_order_preserves_nobits_orphan_encounter_order_after_bss() {
    let mut sections =
        [b".sbss".as_slice(), b".orphan", b".bss"].map(|name| empty_section(name, SHF_ALLOC | SHF_WRITE, SHT_NOBITS));
    for section in &mut sections {
        section.rank = 40;
    }
    for inputs in [[0, 1, 2], [1, 0, 2]] {
        let mut order = inputs.map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut order, false, true, EM_X86_64);
        assert_eq!(order.map(OutputSectionId::index), [2, inputs[0], inputs[1]]);
        // A small-BSS backend still places its real .sbss statement before .bss.
        let mut order = inputs.map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut order, false, true, EM_RISCV);
        assert_eq!(order.map(OutputSectionId::index), [0, 2, 1]);
    }
}
