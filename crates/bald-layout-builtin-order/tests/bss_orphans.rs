use bald_elf_types::{EM_RISCV, EM_X86_64, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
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
        sort(&sections, &mut order, false, Some(false), EM_X86_64);
        assert_eq!(order.map(OutputSectionId::index), [2, inputs[0], inputs[1]]);
        // A small-BSS backend still places its real .sbss statement before .bss.
        let mut order = inputs.map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut order, false, Some(false), EM_RISCV);
        assert_eq!(order.map(OutputSectionId::index), [0, 2, 1]);
    }
}

#[test]
fn x86_insert_places_orphan_sdata_after_data_but_before_data1() {
    let mut sections = [b".sdata".as_slice(), b".data1", b".data"]
        .map(|name| empty_section(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS));
    for section in &mut sections {
        section.rank = if section.name.as_ref() == b".data" { 36 } else { 37 };
    }
    for (machine, expected) in [(EM_X86_64, [2, 0, 1]), (EM_RISCV, [2, 1, 0])] {
        let mut order = [0, 1, 2].map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut order, false, Some(false), machine);
        assert_eq!(order.map(OutputSectionId::index), expected);
    }
}

#[test]
fn eager_aarch64_ifunc_slots_follow_the_got_anchor() {
    let mut sections =
        [b".igot".as_slice(), b".got"].map(|name| empty_section(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS));
    for section in &mut sections {
        section.rank = 34;
    }
    sections[0].size = 0x2000;
    sections[1].size = 8;
    for lld in [false, true] {
        let mut order = [0, 1].map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut order, lld, None, bald_elf_types::EM_AARCH64);
        assert_eq!(order.map(OutputSectionId::index), [1, 0]);
        let mut ordinary = [0, 1].map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut ordinary, lld, None, EM_X86_64);
        assert_eq!(ordinary.map(OutputSectionId::index), [0, 1]);
    }
}

#[test]
fn ppc64_eager_insert_moves_only_the_default_slot_table_ahead_of_got() {
    let mut sections = [b".dynamic".as_slice(), b".plt", b".got", b".data"]
        .map(|name| empty_section(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS));
    for (section, rank) in sections.iter_mut().zip([34, 35, 34, 36]) {
        section.rank = rank;
    }
    for (insert, expected) in [(None, [0, 2, 1, 3]), (Some(false), [0, 2, 1, 3]), (Some(true), [0, 1, 2, 3])] {
        let mut order = [3, 2, 1, 0].map(OutputSectionId::from_usize_unchecked);
        sort(&sections, &mut order, false, insert, bald_elf_types::EM_PPC64);
        assert_eq!(order.map(OutputSectionId::index), expected, "{insert:?}");
    }
}
