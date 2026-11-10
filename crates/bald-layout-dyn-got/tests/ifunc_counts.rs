use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;
use bald_layout_dyn_got::count_ifunc_got_relocations;
use bald_layout_types::IpltTable;
use bald_reloc_scan::{GF_BASE_REL, GF_IFUNC};

#[test]
fn ppc_resolver_slots_distinguish_replacement_and_additional_records() {
    let ids = [GlobalId::from_u32(0), GlobalId::from_u32(1), GlobalId::from_u32(2)];
    let mut got = GotTable::new(Arch::Ppc32);
    let mut iplt = IpltTable::default();
    for id in ids {
        let target = GotTarget::global(id);
        got.add(GotEntry::Addr(target));
        assert!(iplt.try_add(target));
        iplt.resolver_words.insert(target);
    }
    // Plain protected exports lose BASE_REL in finalization. Their GOT
    // resolver record is additional; locally bound entries replace RELATIVE.
    let flags = [GF_IFUNC, GF_IFUNC | GF_BASE_REL, GF_IFUNC | GF_BASE_REL];
    assert_eq!(count_ifunc_got_relocations(Arch::Ppc32, &[], (&flags, &iplt), &got, None), (2, 3));
    // GLOB_DAT already fills the third slot: never double-write it, including
    // when another dependency leaves its cached BASE_REL bit set.
    assert_eq!(count_ifunc_got_relocations(Arch::Ppc32, &[], (&flags, &iplt), &got, Some(&ids[2..])), (1, 2));
    // The pre-existing ELFv1 route counts only base-relative IFUNC slots.
    assert_eq!(count_ifunc_got_relocations(Arch::Ppc64V1, &[], (&flags, &iplt), &got, None), (2, 2));
    iplt.resolver_words.clear();
    assert_eq!(count_ifunc_got_relocations(Arch::Ppc32, &[], (&flags, &iplt), &got, None), (0, 0));
}
