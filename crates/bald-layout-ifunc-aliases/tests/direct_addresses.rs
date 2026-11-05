use bald_elf_types::Arch;
use bald_got_types::GotTarget;
use bald_input_types::{FileId, GlobalId, SymbolId};
use bald_layout_ifunc_aliases::{resolver_got, retain_direct, split_direct_slots};
use bald_layout_types::IpltTable;

fn global(index: u32) -> GotTarget {
    GotTarget::global(GlobalId::from_u32(index))
}

fn valid_keys(iplt: &IpltTable) {
    for (index, key) in iplt.keys.iter().enumerate() {
        assert_eq!(iplt.slots[key].index(), index);
    }
}

#[test]
fn directly_addressed_aliases_get_distinct_stubs_in_first_demand_order() {
    let base = global(0);
    let alias = global(1);
    let unrelated = global(2);
    let indirect = global(3);
    for order in [[base, alias], [alias, base]] {
        let mut iplt = IpltTable::default();
        assert!(iplt.try_add(base));
        assert!(iplt.try_add(unrelated));
        let old_slot = iplt.slots[&base];
        iplt.slots.insert(alias, old_slot);
        iplt.slots.insert(indirect, old_slot);
        assert!(split_direct_slots(&mut iplt, &order));
        retain_direct(&mut iplt, order.into_iter().collect());
        assert!(iplt.keys == [order[0], unrelated, order[1]]);
        assert_eq!(iplt.slots[&order[0]], old_slot);
        assert_ne!(iplt.slots[&order[0]], iplt.slots[&order[1]]);
        assert_eq!(iplt.slots[&indirect], old_slot);
        assert!(iplt.canonical == order.into_iter().collect());
        assert!(!iplt.canonical.contains(&indirect));
        valid_keys(&iplt);
    }
}

#[test]
fn one_direct_spelling_does_not_canonicalize_its_resolver_only_alias() {
    let base = global(0);
    let alias = GotTarget::local(FileId::from_u32(0), SymbolId::from_u32(1));
    for directly_used in [base, alias] {
        let mut iplt = IpltTable::default();
        assert!(iplt.try_add(base));
        iplt.slots.insert(alias, iplt.slots[&base]);
        let before = (iplt.slots.clone(), iplt.keys.clone());
        assert!(split_direct_slots(&mut iplt, &[directly_used]));
        retain_direct(&mut iplt, [directly_used].into_iter().collect());
        assert!(iplt.canonical == [directly_used].into_iter().collect());
        assert!((iplt.slots, iplt.keys) == before);
    }
}

#[test]
fn independent_groups_and_repeated_demands_keep_slot_keys_consistent() {
    let groups = [[global(0), global(1)], [global(2), global(3)]];
    let mut iplt = IpltTable::default();
    for group in groups {
        assert!(iplt.try_add(group[0]));
        iplt.slots.insert(group[1], iplt.slots[&group[0]]);
    }
    let direct = [groups[1][1], groups[0][1], groups[0][0], groups[0][0], groups[1][0], groups[0][1]];
    assert!(split_direct_slots(&mut iplt, &direct));
    retain_direct(&mut iplt, direct.into_iter().collect());
    assert!(iplt.keys == [groups[0][1], groups[1][1], groups[0][0], groups[1][0]]);
    assert_eq!(iplt.canonical.len(), 4);
    valid_keys(&iplt);
}

#[test]
fn absent_direct_demands_preserve_facts_and_allocate_no_canonical_table() {
    let mut empty = IpltTable::default();
    assert!(split_direct_slots(&mut empty, &[]));
    retain_direct(&mut empty, Default::default());
    assert_eq!(empty.canonical.capacity(), 0);
    let mut populated = IpltTable::default();
    assert!(populated.try_add(global(0)));
    populated.canonical.insert(global(0));
    let before = (populated.slots.clone(), populated.keys.clone(), populated.canonical.clone());
    assert!(split_direct_slots(&mut populated, &[]));
    retain_direct(&mut populated, Default::default());
    assert!((populated.slots, populated.keys, populated.canonical) == before);
}

#[test]
fn fixed_x64_resolver_got_depends_on_gnu_canonical_demand_not_pic_codegen() {
    assert!(resolver_got(Arch::X86_64, false, false, false));
    assert!(!resolver_got(Arch::X86_64, false, false, true));
    // LLD's canonical symbols have already been excluded by `is_ifunc`.
    for pic in [false, true] {
        assert!(resolver_got(Arch::X86_64, true, pic, false));
        assert!(resolver_got(Arch::X86_64, false, pic, false));
    }
    assert!(!resolver_got(Arch::X86, false, false, false));
    for arch in [Arch::Aarch64, Arch::Riscv32, Arch::Riscv64] {
        assert!(resolver_got(arch, true, false, false));
        assert!(resolver_got(arch, false, false, false));
        assert!(!resolver_got(arch, false, false, true));
    }
}
