use crate::{GotEntry, GotTable, GotTarget};
use bald_elf_types::Arch;
use bald_input_types::{FileId, GlobalId, SectionRelocationId, SymbolId};

fn sample() -> Vec<GotEntry> {
    (0..64).map(|i| GotEntry::Addr(GotTarget::global(GlobalId::from_u32(i)))).collect()
}

#[test]
fn dense_and_sparse_slots_agree_after_mixed_demands_and_prefixes() {
    let keys = sample();
    let mut dense = GotTable::new(Arch::X86_64);
    let mut sparse = GotTable::new(Arch::X86_64);
    dense.size = 24;
    sparse.size = 24;
    dense.reserve(&keys, 70);
    assert!(dense.global_addr.is_some());
    let global = GotTarget::global(GlobalId::from_u32(3));
    let local = GotTarget::local(FileId::from_usize_unchecked(2), SymbolId::from_u32(4));
    let rare = [
        GotEntry::Addr(local),
        GotEntry::TlsDesc(global),
        GotEntry::AuthAddr(global),
        GotEntry::AuthTlsDesc(local),
        GotEntry::TpOff(global),
        GotEntry::TlsLdIndex,
        GotEntry::Addr(GotTarget::global(GlobalId::from_u32(100))),
    ];
    for key in keys.iter().chain(keys.iter().rev()).chain(rare.iter()).copied() {
        dense.add(key);
        sparse.add(key);
    }
    let addended = GotEntry::AddrAt(FileId::from_usize_unchecked(0), SectionRelocationId::from_usize_unchecked(2, 3));
    for table in [&mut dense, &mut sparse] {
        table.add_address_at(addended, global, 37);
        table.add_address_at(addended, global, 37);
        table.prepend(32);
        table.add(keys[0]);
    }
    assert_eq!(dense.size, sparse.size);
    assert!(dense.entries == sparse.entries);
    assert!(dense.authenticated() == sparse.authenticated());
    for key in keys.iter().chain(rare.iter()).chain([addended].iter()) {
        assert_eq!(dense.get(key), sparse.get(key));
    }
    assert_eq!(dense.address_offset(global, 37).unwrap(), sparse.address_offset(global, 37).unwrap());
    assert_eq!(dense.get(&GotEntry::Addr(GotTarget::global(GlobalId::from_u32(69)))), None);
}

#[test]
fn sparse_global_spaces_and_existing_tables_keep_hashing() {
    let keys = sample();
    let mut sparse = GotTable::new(Arch::X86_64);
    sparse.reserve(&keys, 1_000_000);
    assert!(sparse.global_addr.is_none());
    sparse.add(keys[0]);
    sparse.reserve(&keys, 64);
    assert!(sparse.global_addr.is_none());
    assert_eq!(sparse.get(&keys[0]), Some(&0));
    let mut mixed = GotTable::new(Arch::X86_64);
    let mut mixed_keys = keys;
    mixed_keys[0] = GotEntry::TlsLdIndex;
    mixed.reserve(&mixed_keys, 64);
    assert!(mixed.global_addr.is_none());
}

#[test]
fn moderately_dense_tables_keep_the_same_byte_bound_and_slot_layout() {
    let keys = sample();
    let globals = keys.len() * 4;
    let mut dense = GotTable::new(Arch::Riscv64);
    let mut sparse = GotTable::new(Arch::Riscv64);
    dense.reserve(&keys, globals);
    assert_eq!(dense.global_addr.as_ref().unwrap().len() * std::mem::size_of::<u64>(), keys.len() * 32);
    let overflow = GotEntry::Addr(GotTarget::global(GlobalId::from_usize_unchecked(globals + 1)));
    for table in [&mut dense, &mut sparse] {
        for key in keys.iter().chain(keys.iter().rev()).copied().chain([overflow]) {
            table.add(key);
        }
        table.prepend(8);
    }
    assert_eq!(dense.size, sparse.size);
    assert!(dense.entries == sparse.entries);
    for key in keys.iter().chain([overflow].iter()) {
        assert_eq!(dense.get(key), sparse.get(key));
    }
    for global in keys.len()..globals {
        assert_eq!(dense.get(&GotEntry::Addr(GotTarget::global(GlobalId::from_usize_unchecked(global)))), None);
    }
    let mut too_sparse = GotTable::new(Arch::Riscv64);
    too_sparse.reserve(&keys, globals + 1);
    assert!(too_sparse.global_addr.is_none());
}

#[test]
fn aligned_boundary_prefixes_preserve_zero_slots_and_missing_cells() {
    let keys = sample();
    for arch in [Arch::X86, Arch::X86_64] {
        let mut dense = GotTable::new(arch);
        let mut sparse = GotTable::new(arch);
        dense.reserve(&keys, keys.len() * 4);
        for table in [&mut dense, &mut sparse] {
            table.add(keys[0]);
            table.add(keys[63]);
        }
        assert_eq!(dense.get(&keys[0]), Some(&0));
        let end = !(dense.word - 1);
        let prefix = end - dense.size;
        dense.prepend(prefix);
        sparse.prepend(prefix);
        assert_eq!(dense.size, end);
        assert_eq!(dense.size, sparse.size);
        assert!(dense.entries == sparse.entries);
        assert_eq!(dense.get(&keys[0]), Some(&prefix));
        assert_eq!(dense.get(&keys[63]), Some(&(end - dense.word)));
        assert_eq!(dense.get(&keys[1]), None);
        assert_eq!(dense.get(&keys[0]), sparse.get(&keys[0]));
        assert_eq!(dense.get(&keys[63]), sparse.get(&keys[63]));
    }
}

#[test]
fn ppc32_header_reordering_preserves_dense_and_sparse_offsets() {
    let keys = sample();
    let mut dense = GotTable::new(Arch::Ppc32);
    let mut sparse = GotTable::new(Arch::Ppc32);
    dense.reserve(&keys, keys.len() * 4);
    for table in [&mut dense, &mut sparse] {
        table.size = 4;
        for &key in &keys {
            table.add(key);
        }
        table.arrange_ppc32();
    }
    assert_eq!(dense.size, sparse.size);
    assert_eq!(dense.ppc32_base, sparse.ppc32_base);
    assert!(dense.entries == sparse.entries);
    for key in &keys {
        assert_eq!(dense.get(key), sparse.get(key));
    }
    assert_eq!(dense.get(&GotEntry::Addr(GotTarget::global(GlobalId::from_u32(200)))), None);
}
