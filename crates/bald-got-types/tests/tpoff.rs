use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, GlobalId, SectionRelocationId};

#[test]
fn thread_module_and_address_addends_are_distinct_and_deduplicated() {
    let mut table = GotTable::new(Arch::Ppc64);
    let file = FileId::from_u32(0);
    let target = GotTarget::Global(GlobalId::from_u32(1));
    let site = |i| SectionRelocationId::from_usize_unchecked(1, i);
    table.add(GotEntry::TpOff(target));
    table.add_address_at(GotEntry::AddrAt(file, site(1)), target, 8);
    table.add_dtpoff_at(GotEntry::DtpOffAt(file, site(2)), target, 8);
    table.add_tpoff_at(GotEntry::TpOffAt(file, site(3)), target, 8);
    table.add_tpoff_at(GotEntry::TpOffAt(file, site(4)), target, 8);
    table.add_tpoff_at(GotEntry::TpOffAt(file, site(5)), target, -8);
    assert_eq!(table.size, 40);
    assert_eq!(table.tpoff_offset(target, 0).unwrap(), 0);
    assert_eq!(table.address_offset(target, 8).unwrap(), 8);
    assert_eq!(table.dtpoff_offset(target, 8).unwrap(), 16);
    assert_eq!(table.tpoff_offset(target, 8).unwrap(), 24);
    assert_eq!(table.tpoff_offset(target, -8).unwrap(), 32);
    assert!(table.tpoff_entry(table.entries[3].0) == Some((target, 8)));
    assert_eq!(std::mem::size_of::<GotEntry>(), 16);
}
