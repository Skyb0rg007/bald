use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, GlobalId, SectionRelocationId};

#[test]
fn address_and_tls_addends_do_not_share_slots() {
    let mut got = GotTable::new(Arch::Ppc64);
    let target = GotTarget::global(GlobalId::from_u32(0));
    let site = |ordinal| SectionRelocationId::from_usize_unchecked(1, ordinal);
    let file = FileId::from_u32(0);
    got.add(GotEntry::Addr(target));
    got.add(GotEntry::DtpOff(target));
    got.add_address_at(GotEntry::AddrAt(file, site(0)), target, 8);
    got.add_dtpoff_at(GotEntry::DtpOffAt(file, site(1)), target, 8);
    got.add_dtpoff_at(GotEntry::DtpOffAt(file, site(2)), target, 8);
    assert_eq!(got.size, 32);
    assert_eq!(got.address_offset(target, 0).unwrap(), 0);
    assert_eq!(got.dtpoff_offset(target, 0).unwrap(), 8);
    assert_eq!(got.address_offset(target, 8).unwrap(), 16);
    assert_eq!(got.dtpoff_offset(target, 8).unwrap(), 24);
    assert_eq!(got.import_slot_count(&[GlobalId::from_u32(0)]), 2);
    assert_eq!(std::mem::size_of::<GotEntry>(), 16);
}
