use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;

#[test]
fn signed_and_unsigned_slots_are_distinct_and_only_unsigned_slots_count_as_plain_imports() {
    let global = GlobalId::from_u32(3);
    let target = GotTarget::Global(global);
    let mut got = GotTable::new(Arch::Aarch64);
    got.add(GotEntry::AuthAddr(target));
    assert_eq!(got.import_slot_count(&[global]), 0);
    got.add(GotEntry::Addr(target));
    got.add(GotEntry::TlsDesc(target));
    got.add(GotEntry::AuthTlsDesc(target));
    assert_eq!(got.import_slot_count(&[global]), 1);
    assert_eq!(got.size, 48);
    assert_eq!(got.entries.len(), 4);
    assert_eq!(got.authenticated().len(), 2);
    assert_ne!(
        got.offset_of(GotEntry::Addr(target)).unwrap(),
        got.offset_of(GotEntry::AuthAddr(target)).unwrap()
    );
    assert_ne!(
        got.offset_of(GotEntry::TlsDesc(target)).unwrap(),
        got.offset_of(GotEntry::AuthTlsDesc(target)).unwrap()
    );
    assert!(got.address_entry(GotEntry::AuthAddr(target)).is_none());
    assert!(got.tpoff_entry(GotEntry::AuthTlsDesc(target)).is_none());
    assert!(got.dtpoff_entry(GotEntry::AuthAddr(target)).is_none());
    assert_eq!(std::mem::size_of::<GotEntry>(), 16);
    got.prepend(24);
    assert_eq!(got.size, 72);
    for &(entry, offset) in got.authenticated() {
        assert!(offset >= 24);
        assert_eq!(got.offset_of(entry).unwrap(), offset);
        assert!(got.entries.contains(&(entry, offset)));
    }
}
