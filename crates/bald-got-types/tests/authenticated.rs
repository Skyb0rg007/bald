use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileId, GlobalId, SymbolId};
use std::hash::{Hash, Hasher};
#[test]
fn authenticated_slots_do_not_alias_ordinary_slots_for_the_same_symbol() {
    let target = GotTarget::Global(GlobalId::from_u32(7));
    let mut got = GotTable::new(Arch::Aarch64);
    for entry in [
        GotEntry::Addr(target),
        GotEntry::AuthAddr(target),
        GotEntry::TlsDesc(target),
        GotEntry::AuthTlsDesc(target),
    ] {
        got.add(entry);
        got.add(entry);
    }
    assert_eq!(got.size, 48);
    assert_eq!(got.offset_of(GotEntry::Addr(target)).unwrap(), 0);
    assert_eq!(got.offset_of(GotEntry::AuthAddr(target)).unwrap(), 8);
    assert_eq!(got.offset_of(GotEntry::TlsDesc(target)).unwrap(), 16);
    assert_eq!(got.offset_of(GotEntry::AuthTlsDesc(target)).unwrap(), 32);
    assert!(
        got.authenticated()
            == [
                (GotEntry::AuthAddr(target), 8),
                (GotEntry::AuthTlsDesc(target), 32)
            ]
    );
    assert_eq!(got.import_slot_count(&[GlobalId::from_u32(7)]), 1);
    assert!(got.address_entry(GotEntry::AuthAddr(target)).is_none());
    assert_eq!(std::mem::size_of::<GotEntry>(), 16);
}
#[derive(Default)]
struct Words(Vec<u64>);
impl Hasher for Words {
    fn finish(&self) -> u64 {
        0
    }
    fn write(&mut self, _: &[u8]) {
        panic!("GOT keys must use word hashing")
    }
    fn write_u64(&mut self, v: u64) {
        self.0.push(v)
    }
    fn write_u32(&mut self, v: u32) {
        self.0.push(u64::from(v))
    }
}
#[test]
fn ordinary_hash_words_remain_stable_when_authentication_kinds_are_added() {
    let t = GotTarget::Global(GlobalId::from_u32(7));
    for (entry, tag) in [
        (GotEntry::Addr(t), 0),
        (GotEntry::TpOff(t), 2),
        (GotEntry::TlsDesc(t), 6),
        (GotEntry::AuthAddr(t), 10),
        (GotEntry::AuthTlsDesc(t), 11),
    ] {
        let mut words = Words::default();
        entry.hash(&mut words);
        assert_eq!(words.0, [(tag << 32) | 7]);
    }
    let t = GotTarget::Local(FileId::from_u32(1), SymbolId::from_u32(2));
    let mut got = GotTable::new(Arch::Aarch64Be);
    got.add(GotEntry::AuthAddr(t));
    got.add(GotEntry::Addr(t));
    assert_eq!(got.size, 16);
    assert_eq!(got.authenticated().len(), 1);
}
