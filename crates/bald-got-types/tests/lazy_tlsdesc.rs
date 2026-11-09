use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;

#[test]
fn lazy_descriptors_move_without_holes_or_changing_other_got_lookups() {
    let target = |n| GotTarget::Global(GlobalId::from_usize_unchecked(n));
    let entries = [
        GotEntry::Addr(target(0)),
        GotEntry::TlsDesc(target(1)),
        GotEntry::TpOff(target(2)),
        GotEntry::TlsDesc(target(3)),
    ];
    let mut got = GotTable::new(Arch::X86_64);
    for entry in entries {
        got.add(entry);
    }
    got.separate_tlsdesc(true);
    assert_eq!(got.size, 24, "two ordinary words plus the protected resolver word");
    assert_eq!(got.tlsdesc_count, 2);
    assert_eq!(got.offset_of(entries[0]).unwrap(), 0);
    assert_eq!(got.offset_of(entries[2]).unwrap(), 8);
    let delta = 0x1000u64.wrapping_sub(0x2000);
    got.relocate_tlsdesc(delta);
    for (entry, address) in [(entries[1], 0x1000), (entries[3], 0x1010)] {
        assert_eq!(0x2000u64.wrapping_add(got.offset_of(entry).unwrap()), address);
        assert!(got.entries.iter().any(|&(key, offset)| key == entry && offset == got.offset_of(entry).unwrap()));
    }
    assert_eq!(got.offset_of(entries[2]).unwrap(), 8);
}
