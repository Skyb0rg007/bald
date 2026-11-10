use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS, SHT_RELA};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::GlobalId;
use bald_layout_script_types::OutSecs;
use bald_layout_types::PltSections;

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
    let mut sections = OutSecs::default();
    let code = sections.get_payload_sec(b".plt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
    sections.secs[code].size = 16;
    let table = sections.get_payload_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    sections.secs[table].size = 24;
    let relocations = sections.get_payload_sec(b".rela.plt", SHF_ALLOC, SHT_RELA);
    let plt = PltSections {
        lazy: None,
        code,
        got: table,
        relocations,
        header_size: 16,
        entry_size: 16,
        ibt: false,
        header_ibt: false,
        pac: false,
        retpoline: false,
        thumb: false,
        tlsdesc: false,
    };
    let count = bald_tlsdesc::count(&got, Arch::X86_64, false, true);
    let plan = bald_tlsdesc::configure(&mut got, &mut sections, Some(plt), count, Arch::X86_64, false).unwrap();
    assert_eq!(got.size, 24, "two ordinary words plus the protected resolver word");
    assert_eq!(got.tlsdesc_count, 2);
    assert_eq!(got.offset_of(entries[0]).unwrap(), 0);
    assert_eq!(got.offset_of(entries[2]).unwrap(), 8);
    assert_eq!(plan.count, 2);
    assert_eq!(sections.secs[table].size, 24 + 32, "the two descriptor pairs follow the PLT header words");
    let original = std::sync::Arc::new(got);
    let original_entries = original.entries.clone();
    let mut got = original.clone();
    assert!(std::sync::Arc::ptr_eq(&original, &got));
    sections.secs[table].addr = 0x1000 - 24;
    bald_tlsdesc::rebase(std::sync::Arc::make_mut(&mut got), &plan, &sections.secs, 0x2000);
    assert!(!std::sync::Arc::ptr_eq(&original, &got));
    assert!(original.entries == original_entries, "rebasing a retry must not mutate the retained snapshot");
    for (entry, offset) in original_entries {
        assert_eq!(original.offset_of(entry).unwrap(), offset);
    }
    for (entry, address) in [(entries[1], 0x1000), (entries[3], 0x1010)] {
        assert_eq!(0x2000u64.wrapping_add(got.offset_of(entry).unwrap()), address);
        assert!(got.entries.iter().any(|&(key, offset)| key == entry && offset == got.offset_of(entry).unwrap()));
    }
    assert_eq!(got.offset_of(entries[2]).unwrap(), 8);
}
