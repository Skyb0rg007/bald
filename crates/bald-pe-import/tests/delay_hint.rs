use bald_pe_import::{Needed, delay};

/// LLD's `DelayLoadContents::create` writes every delay-import hint as 0,
/// whatever the import library's ordinal hint.
#[test]
fn delay_load_hint_name_entries_have_hint_zero() {
    let needed = vec![Needed {
        dll: "d.dll".to_owned().into(),
        symbol: "f".to_owned().into(),
        name: "f".to_owned().into(),
        hint: 7,
        by_ordinal: false,
    }];
    let plan = delay::plan(&needed, false, false).unwrap();
    let data_rva = 0x200000;
    let written = delay::write(&plan, (0x1000, 0x100000), data_rva, 0x300000, 0x10000000, 0x400000).unwrap();
    // The hint/name entry: a 2-byte hint, then "f" and its terminator.
    assert!(!written.data.windows(4).any(|w| w == [7, 0, b'f', 0]), "delay-load hint must be 0, not the ordinal hint");
    assert!(written.data.windows(4).any(|w| w == [0, 0, b'f', 0]));
}
