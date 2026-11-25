use bald_pe_import::{Needed, delay};

/// Severity: wrong-output (delay-import hint). LLD's
/// `DelayLoadContents::create` names each delay-loaded import with
/// `HintNameChunk(extName, 0)`: the hint is 0 whatever the import library's
/// ordinal hint (the regular import table keeps it). Repro: `llvm-lib /def:`
/// with `EXPORTS f @7`, `lld-link ... /delayload:d.dll` -> LLD 23/18
/// `Symbol: f (0)` under DelayImport, bald `f (7)`. End-to-end test:
/// crates/bald/tests/pe_coff_links/lld_link_and_mingw_differential.rs::lld_link_delay_import_hints_are_zero.
/// Offending code: `delay::write`, crates/bald-pe-import/src/delay.rs.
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
