//! Audit 34 (round 2) dylib-ordinal regressions.

use bald_macho_core::DylibUse;
use bald_macho_dylib::MachoDylib;
use bald_macho_dylib_plan::plan;
use bald_macho_names::NameTable;

/// Severity: wrong-output (binds an import to a different library).
/// Input: two dylibs as the driver hands them over.
///
/// ld64 (`InputFiles::searchLibraries`, each dylib's `containsOrReExports`)
/// and ld64.lld 23 (`SymbolTable::addDylib`, first dylib wins) resolve an
/// import to the first library in load order that exports it, counting
/// what that library re-exports. With `libA.tbd` (re-exporting a private
/// `/opt/libC.dylib` that exports `_x`) before `libB.tbd` (exporting `_x`
/// itself), ld64.lld binds `_x` to libA. bald gives every library's own
/// exports priority over every library's re-exports, so `_x` binds to the
/// later libB. The pass was meant for a library that is both re-exported
/// and linked directly (its own load command wins), but it also reorders
/// unrelated libraries. `crates/bald-macho-dylib-plan/src/lib.rs`, `plan`
/// (the `for reexported in [false, true]` passes).
#[test]
fn earlier_library_reexport_wins_over_later_direct_export() {
    let reexporter = MachoDylib {
        install_name: "/opt/libA.dylib".into(),
        exports: vec![b"_a".to_vec(), b"_x".to_vec()],
        own_exports: 1,
        compatibility_version: 0x1_0000,
        current_version: 0x1_0000,
        ..MachoDylib::default()
    };
    let direct = MachoDylib {
        install_name: "/opt/libB.dylib".into(),
        exports: vec![b"_x".to_vec()],
        own_exports: 1,
        compatibility_version: 0x1_0000,
        current_version: 0x1_0000,
        ..MachoDylib::default()
    };
    let mut names = NameTable::default();
    let result = plan(vec![reexporter, direct], &[DylibUse::default(), DylibUse::default()], (&[], &[]), &mut names);
    let x = names.find(b"_x").unwrap();
    assert_eq!(result.import_ordinal[&x].raw(), 1, "`_x` comes from the first library, libA, through its re-export");
}
