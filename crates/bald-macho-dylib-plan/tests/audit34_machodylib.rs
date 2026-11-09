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

#[test]
fn implicit_precedence_survives_deduplication_without_changing_load_order() {
    for weak in [false, true] {
        let library = |install: &str, exports: &[&[u8]]| MachoDylib {
            install_name: install.into(),
            exports: exports.iter().map(|name| name.to_vec()).collect(),
            own_exports: exports.len(),
            ..MachoDylib::default()
        };
        let mut implicit = library("/usr/lib/libC.dylib", &[b"_x"]);
        if weak {
            implicit.weak_exports.push(b"_x".to_vec());
        }
        let libraries = vec![
            library("/opt/libA.dylib", &[b"_a"]),
            library("/opt/libA.dylib", &[b"_a"]),
            library("/opt/libB.dylib", &[b"_x"]),
            implicit,
        ];
        let uses = [
            DylibUse::default(),
            DylibUse::default(),
            DylibUse::default(),
            DylibUse { reexport_parent: Some(0), autolinked: true, ..DylibUse::default() },
        ];
        let mut names = NameTable::default();
        let result = plan(libraries, &uses, (&[], &[]), &mut names);
        assert_eq!(
            result.dylibs.iter().map(|library| library.install_name.as_str()).collect::<Vec<_>>(),
            ["/opt/libA.dylib", "/opt/libB.dylib", "/usr/lib/libC.dylib"]
        );
        assert_eq!(result.import_ordinal[&names.find(b"_x").unwrap()].raw(), if weak { 2 } else { 3 });
    }
}
