use bald_macho_driver_dylibs::{find_reexport_fallback, find_reexport_search};
use bald_macho_driver_paths::Search;
use bald_macho_types::CPU_TYPE_X86_64;
use std::path::{Path, PathBuf};

#[test]
fn basename_search_keeps_directory_order_and_framework_versions() {
    let search = Search {
        syslibroot: &None,
        dylibs_first: true,
        no_defaults: true,
        print: false,
    };
    let libraries = [PathBuf::from("one"), PathBuf::from("two")];
    let found = find_reexport_search("/missing/libC.dylib", &libraries, &[], &search, |p| {
        p == Path::new("one/libC.dylib") || p == Path::new("two/libC.tbd")
    });
    assert_eq!(found, Some(PathBuf::from("one/libC.dylib")));
    let found = find_reexport_search(
        "/opt/Foo.framework/Versions/A/Foo",
        &[],
        &libraries,
        &search,
        |p| p == Path::new("two/Foo.framework/Versions/A/Foo.tbd"),
    );
    assert_eq!(
        found,
        Some(PathBuf::from("two/Foo.framework/Versions/A/Foo.tbd"))
    );
}

#[test]
fn stub_rpaths_filter_targets_and_expand_loader_path() {
    let stub = br#"{"tapi_tbd_version":5,"main_library":{"rpaths":[{"targets":["arm64-macos"],"paths":["bad"]},{"targets":[],"paths":["empty"]},{"targets":["x86_64-macos"],"paths":["@loader_path/deps"]}]}}"#;
    for target in ["x86_64-macos", "arm64-macos", "x86_64-ios"] {
        let found = find_reexport_fallback(
            &None,
            "@rpath/libB.dylib",
            (Path::new("stubs/libA.tbd"), stub, CPU_TYPE_X86_64, None),
            None,
            Some(target),
            |p| p == Path::new("stubs/deps/libB.dylib"),
        );
        assert_eq!(found.is_some(), target == "x86_64-macos");
    }
}
