use bald_macho_tbd_syntax::{matches_legacy_platform, matches_platform, matches_target, tbd_records, tbd_unquote};

#[test]
fn qualified_targets_and_legacy_platforms() {
    assert!(matches_target("arm64-macos", "arm64-macos"));
    assert!(!matches_target("arm64-macos", "arm64-ios"));
    assert!(!matches_target("arm64-ios", "arm64-ios-simulator"));
    assert!(matches_target("x86_64-macos", "x86_64"));
    assert!(matches_platform("macos", "macosx"));
    assert!(matches_platform("macos", "zippered"));
    assert!(matches_platform("maccatalyst", "zippered"));
    assert!(!matches_platform("ios-simulator", "ios"));
    assert!(!matches_platform("macos", "ios"));
    for platform in ["ios", "tvos", "watchos"] {
        assert!(!matches_legacy_platform(&format!("arm64-{platform}-simulator"), platform));
        assert!(matches_legacy_platform(&format!("x86_64-{platform}-simulator"), platform));
        assert!(!matches_legacy_platform(&format!("x86_64-{platform}"), platform));
    }
}

#[test]
fn reordering_entry_metadata_preserves_sibling_scope_and_quoted_scalars() {
    let source = "exports:\n  - symbols: [ '_has,#:punctuation' ]\n    targets: [ arm64-ios ]\n  - targets: [ arm64-macos ]\n    symbols: [ _ok ]\n";
    let records: Vec<_> = tbd_records(source).collect();
    assert_eq!(records[1], "  - targets: [ arm64-ios ]");
    assert_eq!(records[2].trim(), "symbols: [ '_has,#:punctuation' ]");
    assert_eq!(records[3], "  - targets: [ arm64-macos ]");
    assert_eq!(records[4], "    symbols: [ _ok ]");
}

#[test]
fn fast_ascii_scalars_preserve_quoted_and_unicode_edges() {
    assert_eq!(tbd_unquote("  _name  "), "_name");
    assert_eq!(tbd_unquote("  '_name space'  "), "_name space");
    assert_eq!(tbd_unquote("\u{a0}_name\u{a0}"), "_name");
    assert_eq!(tbd_unquote("  '名字'  "), "名字");
    assert_eq!(tbd_unquote("  '\u{a0}'  "), "\u{a0}");
}

#[test]
fn ordinary_comments_and_quoted_marker_names_stay_streaming() {
    use bald_macho_tbd_syntax::properties::has_properties;
    for text in [
        "--- !tapi-tbd\n# &anchor *alias !!str\ninstall-name: /root\n",
        "--- !tapi-tbd\ninstall-name: '/root &literal *literal !!str'\n",
        "exports:\n  - symbols: [ '_name &literal', \"_name *literal\" ]\n",
        "install-name: /O'Reilly &literal\n",
        "install-name: /root, &literal\n",
        "--- !tapi-tbd\ninstall-name: /a\n...\n--- !tapi-tbd\ninstall-name: /b\n...\n",
        "--- !tapi-tbd\nname: '/a\n--- !tapi-tbd'\n",
    ] {
        assert!(!has_properties(text), "{text}");
    }
    for text in [
        "install-name: &anchor /root",
        "symbols: [ *alias ]",
        "targets: !!str arm64",
        "symbols: [ &a _foo ]",
        "install-name: !tapi-tbd /root",
        "symbols: [ !tapi-tbd _foo ]",
        "--- !tapi-tbd\ninstall-name: /a\n...\n--- !tapi-tbd\ninstall-name: &b /b\n",
        "--- !tapi-tbd\nsymbols: [ _a ]\n--- !tapi-tbd &root\ninstall-name: /b\n",
    ] {
        assert!(has_properties(text), "{text}");
    }
}

#[test]
fn cpu_subtypes_are_abi_compatible_in_both_directions() {
    for (base, subtype) in [("arm64", "arm64e"), ("arm64", "arm64e.x1"), ("x86_64", "x86_64h")] {
        for (requested, candidate) in [(base, subtype), (subtype, base)] {
            assert!(matches_target(&format!("{requested}-macos"), &format!("{candidate}-macos")));
            assert!(!matches_target(&format!("{requested}-macos"), &format!("{candidate}-ios")));
        }
    }
    assert!(!matches_target("arm64-macos", "x86_64h-macos"));
    assert!(!matches_target("arm64-macos", "arm64e.x2-macos"));
    assert!(!matches_target("arm64-macos", "bald_unknown_arch-macos"));
}
