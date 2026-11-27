use bald_macho_dylib::{MachoDylib, parse_tbd_bytes, parse_tbd_metadata_bytes};

const BASE: &str = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /usr/lib/libTest.dylib\ncurrent-version: 2.3.4\ncompatibility-version: 1.2.3\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n    weak-symbols: [ _weak ]\n";
fn check(text: &str, metadata: bool) -> bald_error_core::Result<MachoDylib> {
    if metadata {
        parse_tbd_metadata_bytes(std::path::Path::new("test.tbd"), text.as_bytes(), Some("arm64-macos"))
    } else {
        parse_tbd_bytes(std::path::Path::new("test.tbd"), text.as_bytes(), Some("arm64-macos"), &|_| true)
    }
}
fn correct(text: &str) {
    for metadata in [false, true] {
        let stub = check(text, metadata).unwrap();
        assert_eq!(stub.install_name, "/usr/lib/libTest.dylib");
        assert_eq!(stub.current_version, 0x20304);
        assert_eq!(stub.compatibility_version, 0x10203);
        assert_eq!(stub.weak_exports, [b"_weak".to_vec()]);
        if metadata {
            assert!(stub.exports.is_empty());
        } else {
            assert_eq!(stub.exports, [b"_foo".to_vec(), b"_weak".to_vec()]);
        }
    }
}

#[test]
fn scalar_properties_do_not_enter_identities_versions_or_selectors() {
    correct(&BASE.replace("--- !tapi-tbd", "--- !tapi-tbd &root"));
    for property in ["&value", "!!str", "&value !!str", "!!str &value"] {
        for value in ["/usr/lib/libTest.dylib", "2.3.4", "1.2.3", "_foo", "arm64-macos"] {
            correct(&BASE.replacen(value, &format!("{property} {value}"), 1));
        }
    }
}

#[test]
fn scalar_and_sequence_aliases_are_resolved_before_selection() {
    for (value, replacement) in [
        (
            "install-name: /usr/lib/libTest.dylib",
            "parent-umbrella:\n  - targets: [ arm64-macos ]\n    umbrella: &name /usr/lib/libTest.dylib\ninstall-name: *name",
        ),
        (
            "current-version: 2.3.4",
            "parent-umbrella:\n  - targets: [ arm64-macos ]\n    umbrella: &version 2.3.4\ncurrent-version: *version",
        ),
        (
            "compatibility-version: 1.2.3",
            "parent-umbrella:\n  - targets: [ arm64-macos ]\n    umbrella: &version 1.2.3\ncompatibility-version: *version",
        ),
        ("targets: [ arm64-macos ]", "undefineds:\n  - targets: &selector [ arm64-macos ]\ntargets: *selector"),
        ("exports:", "undefineds:\n  - targets: [ arm64-macos ]\n    symbols: [ &name _foo ]\nexports:"),
    ] {
        let text = BASE.replacen(value, replacement, 1);
        let text = if replacement.contains("&name _foo") {
            text.replace("symbols: [ _foo ]", "symbols: [ *name ]")
        } else {
            text
        };
        correct(&text);
    }
    let text = BASE
        .replace("exports:", "undefineds:\n  - symbols: &symbols [ _foo ]\nexports:")
        .replace("symbols: [ _foo ]", "symbols: *symbols");
    correct(&text);
    correct(&BASE.replace("    targets: [ arm64-macos ]", "    targets: &selector [ arm64-macos ]"));
}

#[test]
fn mapping_and_record_container_aliases_keep_entry_boundaries() {
    let text = BASE.replace("exports:\n  - targets:", "undefineds:\n  - &entry\n    targets:").to_owned()
        + "exports: [ *entry ]\n";
    correct(&text);
    let text = BASE.replace("exports:", "undefineds: &entries").to_owned() + "exports: *entries\n";
    correct(&text);
    let excluded = BASE.replace(
        "exports:",
        "undefineds:\n  - &entry\n    targets: [ x86_64-macos ]\n    symbols: [ _excluded ]\nexports:",
    ) + "  - *entry\n";
    correct(&excluded);
}

#[test]
fn alias_scope_cycles_and_undefined_names_fail_without_expansion() {
    for text in [
        BASE.replace("_foo", "*missing"),
        BASE.replace("exports:", "metadata: &cycle [ *cycle ]\nexports:"),
        BASE.to_owned() + "--- !tapi-tbd\ninstall-name: *name\n",
        BASE.replace("_foo", "&name _foo") + "--- !tapi-tbd\ninstall-name: *name\n",
    ] {
        for metadata in [false, true] {
            assert!(check(&text, metadata).is_err(), "accepted {text}");
        }
    }
    let scoped = BASE.replace("_foo", "&name _foo")
        + "--- !tapi-tbd\ninstall-name: &name /inline\nexports:\n  - symbols: [ _inline ]\n";
    for metadata in [false, true] {
        assert_eq!(check(&scoped, metadata).unwrap().inlined[0].install_name, "/inline");
    }
}

#[test]
fn line_breaks_and_comment_terminators_are_equivalent_in_both_routes() {
    let commented = BASE
        .replace("install-name:", "# comment [ ' text\ninstall-name:")
        .replace("[ _foo ]", "[\n      _foo, # inline ] comment\n    ]");
    for base in [BASE, &commented] {
        for line_break in ["\n", "\r", "\r\n"] {
            correct(&base.replace('\n', line_break));
        }
        let mut mixed = String::new();
        for (index, line) in base.lines().enumerate() {
            mixed.push_str(line);
            mixed.push_str(["\n", "\r", "\r\n"][index % 3]);
        }
        correct(&mixed);
    }
}

#[test]
fn rare_route_keeps_clients_reexports_objc_and_weak_metadata() {
    let text = "--- !tapi-tbd-v2\narchs: &arch [ arm64 ]\nplatform: !!str macosx\ninstall-name: &root /root\nexports:\n  - archs: *arch\n    symbols: [ &symbol _foo ]\n    weak-def-symbols: [ *symbol ]\n    objc-classes: [ _Class ]\n    re-exports: [ &dependency /dep ]\n    allowable-clients: [ Allowed ]\n--- !tapi-tbd\ninstall-name: /dep\ntargets: [ arm64-macos ]\nexports:\n  - symbols: [ _inline ]\n";
    let stub = check(text, false).unwrap();
    assert!(stub.exports.contains(&b"_OBJC_CLASS_$_Class".to_vec()));
    assert_eq!(stub.allowable_clients, ["Allowed"]);
    assert_eq!(stub.weak_exports, [b"_foo".to_vec()]);
    assert!(stub.inlined[0].reexported);
    assert!(stub.reexported.is_empty());
}

#[test]
fn strict_packed_versions_apply_in_rare_route_and_excluded_documents() {
    for version in ["+1.2", "1. 2", "1.256", "1.2.256", "65536", "1.2.3.4"] {
        for key in ["current-version", "compatibility-version"] {
            let text = BASE.to_owned()
                + &format!(
                    "--- !tapi-tbd\ninstall-name: &inline /inline\ntargets: [ x86_64-macos ]\n{key}: {version}\n"
                );
            for metadata in [false, true] {
                assert!(check(&text, metadata).is_err(), "accepted {text}");
            }
        }
    }
}

#[test]
fn normalization_retains_empty_inlined_client_policy_and_tls_filters() {
    let base = "--- !tapi-tbd\ninstall-name: /root\nexports:\n  - targets: [ arm64-macos ]\n    thread-local-symbols: [ _tls ]\n  - targets: [ x86_64-macos ]\n    symbols: [ _excluded ]\n--- !tapi-tbd\ninstall-name: /usr/lib/libInline.dylib\nallowable-clients: []\nexports:\n  - weak-symbols: [ _weak ]\n";
    for metadata in [false, true] {
        let ordinary = check(base, metadata).unwrap();
        let properties = check(&base.replacen("/root", "&root /root", 1), metadata).unwrap();
        assert!(ordinary.inlined[0].allowable_clients);
        assert!(properties.inlined[0].allowable_clients);
        assert_eq!(properties.exports, ordinary.exports);
        assert_eq!(properties.thread_local_exports, ordinary.thread_local_exports);
        assert_eq!(properties.weak_exports, ordinary.weak_exports);
    }
}

#[test]
fn cross_target_allowable_clients_remain_library_wide_after_normalization() {
    let base = "--- !tapi-tbd\ninstall-name: /root\nallowable-clients:\n  - targets: [ x86_64-macos ]\n    clients: [ Allowed ]\n  - targets: [ x86_64-macos ]\n    clients: [ Other ]\n";
    for metadata in [false, true] {
        let mut ordinary = check(base, metadata).unwrap();
        let mut properties = check(&base.replacen("/root", "&root /root", 1), metadata).unwrap();
        ordinary.allowable_clients.sort();
        properties.allowable_clients.sort();
        assert_eq!(properties.allowable_clients, ordinary.allowable_clients);
        assert_eq!(properties.allowable_clients, ["Allowed", "Other"]);
    }
}

#[test]
fn yaml_version_unicode_whitespace_is_scalar_content_not_separation() {
    for space in ['\u{a0}', '\u{2003}'] {
        for key in ["current-version", "compatibility-version"] {
            for property in ["", "!!str "] {
                for version in [format!("{space}1.0"), format!("1.0{space}"), format!("{space}1.0{space}")] {
                    let text = format!("--- !tapi-tbd\ninstall-name: /root\n{key}: {property}{version}\n");
                    for metadata in [false, true] {
                        assert!(check(&text, metadata).is_err(), "accepted {text}");
                    }
                }
            }
        }
    }
}

// Each expectation was checked against llvm-readtapi 18.
#[test]
fn empty_nodes_are_empty_lists_but_not_strings_and_empty_documents_are_skipped() {
    let base = BASE.replace("current-version: 2.3.4", "current-version: &v 2.3.4");
    for text in [
        base.clone() + "    thread-local-symbols:\n",
        base.replace("  - targets: [ arm64-macos ]\n", "  - targets: [ arm64-macos ]\n    objc-classes:\n"),
        base.clone() + "...\n---\n...\n",
    ] {
        for metadata in [false, true] {
            let stub = check(&text, metadata).unwrap();
            assert_eq!(stub.install_name, "/usr/lib/libTest.dylib", "{text}");
        }
    }
    let without = base.replace("symbols: [ _foo ]", "symbols:");
    assert!(check(&without, false).unwrap().exports == [b"_weak".to_vec()]);
    let empty = base.replace("install-name: /usr/lib/libTest.dylib", "install-name:");
    for metadata in [false, true] {
        assert!(check(&empty, metadata).is_err(), "accepted {empty}");
    }
}

#[test]
fn block_and_multiline_scalars_fold_as_llvm_does() {
    let base = BASE.replace("current-version: 2.3.4", "current-version: &v 2.3.4");
    correct(&base.replace("install-name: /usr/lib/libTest.dylib", "install-name: |-\n  /usr/lib/libTest.dylib"));
    let folded = base.replace("symbols: [ _foo ]", "symbols: [ _foo,\n      _bar ]");
    assert_eq!(check(&folded, false).unwrap().exports, [b"_foo".to_vec(), b"_bar".to_vec(), b"_weak".to_vec()]);
}
