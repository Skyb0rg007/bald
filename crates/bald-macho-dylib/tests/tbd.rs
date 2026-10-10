use bald_macho_dylib::parse_tbd_text;

fn parse(text: &str) -> bald_error::Result<bald_macho_dylib::MachoDylib> {
    parse_tbd_text::<true>(text, Some("arm64"), &|_| true)
}

#[test]
fn document_targets_apply_to_exports_and_reexported_libraries() {
    let library = parse("--- !tapi-tbd\ntargets: [ x86_64-macos ]\ninstall-name: /wrong\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _wrong ]\nreexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ /wrong-dependency ]\n").unwrap();
    assert!(library.exports.is_empty());
    assert!(library.reexported.is_empty());
}

#[test]
fn target_filters_do_not_leak_into_other_sections_or_documents() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _wrong ]\nreexports:\n  - symbols: [ _right ]\n--- !tapi-tbd\ninstall-name: /embedded\nexports:\n  - symbols: [ _embedded ]\n").unwrap();
    assert_eq!(library.exports, [b"_right".to_vec(), b"_embedded".to_vec()]);
}

#[test]
fn versions_are_read_without_a_document_marker() {
    let library =
        parse("install-name: /root\ncurrent-version: 2.3.4\ncompatibility-version: 1.2\n").unwrap();
    assert_eq!(library.current_version, 0x20304);
    assert_eq!(library.compatibility_version, 0x10200);
}

#[test]
fn invalid_versions_are_rejected() {
    for version in ["1.2.3.4", "65536", "1.256", "1.2.256", "garbage", "1..2"] {
        for key in ["current-version", "compatibility-version"] {
            let text = format!("--- !tapi-tbd\ninstall-name: /root\n{key}: {version}\n");
            assert!(parse(&text).is_err(), "accepted {key}: {version}");
        }
    }
}

#[test]
fn each_document_resets_the_objc_name_format() {
    let library = parse("--- !tapi-tbd-v2\ninstall-name: /root\n--- !tapi-tbd\ntbd-version: 4\ninstall-name: /embedded\nexports:\n  - symbols: [ _foo ]\n    objc-classes: [ _Swift ]\n").unwrap();
    assert!(library.exports.contains(&b"_OBJC_CLASS_$__Swift".to_vec()));
}

#[test]
fn commas_and_brackets_inside_quoted_names_are_literal() {
    let library = parse("--- !tapi-tbd\ninstall-name: '/root[lib'\nexports:\n  - symbols: [ '_comma,name', '_bracket[name', '_end]name' ]\n    weak-symbols: [ '_weak' ]\n").unwrap();
    assert_eq!(library.install_name, "/root[lib");
    assert_eq!(
        library.exports,
        [
            b"_comma,name".to_vec(),
            b"_bracket[name".to_vec(),
            b"_end]name".to_vec(),
            b"_weak".to_vec()
        ]
    );
}

#[test]
fn multiline_unquoted_lists_keep_every_symbol() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - symbols: [\n      _one,\n      _two, _three\n    ]\n").unwrap();
    assert_eq!(
        library.exports,
        [b"_one".to_vec(), b"_two".to_vec(), b"_three".to_vec()]
    );
}

#[test]
fn escaped_quotes_and_comment_brackets_keep_record_boundaries() {
    let library = parse("--- !tapi-tbd\n# [ ignored ' comment\ninstall-name: /root\nexports:\n  - symbols: [ '_one',\n      \"_comma,\\\"quoted\", '_doubled''quote', '_line\nbreak' ]\n").unwrap();
    assert_eq!(
        library.exports,
        [
            b"_one".to_vec(),
            b"_comma,\\\"quoted".to_vec(),
            b"_doubled''quote".to_vec(),
            b"_line\nbreak".to_vec()
        ]
    );
}

#[test]
fn hashes_inside_long_unquoted_names_stay_literal() {
    let name = format!("_name{}", "#".repeat(65536));
    let text = format!("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - symbols: [ {name} ]\n");
    assert_eq!(parse(&text).unwrap().exports, [name.into_bytes()]);
}

#[test]
fn blank_lines_and_comments_preserve_export_and_reexport_blocks() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n\n  - symbols: [ _one ]\n# between export entries\n  - symbols: [ _two ]\nreexported-libraries:\n\n  - libraries: [ /one ]\n# between library entries\n  - libraries: [ /two ]\n").unwrap();
    assert_eq!(library.exports, [b"_one".to_vec(), b"_two".to_vec()]);
    assert_eq!(library.reexported, ["/one", "/two"]);
}

#[test]
fn trailing_comments_do_not_change_metadata_or_section_keys() {
    let library = parse("--- !tapi-tbd-v2 # format\ninstall-name: '/root' # name\ncurrent-version: 2.3 # version\ncompatibility-version: 1 # version\nexports: # exports\n  - archs: [ arm64 ] # targets\n    objc-classes: [ _Class ] # classes\n").unwrap();
    assert_eq!(library.install_name, "/root");
    assert_eq!(library.current_version, 0x20300);
    assert_eq!(library.compatibility_version, 0x10000);
    assert_eq!(
        library.exports,
        [
            b"_OBJC_CLASS_$_Class".to_vec(),
            b"_OBJC_METACLASS_$_Class".to_vec()
        ]
    );
}

#[test]
fn multiline_list_comments_do_not_become_export_names() {
    let library = parse("--- !tapi-tbd\ninstall-name: /root\nexports:\n  - symbols: [ _one, # ignore ], ' and commas,\n      '_two#literal', # ignore [,\n      _three#literal ] # ignored\n").unwrap();
    assert_eq!(
        library.exports,
        [
            b"_one".to_vec(),
            b"_two#literal".to_vec(),
            b"_three#literal".to_vec()
        ]
    );
}

#[test]
fn comment_markers_in_quoted_metadata_are_literal() {
    let library = parse("--- !tapi-tbd\ninstall-name: '/root # literal' # ignored\nreexported-libraries:\n  - libraries: [ '/dependency # literal' ] # ignored\n").unwrap();
    assert_eq!(library.install_name, "/root # literal");
    assert_eq!(library.reexported, ["/dependency # literal"]);
}
