use bald_vfs_overlay::Overlay;
use std::path::Path;

#[test]
fn scalar_paths_preserve_spelling_and_reject_collections() {
    let cwd = std::env::current_dir().unwrap();
    for name in ["123", "1.5", "true", "null", "0x10", "001", "normal"] {
        for name_yaml in [name.to_owned(), format!("\"{name}\"")] {
            let text = format!(
                "version: 0\nroots: [{{type: directory, name: virt, contents: [{{type: file, name: {name_yaml}, external-contents: {name_yaml}}}]}}]"
            );
            let o = Overlay::parse(&text, Path::new("map.yaml")).unwrap();
            assert_eq!(o.resolve(&cwd.join("virt").join(name), |_| true), cwd.join(name));
        }
    }
    for bad in ["[]", "{}"] {
        assert!(
            Overlay::parse(
                &format!("version: 0\nroots: [{{type: file, name: {bad}, external-contents: x}}]"),
                Path::new("map.yaml")
            )
            .is_err()
        );
    }
}

#[test]
fn schema_converts_boolean_text_and_decimal_versions() {
    let cwd = std::env::current_dir().unwrap();
    for (value, sensitive) in [
        ("yes", true),
        ("on", true),
        ("1", true),
        ("\"TRUE\"", true),
        ("no", false),
        ("off", false),
        ("0", false),
        ("\"FALSE\"", false),
    ] {
        let text = format!(
            "version: 0\ncase-sensitive: {value}\nroots: [{{type: file, name: UPPER, external-contents: real}}]"
        );
        let o = Overlay::parse(&text, Path::new("map.yaml")).unwrap();
        let input = Path::new("upper");
        assert_eq!(o.resolve(input, |_| true), if sensitive { input.to_owned() } else { cwd.join("real") });
    }
    for version in ["0", "\"00\"", "\"-0\"", "\"0000\""] {
        assert!(Overlay::parse(&format!("version: {version}\nroots: []"), Path::new("map.yaml")).is_ok());
    }
    for version in ["0x0", "0o0", "\"+0\"", "1", "999999999999999999999999", "[]", "null"] {
        assert!(Overlay::parse(&format!("version: {version}\nroots: []"), Path::new("map.yaml")).is_err());
    }
    for policy in [
        "fallthrough: true\nredirecting-with: fallthrough",
        "redirecting-with: fallback\nfallthrough: false",
        "fallthrough: garbage\nredirecting-with: redirect-only",
    ] {
        assert!(Overlay::parse(&format!("version: 0\n{policy}\nroots: []"), Path::new("map.yaml")).is_err());
    }
    for bad in ["maybe", "2", "[]", "null"] {
        assert!(
            Overlay::parse(&format!("version: 0\ncase-sensitive: {bad}\nroots: []"), Path::new("map.yaml")).is_err()
        );
    }
}

#[test]
fn loader_does_not_publish_partial_or_duplicate_key_documents() {
    for text in ["version: 0\nversion: 0\nroots: []", "version: 0\nroots: *missing"] {
        assert!(Overlay::parse(text, Path::new("map.yaml")).is_err(), "{text}");
    }
}

#[test]
fn first_document_only_and_directory_declarations() {
    for tail in ["---\nversion: 1", "---\n[", "...\n---\n{}"] {
        let text = format!("version: 0\nroots: []\n{tail}");
        assert!(Overlay::parse(&text, Path::new("map.yaml")).is_ok(), "{text}");
    }
    assert!(
        Overlay::parse(
            "version: 0\nroots: [{type: directory, name: unused, external-contents: missing}]",
            Path::new("map.yaml")
        )
        .is_ok()
    );
    assert!(
        Overlay::parse(
            "version: 0\nroots: [{type: directory, name: unused, external-contents: missing, contents: []}]",
            Path::new("map.yaml")
        )
        .is_err()
    );
    let cwd = std::env::current_dir().unwrap();
    for child in ["../virt/entry.obj", "/virt/entry.obj"] {
        let text = format!(
            "version: 0\nroots: [{{type: directory, name: virt, contents: [{{type: file, name: {child}, external-contents: wrong}}]}}]"
        );
        let o = Overlay::parse(&text, Path::new("map.yaml")).unwrap();
        let input = cwd.join("virt/entry.obj");
        assert_eq!(o.resolve(&input, |_| true), input);
    }
}

#[test]
fn boolean_fields_select_actual_policies() {
    let cwd = std::env::current_dir().unwrap();
    for (yes, no) in [("yes", "no"), ("on", "off"), ("1", "0"), ("\"TRUE\"", "\"FALSE\"")] {
        let text = format!(
            "version: 0\noverlay-relative: {yes}\nuse-external-names: {no}\nroots: [{{type: file, name: virt, external-contents: real, use-external-name: {yes}}}]"
        );
        let overlay = Overlay::parse(&text, &cwd.join("maps/map.yaml")).unwrap();
        assert_eq!(overlay.resolve(Path::new("virt"), |_| true), cwd.join("maps/real"));
        let text = format!(
            "version: 0\nuse-external-names: {no}\nroots: [{{type: file, name: virt, external-contents: real}}]"
        );
        let overlay = Overlay::parse(&text, Path::new("map.yaml")).unwrap();
        assert_eq!(overlay.resolve(Path::new("virt"), |_| true), Path::new("virt"));
        for value in [yes, no] {
            let text = format!("version: 0\nfallthrough: {value}\nroots: []");
            assert!(Overlay::parse(&text, Path::new("map.yaml")).is_ok());
        }
    }
}

#[test]
fn empty_wrappers_and_remaps_preserve_lookup_order() {
    let cwd = std::env::current_dir().unwrap();
    for inner in [
        "{type: directory, name: '', contents: [{type: file, name: x.obj, external-contents: real/x.obj}]}",
        "{type: directory-remap, name: '', external-contents: real}, {type: file, name: x.obj, external-contents: wrong.obj}",
    ] {
        let text = format!("version: 0\nroots: [{{type: directory, name: virt, contents: [{inner}]}}]");
        let o = Overlay::parse(&text, Path::new("map.yaml")).unwrap();
        assert_eq!(o.resolve(Path::new("virt/x.obj"), |_| true), cwd.join("real/x.obj"));
    }
    assert!(
        Overlay::parse(
            "version: 0\ncase-sensitive: &flag true\nuse-external-names: *flag\nroots: []",
            Path::new("map.yaml")
        )
        .is_err()
    );
    assert!(
        Overlay::parse(
            "version: 0\ncase-sensitive: &flag true\nuse-external-names: true\nroots: []",
            Path::new("map.yaml")
        )
        .is_ok()
    );
}

// Each expectation was checked against lld-link 18.
#[test]
fn keywords_ignore_case_and_strings_are_plain_or_quoted_scalars() {
    let root = "roots: [{type: file, name: virt, external-contents: real}]";
    for setting in ["redirecting-with: Fallback", "redirecting-with: FALLTHROUGH", "root-relative: CWD"] {
        let text = format!("version: 0\n{setting}\n{root}");
        assert!(Overlay::parse(&text, Path::new("map.yaml")).is_ok(), "{text}");
    }
    for setting in ["use-external-names:", "case-sensitive: |\n  true\n", "case-sensitive: >\n  true\n"] {
        let text = format!("version: 0\n{setting}\n{root}");
        assert!(Overlay::parse(&text, Path::new("map.yaml")).is_err(), "{text}");
    }
    for version in ["!!int 0", "&v 0"] {
        assert!(Overlay::parse(&format!("version: {version}\n{root}"), Path::new("map.yaml")).is_ok());
    }
}
