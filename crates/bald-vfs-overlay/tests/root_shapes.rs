use bald_vfs_overlay::Overlay;
use std::path::Path;

#[test]
fn path_base_settings_apply_only_before_roots() {
    let cwd = std::env::current_dir().unwrap();
    let yaml = cwd.join("maps/map.yaml");
    let roots = "roots: [{type: file, name: virt/entry.obj, external-contents: actual.obj}]";
    for (text, query, expected) in [
        (
            format!("version: 0\nroot-relative: overlay-dir\n{roots}"),
            cwd.join("maps/virt/entry.obj"),
            cwd.join("actual.obj"),
        ),
        (
            format!("version: 0\n{roots}\nroot-relative: overlay-dir"),
            cwd.join("virt/entry.obj"),
            cwd.join("actual.obj"),
        ),
    ] {
        let overlay = Overlay::parse(&text, &yaml).unwrap();
        assert_eq!(overlay.resolve(&query, |_| true), expected);
    }
}

#[test]
fn foreign_absolute_roots_do_not_capture_native_lookalikes() {
    let cwd = std::env::current_dir().unwrap();
    for root in ["C:/virt", "C:\\virt", "\\\\server\\share\\virt"] {
        let escaped = root.replace('\\', "\\\\");
        for entry in [
            format!("{{type: file, name: \"{escaped}/entry.obj\", external-contents: actual.obj}}"),
            format!(
                "{{type: directory, name: \"{escaped}\", contents: [{{type: file, name: entry.obj, external-contents: actual.obj}}]}}"
            ),
            format!("{{type: directory-remap, name: \"{escaped}\", external-contents: actual}}"),
        ] {
            let overlay = Overlay::parse(
                &format!("version: 0\nroots: [{entry}]"),
                Path::new("map.yaml"),
            )
            .unwrap();
            let query = cwd.join(root).join("entry.obj");
            assert_eq!(overlay.resolve(&query, |_| true), query, "{entry}");
        }
    }
}

#[test]
fn contents_only_files_validate_children_without_exposing_them() {
    let cwd = std::env::current_dir().unwrap();
    for contents in [
        "[]",
        "[{type: file, name: child.obj, external-contents: actual.obj}]",
    ] {
        let overlay = Overlay::parse(
            &format!("version: 0\nroots: [{{type: file, name: unused, contents: {contents}}}]"),
            Path::new("map.yaml"),
        )
        .unwrap();
        let query = cwd.join("unused/child.obj");
        assert_eq!(overlay.resolve(&query, |_| true), query);
    }
    for entry in [
        "{type: file, name: unused, contents: 42}",
        "{type: file, name: unused, contents: [{type: unknown, name: child}]}",
        "{type: file, name: unused, contents: [], external-contents: actual}",
        "{type: directory-remap, name: unused, contents: []}",
    ] {
        assert!(
            Overlay::parse(
                &format!("version: 0\nroots: [{entry}]"),
                Path::new("map.yaml")
            )
            .is_err(),
            "{entry}"
        );
    }
}

#[test]
fn contents_only_files_keep_first_entry_status_ownership() {
    for external_name in [true, false] {
        let first = format!(
            "{{type: file, name: query.obj, contents: [], use-external-name: {external_name}}}"
        );
        let second = "{type: file, name: query.obj, external-contents: mapped.obj}";
        let overlay = Overlay::parse(
            &format!("version: 0\nroots: [{first}, {second}]"),
            Path::new("map.yaml"),
        )
        .unwrap();
        let query = Path::new("query.obj");
        assert_eq!(
            overlay.resolve(query, |p| !p.as_os_str().is_empty()),
            if external_name {
                Path::new("").to_owned()
            } else {
                query.to_owned()
            }
        );
    }
}
