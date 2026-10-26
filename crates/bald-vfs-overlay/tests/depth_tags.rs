use bald_vfs_overlay::Overlay;
use std::path::Path;

fn nested(depth: usize) -> String {
    let mut node = "{type: file, name: entry.obj, external-contents: actual.obj}".to_owned();
    for _ in 0..depth {
        node = format!("{{type: directory, name: d, contents: [{node}]}}");
    }
    format!("version: 0\nroots: [{node}]")
}

#[test]
fn required_and_unused_deep_subtrees_preserve_mappings() {
    let cwd = std::env::current_dir().unwrap();
    for depth in [0, 1, 125, 126, 127, 128, 160, 300] {
        let text = nested(depth);
        let overlay = Overlay::parse(&text, Path::new("overlay.yaml")).unwrap();
        let mut query = cwd.clone();
        for _ in 0..depth {
            query.push("d");
        }
        query.push("entry.obj");
        assert_eq!(overlay.resolve(&query, |_| true), cwd.join("actual.obj"));
        let text = text.replace(
            "roots: [",
            "roots: [{type: file, name: shallow.obj, external-contents: shallow-real.obj}, ",
        );
        let overlay = Overlay::parse(&text, Path::new("overlay.yaml")).unwrap();
        assert_eq!(
            overlay.resolve(&cwd.join("shallow.obj"), |_| true),
            cwd.join("shallow-real.obj")
        );
    }
}

#[test]
fn excessive_nesting_returns_a_bounded_diagnostic() {
    let error = Overlay::parse(&nested(512), Path::new("overlay.yaml"))
        .err()
        .unwrap();
    assert!(error.to_string().contains("nesting"));
}

#[test]
fn verbatim_tags_reject_without_rejecting_shorthand_or_literal_tag_text() {
    for tag in [
        "!<tag:yaml.org,2002:str>",
        "!<tag:yaml.org,2002:int>",
        "!<foo1>",
        "!<foo%3Abar>",
    ] {
        for (index, text) in [
            format!("version: {tag} 0\nroots: []"),
            format!(
                "version: 0\nroots: [{{type: file, name: {tag} entry.obj, external-contents: actual.obj}}]"
            ),
            format!(
                "version: 0\nroots: [{{type: file, name: entry.obj, external-contents: {tag} actual.obj}}]"
            ),
            format!("version: 0\nroots: {tag} []"),
            format!("{tag} {{version: 0, roots: []}}"),
        ].into_iter().enumerate() {
            let parsed = Overlay::parse(&text, Path::new("overlay.yaml"));
            if index == 1 || index == 2 {
                // The first same-line flow root is never published by LLVM's
                // lazy sequence reader. Existing physical files still fall through.
                let overlay = parsed.unwrap();
                let query = std::env::current_dir().unwrap().join("entry.obj");
                assert_eq!(overlay.resolve(&query, |_| true), query);
            } else { assert!(parsed.is_err(), "{text}"); }
        }
    }
    for version in [
        "0",
        "!!str 0",
        "!!int 0",
        "!<str> 0",
        "!<foo:bar> 0",
        "!<http://foo> 0",
        "!<tag:yaml.org,ABCD:str> 0",
        "!<!> 0",
        "! 0",
    ] {
        Overlay::parse(
            &format!("version: {version}\nroots: []"),
            Path::new("overlay.yaml"),
        )
        .unwrap();
    }
    Overlay::parse("version: 0\nroots: [{type: file, name: '!<tag:yaml.org,2002:str>', external-contents: actual.obj}]", Path::new("overlay.yaml")).unwrap();
}

#[test]
fn verbatim_validation_stops_after_first_document_and_uses_character_offsets() {
    Overlay::parse(
        "version: 0\nroots: []\n---\nversion: !<foo1> 0",
        Path::new("overlay.yaml"),
    )
    .unwrap();
    Overlay::parse(
        "# café\nversion: !<str> 0\nroots: !<sequence> []",
        Path::new("overlay.yaml"),
    )
    .unwrap();
    assert!(
        Overlay::parse(
            "# café\nversion: !<str> 0\nroots: !<sequence1> []",
            Path::new("overlay.yaml")
        )
        .is_err()
    );
}

#[test]
fn partial_flow_roots_keep_only_published_prefix_and_settings() {
    let cwd = std::env::current_dir().unwrap();
    let good = "{type: file, name: Before.obj, external-contents: actual.obj}";
    let bad = "{type: file, name: !<foo1> bad.obj, external-contents: absent.obj}";
    let after = "{type: file, name: after.obj, external-contents: absent.obj}";
    for text in [
        format!(
            "version: 0\ncase-sensitive: true\nroots: [{good}, {bad}, {after}]\ncase-sensitive: false"
        ),
        format!(
            "version: 0\ncase-sensitive: true\nroots: [\n{good},\n{bad},\n{after}\n]\ncase-sensitive: false"
        ),
        format!(
            "{{version: 0, case-sensitive: true, roots: [{good}, {bad}, {after}], case-sensitive: false}}"
        ),
        format!(
            "version: 0\ncase-sensitive: true\nroots:\n - {good}\n - {bad}\n - {after}\ncase-sensitive: false"
        ),
    ] {
        let overlay = Overlay::parse(&text, Path::new("overlay.yaml")).unwrap();
        assert_eq!(
            overlay.resolve(&cwd.join("Before.obj"), |_| true),
            cwd.join("actual.obj")
        );
        for name in ["before.obj", "bad.obj", "after.obj"] {
            let query = cwd.join(name);
            assert_eq!(overlay.resolve(&query, |_| true), query, "{text}");
        }
    }
    assert!(
        Overlay::parse(
            &format!("roots: [{good}, {bad}]\nversion: 0"),
            Path::new("overlay.yaml")
        )
        .is_err()
    );
    let multiline = bad.replace("name:", "\n name:");
    assert!(
        Overlay::parse(
            &format!("version: 0\nroots: [{good}, {multiline}]"),
            Path::new("overlay.yaml")
        )
        .is_err()
    );
    let nested = format!("{{type: directory,name: dir,contents: [{good},{bad},{after}]}}");
    let overlay = Overlay::parse(
        &format!("version: 0\nroots: [{good},{nested},{after}]"),
        Path::new("overlay.yaml"),
    )
    .unwrap();
    assert_eq!(
        overlay.resolve(&cwd.join("dir/Before.obj"), |_| true),
        cwd.join("dir/Before.obj")
    );
}

#[test]
fn malformed_later_tag_cannot_erase_prior_scalar_or_alias_root_errors() {
    let good = "&saved {type: file, name: before.obj, external-contents: actual.obj}";
    let bad = "{type: file, name: !<foo1> bad.obj, external-contents: absent.obj}";
    for earlier in ["scalar", "*saved"] {
        assert!(
            Overlay::parse(
                &format!("version: 0\nroots: [{good}, {earlier}, {bad}]"),
                Path::new("overlay.yaml")
            )
            .is_err()
        );
    }
}
