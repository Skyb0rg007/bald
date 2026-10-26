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
    for tag in ["!<tag:yaml.org,2002:str>", "!<tag:yaml.org,2002:int>"] {
        for text in [
            format!("version: {tag} 0\nroots: []"),
            format!(
                "version: 0\nroots: [{{type: file, name: {tag} entry.obj, external-contents: actual.obj}}]"
            ),
            format!(
                "version: 0\nroots: [{{type: file, name: entry.obj, external-contents: {tag} actual.obj}}]"
            ),
            format!("version: 0\nroots: {tag} []"),
            format!("{tag} {{version: 0, roots: []}}"),
        ] {
            assert!(
                Overlay::parse(&text, Path::new("overlay.yaml")).is_err(),
                "{text}"
            );
        }
    }
    for version in ["0", "!!str 0", "!!int 0"] {
        Overlay::parse(
            &format!("version: {version}\nroots: []"),
            Path::new("overlay.yaml"),
        )
        .unwrap();
    }
    Overlay::parse("version: 0\nroots: [{type: file, name: '!<tag:yaml.org,2002:str>', external-contents: actual.obj}]", Path::new("overlay.yaml")).unwrap();
}
