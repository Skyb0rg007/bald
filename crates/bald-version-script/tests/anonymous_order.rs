use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn anonymous_wildcards_rank_before_named_nodes() {
    for (named, anonymous, visible) in [
        ("global: fo*;", "global: f*;", true),
        ("global: *;", "local: *;", true),
        ("local: *;", "global: *;", false),
        ("local: fo*;", "global: f*;", false),
    ] {
        for reverse in [false, true] {
            let named = format!("V1 {{ {named} }};");
            let anonymous = format!("{{ {anonymous} }};");
            let (first, second) = if reverse {
                (&anonymous, &named)
            } else {
                (&named, &anonymous)
            };
            let text = format!("{first}{second}");
            let mut script = VersionScript::parse_with(first, true).unwrap();
            script.append_text(second).unwrap();
            let expected = visible.then_some(ExportVersion::Node(usize::from(reverse)));
            assert_eq!(script.classify(b"foo"), expected, "{text}");
        }
    }
}
