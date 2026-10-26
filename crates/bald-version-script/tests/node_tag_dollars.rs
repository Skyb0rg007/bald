use bald_version_script::VersionScript;

#[test]
fn gnu_tag_dollar_is_a_start_character_not_a_continuation() {
    for (name, gnu_accepts) in [
        ("$FIRST", true),
        ("$", true),
        ("A_B", true),
        ("A.B", true),
        ("A$B", false),
        ("$$DOUBLE", false),
        ("A.$B", false),
    ] {
        for quoted in [false, true] {
            let token = if quoted {
                format!("\"{name}\"")
            } else {
                name.to_owned()
            };
            for lld in [false, true] {
                let source = format!("{token} {{ global: \"A$B\"; local: *; }};");
                let parsed = VersionScript::parse_with(&source, lld);
                assert_eq!(parsed.is_ok(), lld || gnu_accepts, "lld={lld}: {source}");
                if let Ok(parsed) = parsed {
                    assert_eq!(
                        parsed.nodes[0].name.as_ref().map(|name| name.as_slice()),
                        Some(if lld {
                            token.as_bytes()
                        } else {
                            name.as_bytes()
                        })
                    );
                    assert!(
                        parsed.nodes[0]
                            .patterns(false, false)
                            .iter()
                            .any(|pattern| pattern.exact_name() == Some(b"A$B".as_slice()))
                    );
                }
            }
        }
    }
}
