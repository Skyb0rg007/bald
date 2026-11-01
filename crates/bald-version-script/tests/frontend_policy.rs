use bald_version_script::{DynamicList, ExportVersion, VersionScript};

#[test]
fn unquoted_exact_escapes_and_attached_comments_follow_frontend() {
    for (pattern, gnu_name, lld_name) in [
        (r"f\oo", "foo", r"f\oo"),
        (r"fo\o", "foo", r"fo\o"),
        (r"f\\oo", r"f\oo", r"f\\oo"),
        ("foo/*note*/", "foo", "foo/note/"),
    ] {
        for lld in [false, true] {
            let script =
                VersionScript::parse_with(&format!("V {{ global: {pattern}; local: *; }};"), lld)
                    .unwrap();
            let (yes, no) = if lld {
                (lld_name, gnu_name)
            } else {
                (gnu_name, lld_name)
            };
            assert!(script.classify(yes.as_bytes()).is_some(), "{pattern} {lld}");
            assert!(script.classify(no.as_bytes()).is_none(), "{pattern} {lld}");
        }
    }
}

#[test]
fn lld_bracket_members_are_literal_bytes_and_invalid_globs_fail() {
    for (pattern, yes, no) in [("f[[:alpha:]]o", "fa]o", "foo"), (r"f[\a]o", r"f\o", "fbo")] {
        let script =
            VersionScript::parse_with(&format!("V {{ global: \"{pattern}\"; local: *; }};"), true)
                .unwrap();
        assert!(script.classify(yes.as_bytes()).is_some());
        assert!(script.classify(no.as_bytes()).is_none());
    }
    for pattern in ["f[]o", "f[b-a]o", "f[ao"] {
        for scope in ["global", "local"] {
            let text = format!("V {{ {scope}: {pattern}; }};");
            assert!(VersionScript::parse_with(&text, true).is_err());
            assert!(VersionScript::parse_with(&text, false).is_ok());
            // A source-file grammar check must leave GNU acceptance intact.
            assert!(VersionScript::check_syntax(&text).is_ok());
        }
        assert!(DynamicList::parse_file_for(&format!("{{ {pattern}; }};"), true).is_err());
    }
}

#[test]
fn dynamic_list_patterns_and_cpp_spelling_keep_frontend() {
    for lld in [false, true] {
        for pattern in ["\"f*\"", "\"f?o\"", "\"f[o]o\""] {
            let mut list = DynamicList::default();
            list.add_file_for(&format!("{{ {pattern}; }};"), lld)
                .unwrap();
            assert_eq!(list.matches(b"foo", false), lld);
            assert_eq!(
                DynamicList::parse_file_for(&format!("{{ {pattern}; }};"), lld).unwrap()[0]
                    .matches(b"foo"),
                lld
            );
        }
        let mut list = DynamicList::default();
        list.add_file_for("{ [[.f.]]oo; };", lld).unwrap();
        assert_eq!(list.matches(b"foo", false), !lld);
    }
    for (symbol, gnu, llvm) in [
        ("_Z1fDv4_i", "f(int __vector(4))", "f(int vector[4])"),
        (
            "_ZN2ns1fEv.cold",
            "ns::f() [clone .cold]",
            "ns::f() (.cold)",
        ),
        (
            "_ZZ1fvENKUlvE_clEv",
            "f()::{lambda()#1}::operator()() const",
            "f()::'lambda'()::operator()() const",
        ),
    ] {
        for lld in [false, true] {
            for spelling in [gnu, llvm] {
                let matches = spelling == if lld { llvm } else { gnu };
                let pattern = format!("extern \"C++\" {{ \"{spelling}\"; }};");
                let script = VersionScript::parse_with(
                    &format!("V {{ global: {pattern} local: *; }};"),
                    lld,
                )
                .unwrap();
                assert_eq!(script.classify(symbol.as_bytes()).is_some(), matches);
                assert_eq!(
                    script
                        .classify_versioned(symbol.as_bytes(), b"V", false)
                        .unwrap()
                        .is_some(),
                    matches
                );
                let mut list = DynamicList::default();
                list.add_file_for(&format!("{{ {pattern} }};"), lld)
                    .unwrap();
                list.add_cpp_new();
                assert_eq!(list.matches(symbol.as_bytes(), false), matches);
                assert!(list.matches(b"_Znwm", false));
            }
        }
    }
    let script = VersionScript::parse_with(
        "V { global: extern \"C++\" { *vector[[]4[]]*; }; local: *; };",
        true,
    )
    .unwrap();
    assert_eq!(script.classify(b"_Z1fDv4_i"), Some(ExportVersion::Node(0)));
}

#[test]
fn versioned_definitions_match_own_node_by_base_only() {
    for lld in [false, true] {
        for pattern in ["\"api@V\"", "\"api@@V\"", "\"api@*\""] {
            let script =
                VersionScript::parse_with(&format!("V {{ global: {pattern}; local: *; }};"), lld)
                    .unwrap();
            assert_eq!(script.classify(b"api@V"), None, "{lld} {pattern}");
        }
        let script = VersionScript::parse_with("V { global: api; local: *; };", lld).unwrap();
        assert_eq!(script.classify(b"api@V"), Some(ExportVersion::Node(0)));
    }
}
