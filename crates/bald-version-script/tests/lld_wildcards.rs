use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn lld_specific_wildcards_follow_node_order_and_exact_matches_win() {
    for (text, gnu, lld) in [
        ("V1 { global: foo*; }; V2 { local: f*; };", Some(0), None),
        ("V1 { local: f*; }; V2 { global: foo*; };", Some(1), Some(1)),
        ("V1 { global: foo*; local: f*; };", Some(0), Some(0)),
        ("V1 { global: foo*; }; V2 { local: *; };", Some(0), Some(0)),
        ("V1 { global: foo; }; V2 { local: f*; };", Some(0), Some(0)),
        ("V1 { global: foo*; }; V2 { local: foo; };", None, None),
    ] {
        let mut script = VersionScript::parse(text).unwrap();
        assert_eq!(
            script.classify(b"foo"),
            gnu.map(ExportVersion::Node),
            "{text}"
        );
        script.lld = true;
        assert_eq!(
            script.classify(b"foo"),
            lld.map(ExportVersion::Node),
            "{text}"
        );
    }
}

#[test]
fn lld_cpp_wildcards_use_the_same_precedence() {
    let mut script = VersionScript::parse(
        "V1 { global: extern \"C++\" { f*; }; }; V2 { local: extern \"C++\" { foo*; }; };",
    )
    .unwrap();
    assert_eq!(script.classify(b"_Z3foov"), Some(ExportVersion::Node(0)));
    script.lld = true;
    assert_eq!(script.classify(b"_Z3foov"), None);
}

#[test]
fn lld_hides_symver_names_by_their_own_node_and_exact_locals() {
    let node = |index| Some(ExportVersion::Node(index));
    // (script, name, GNU ld, ld.lld) as GNU ld 2.42 and LLD 23 link them.
    for (text, name, gnu, lld) in [
        (
            "V1 { local: *; }; V2 { global: foo; } V1;",
            "foo@V1",
            None,
            None,
        ),
        (
            "V1 { local: *; }; V2 { global: foo; } V1;",
            "foo@@V2",
            node(1),
            node(1),
        ),
        (
            "V1 { local: f*; }; V2 { global: foo; };",
            "foo@V1",
            None,
            None,
        ),
        (
            "V1 { global: foo; local: *; }; V2 { };",
            "foo@V1",
            node(0),
            node(0),
        ),
        (
            "V1 { global: f*; local: *; }; V2 { };",
            "foo@V1",
            node(0),
            node(0),
        ),
        (
            "V1 { }; V2 { global: foo; local: *; };",
            "foo@V1",
            node(0),
            node(0),
        ),
        // LLD files `foo@@V2` under `foo`: an exact local of any node takes
        // it, and no wildcard reaches it.
        ("V1 { local: foo; }; V2 { };", "foo@@V2", node(1), None),
        ("V1 { local: foo; }; V2 { };", "foo@V1", None, None),
        ("V2 { local: *; }; V1 { };", "foo@@V2", None, node(0)),
        ("V2 { local: *; }; V1 { };", "foo@V1", node(1), node(1)),
    ] {
        let gnu_script = VersionScript::parse(text).unwrap();
        assert_eq!(gnu_script.classify(name.as_bytes()), gnu, "{text} {name}");
        let lld_script = VersionScript::parse_with(text, true).unwrap();
        assert_eq!(
            lld_script.classify(name.as_bytes()),
            lld,
            "{text} {name} (lld)"
        );
    }
}

#[test]
fn lld_takes_the_first_of_a_global_and_a_local_naming_one_symbol() {
    let node = |index| Some(ExportVersion::Node(index));
    for (text, name, lld) in [
        ("V1 { local: foo; }; V2 { global: foo; bar; };", "foo", None),
        (
            "V1 { local: foo; }; V2 { global: foo; bar; };",
            "bar",
            node(1),
        ),
        (
            "V1 { global: foo; bar; }; V2 { local: foo; };",
            "foo",
            node(0),
        ),
        ("V1 { global: f*; bar; }; V2 { local: f*; };", "foo", None),
        (
            "V1 { local: f*; }; V2 { global: f*; bar; };",
            "foo",
            node(1),
        ),
        ("V1 { global: *; }; V2 { local: *; };", "foo", None),
        ("V1 { local: *; }; V2 { global: *; };", "foo", node(1)),
    ] {
        // GNU ld refuses each script ("duplicate expression"); LLD warns.
        let error = VersionScript::parse(text).unwrap_err().to_string();
        assert!(error.contains("duplicate expression"), "{text}: {error}");
        let script = VersionScript::parse_with(text, true).unwrap();
        assert_eq!(script.classify(name.as_bytes()), lld, "{text} {name}");
    }
}
