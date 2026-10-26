use bald_version_script::{ExportVersion, VersionScript};

fn node(index: usize) -> Option<ExportVersion> {
    Some(ExportVersion::Node(index))
}

#[test]
fn prefix_and_suffix_patterns_are_distinct_expressions() {
    for script in [
        "V1 { global: foo*; }; V2 { local: *foo; };",
        "V1 { global: *foo; }; V2 { local: foo*; };",
    ] {
        assert!(VersionScript::parse(script).is_ok(), "{script}");
    }
    let error = VersionScript::parse("V1 { global: foo*; }; V2 { local: foo*; };").unwrap_err();
    assert!(error.to_string().contains("duplicate expression `foo*'"));
}

#[test]
fn unterminated_comments_are_errors_even_after_a_complete_node() {
    for script in ["V { foo; }; /*", "V { foo; }; /* no end", "V { foo; }; /**"] {
        let error = VersionScript::parse(script).unwrap_err();
        assert_eq!(
            bald_error::kind(&error),
            bald_error::ErrorKind::MalformedInput
        );
        assert!(
            error.to_string().contains("unterminated comment"),
            "{error}"
        );
        assert!(VersionScript::check_syntax(script).is_err());
        assert!(bald_version_script::DynamicList::parse_file(script).is_err());
    }
}

#[test]
fn comments_separate_tokens_without_needing_whitespace() {
    let script = VersionScript::parse("V/*name*/{ global: foo/*symbol*/; local: *; };").unwrap();
    assert_eq!(script.nodes[0].name.as_ref().unwrap().as_slice(), b"V");
    assert_eq!(script.classify(b"foo"), node(0));
    assert_eq!(script.classify(b"other"), None);
}

#[test]
fn symbols_and_version_nodes_require_their_semicolons() {
    for script in [
        "V { foo; }",
        "V { foo; } PARENT",
        "V { foo bar; };",
        "V { foo };",
        r#"V { "foo" "bar"; };"#,
        r#"V { extern "C" { foo; } };"#,
        r#"V { extern "C" { foo bar }; };"#,
    ] {
        assert!(
            VersionScript::check_syntax(script).is_err(),
            "accepted {script}"
        );
    }
    // GNU allows the last pattern inside an extern block to omit its ';'.
    assert!(VersionScript::parse(r#"V { extern "C" { foo; bar }; };"#).is_ok());
}

#[test]
fn unsupported_extern_language_is_categorized() {
    let error = VersionScript::parse("V { global: extern \"Rust\" { api; }; };").unwrap_err();

    assert_eq!(
        bald_error::kind(&error),
        bald_error::ErrorKind::UnsupportedFeature
    );
}

#[test]
fn hide_internals() {
    let vs = VersionScript::parse("LIBV_1.0 { global: public_api; foo_*; local: *; };").unwrap();
    assert!(vs.has_named_version());
    assert_eq!(vs.classify(b"public_api"), node(0));
    assert_eq!(vs.classify(b"foo_bar"), node(0)); // glob global
    assert_eq!(vs.classify(b"internal_helper"), None); // local: *
}

#[test]
fn anonymous_node() {
    let vs = VersionScript::parse("{ global: a; b; local: *; };").unwrap();
    assert!(!vs.has_named_version());
    assert_eq!(vs.classify(b"a"), node(0));
    assert_eq!(vs.classify(b"zzz"), None);
}

#[test]
fn unmatched_symbol_uses_explicit_base_version() {
    let vs = VersionScript::parse("V { global: named; };").unwrap();
    assert_eq!(vs.classify(b"other"), Some(ExportVersion::Base));
}

#[test]
fn exact_beats_local_wildcard() {
    let vs = VersionScript::parse("V { global: keep; local: *; };").unwrap();
    assert_eq!(vs.classify(b"keep"), node(0));
    assert_eq!(vs.classify(b"drop"), None);
}

#[test]
fn equally_specific_global_wildcard_beats_local_wildcard() {
    let vs = VersionScript::parse("V { global: helper_???; local: *; helper_*; };").unwrap();
    assert_eq!(vs.classify(b"helper_one"), node(0));
    assert_eq!(vs.classify(b"helper_two"), node(0));
}

#[test]
fn global_wildcard_beats_more_specific_local_wildcard() {
    let vs = VersionScript::parse("V { global: api_*; local: api_a*; *; };").unwrap();
    assert_eq!(vs.classify(b"api_alpha"), node(0));
    assert_eq!(vs.classify(b"api_beta"), node(0));
}

#[test]
fn later_global_wildcard_selects_version() {
    let vs = VersionScript::parse("V1 { global: api_a*; }; V2 { global: api_*; local: *; } V1;")
        .unwrap();
    assert_eq!(vs.classify(b"api_alpha"), node(1));
    assert_eq!(vs.classify(b"api_beta"), node(1));
}

#[test]
fn specific_local_wildcard_beats_global_star() {
    let vs =
        VersionScript::parse("V1 { global: *; }; V2 { global: helper_one; local: [ahp]*; } V1;")
            .unwrap();
    assert_eq!(vs.classify(b"helper_one"), node(1));
    assert_eq!(vs.classify(b"helper_two"), None);
    assert_eq!(vs.classify(b"private_hidden"), None);
}

#[test]
fn specific_global_wildcard_beats_local_star() {
    let vs = VersionScript::parse("V1 { global: api_*; }; V2 { global: api_a*; local: *; } V1;")
        .unwrap();
    assert_eq!(vs.classify(b"api_alpha"), node(1));
    assert_eq!(vs.classify(b"api_beta"), node(0));
    assert_eq!(vs.classify(b"api_gamma"), node(0));
}

#[test]
fn quoted_patterns_are_literal() {
    let vs = VersionScript::parse(r#"V { global: "api_alpha"; "api_*"; local: *; };"#).unwrap();
    assert_eq!(vs.classify(b"api_alpha"), node(0));
    assert_eq!(vs.classify(b"api_*"), node(0));
    assert_eq!(vs.classify(b"api_beta"), None);
}

#[test]
fn two_nodes_with_parent() {
    let vs = VersionScript::parse("V1 { global: a; local: *; }; V2 { global: b; } V1;").unwrap();
    assert_eq!(vs.nodes.len(), 2);
    assert_eq!(vs.classify(b"a"), node(0));
    assert_eq!(vs.classify(b"b"), node(1));
    assert_eq!(vs.nodes[1].parents, ["V1"]);
}

#[test]
fn extern_cpp_patterns_match_demangled_itanium_names() {
    let vs = VersionScript::parse(
        r#"V {
            global: extern "C++" { ns::api*; "ns::exact(int)"; };
            local: *;
        };"#,
    )
    .unwrap();
    assert_eq!(vs.classify(b"_ZN2ns3apiEi"), node(0));
    assert_eq!(vs.classify(b"_ZN2ns5exactEi"), node(0));
    assert_eq!(vs.classify(b"_ZN2ns6hiddenEi"), None);
    assert_eq!(vs.classify(b"plain_c_name"), None);
}

#[test]
fn extern_cpp_patterns_match_names_that_do_not_demangle() {
    let vs = VersionScript::parse(
        r#"V { global: extern "C++" { main; "c_api"; plain_*; }; local: *; };"#,
    )
    .unwrap();
    assert_eq!(vs.classify(b"main"), node(0));
    assert_eq!(vs.classify(b"c_api"), node(0));
    assert_eq!(vs.classify(b"plain_one"), node(0));
    assert_eq!(vs.classify(b"other"), None);
}

#[test]
fn symver_names_match_only_their_own_node() {
    let vs = VersionScript::parse("V1 { global: bar; local: *; }; V2 { local: f*; } V1;").unwrap();
    assert_eq!(vs.classify(b"foo@V1"), None);
    assert_eq!(vs.classify(b"foo@@V2"), None);
    assert_eq!(vs.classify(b"bar@@V2"), node(1));
    assert_eq!(vs.classify_versioned(b"foo", b"V3", false), None);
}

#[test]
fn malformed_node_sets_are_refused_like_gnu_ld() {
    for (script, message) in [
        ("V1 { foo; }; V1 { };", "duplicate version tag `V1'"),
        (
            "V1 { foo; }; V2 { } V9;",
            "unable to find version dependency `V9'",
        ),
        (
            "V2 { } V1; V1 { foo; };",
            "unable to find version dependency `V1'",
        ),
        ("V1 { foo; }; { local: *; };", "anonymous version tag"),
        (
            "V1 { foo; }; V2 { local: foo; };",
            "duplicate expression `foo'",
        ),
    ] {
        let error = VersionScript::parse(script).err().unwrap();
        assert!(error.to_string().contains(message), "{script}: {error}");
    }
    // One node may list a name both ways; GNU ld compares nodes only.
    assert!(VersionScript::parse("V1 { global: foo; local: foo; };").is_ok());
}

#[test]
fn quoted_utf8_names_keep_their_encoding() {
    let vs = VersionScript::parse("V { global: \"caf\u{e9}\"; local: *; };").unwrap();
    assert_eq!(vs.classify("caf\u{e9}".as_bytes()), node(0));
}

#[test]
fn default_version_takes_unmatched_globals_only() {
    let vs = VersionScript::parse("V1 { global: foo; }; V2 { local: h*; } V1;")
        .unwrap()
        .with_default_version("libx.so");
    assert_eq!(vs.classify(b"foo"), node(1));
    assert_eq!(vs.classify(b"hidden"), None);
    assert_eq!(vs.classify(b"other"), node(0));
}

#[test]
fn extern_c_patterns_still_match_raw_names() {
    let vs = VersionScript::parse(r#"V { global: extern "C" { api_*; }; local: *; };"#).unwrap();
    assert_eq!(vs.classify(b"api_one"), node(0));
    assert_eq!(vs.classify(b"_Z7api_onev"), None);
}

#[test]
fn escaped_names_without_wildcards_are_exact() {
    // ld's realsymbol: `a\*b` names `a*b` alone, and an exact name beats
    // the later node's wildcard.
    let vs =
        VersionScript::parse(r"V1 { global: a\*b; fo\o; }; V2 { global: a*; fo*; } V1;").unwrap();
    assert_eq!(vs.classify(b"a*b"), node(0));
    assert_eq!(vs.classify(b"foo"), node(0));
    assert_eq!(vs.classify(b"foobar"), node(1));
}

#[test]
fn several_dependencies_are_kept_and_each_must_precede_the_child() {
    let script = VersionScript::parse("V1 {}; V2 {}; V3 { foo; } V2 V1;").unwrap();
    assert_eq!(script.nodes[2].parents, ["V2", "V1"]);
    for text in ["V1 {}; V2 {} V1 missing;", "V1 {} V2; V2 {};"] {
        assert!(VersionScript::parse(text).is_err(), "{text}");
    }
}

#[test]
fn dynamic_lists_reject_version_nodes_dependencies_and_visibility_scopes() {
    use bald_version_script::DynamicList;
    for text in [
        "V { foo; };",
        "{ foo; } V;",
        "{ global: foo; };",
        "{ local: foo; };",
    ] {
        assert!(DynamicList::parse_file(text).is_err(), "{text}");
        assert!(DynamicList::default().add_file(text).is_err(), "{text}");
    }
    let text = "{ foo; }; { extern \"C++\" { \"bar()\"; }; baz*; extern; };";
    assert!(DynamicList::parse_file(text).is_ok());
    let mut list = DynamicList::default();
    list.add_file(text).unwrap();
    assert!(list.matches(b"foo", false));
    assert!(list.matches(b"baz1", false));
    assert!(list.matches(b"_Z3barv", false));
    assert!(list.matches(b"extern", false));
}
