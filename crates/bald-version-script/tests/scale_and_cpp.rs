use bald_version_script::{ExportVersion, VersionScript};
#[test]
fn cpp_exact_precedence_survives_default_nodes_and_appends() {
    let script = VersionScript::parse(
        r#"A { global: extern "C++" { "f()"; }; local: _Z*; }; B { global: *; };"#,
    )
    .unwrap();
    assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(0)));
    let mut script = script.with_default_version("D");
    assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(1)));
    script.append_text("C { global: _Z1fv; };").unwrap();
    assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(1)));
    let local = VersionScript::parse(r#"A { local: extern "C++" { "f()"; }; }; B { global: *; };"#)
        .unwrap();
    assert_eq!(local.classify(b"_Z1fv"), None);
}

#[test]
fn many_chained_nodes_validate_quickly() {
    // Each node names the one before it; the checks once scanned every
    // earlier node, which took seconds at this size.
    let count = 50_000;
    let mut text = String::from("V0 { global: s0; };\n");
    for i in 1..count {
        text.push_str(&format!("V{i} {{ global: s{i}; }} V{};\n", i - 1));
    }
    let start = std::time::Instant::now();
    let vs = VersionScript::parse(&text).unwrap();
    assert_eq!(vs.nodes.len(), count);
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    text.push_str("V7 { global: dup; };\n");
    let error = VersionScript::parse(&text).unwrap_err().to_string();
    assert!(error.contains("duplicate version tag `V7'"), "{error}");
    let error = VersionScript::parse("A { } B;").unwrap_err().to_string();
    assert!(
        error.contains("unable to find version dependency `B'"),
        "{error}"
    );
}

#[test]
fn first_exact_node_wins_across_raw_cpp_and_both_scopes() {
    for lld in [false, true] {
        for first_cpp in [false, true] {
            for local in [false, true] {
                let cpp = r#"extern "C++" { "f()"; }"#;
                let (first, second) = if first_cpp {
                    (cpp, "_Z1fv")
                } else {
                    ("_Z1fv", cpp)
                };
                let script = format!(
                    "A {{ {}: {first}; }}; B {{ global: {second}; }};",
                    if local { "local" } else { "global" }
                );
                let script = VersionScript::parse_with(&script, lld).unwrap();
                assert_eq!(
                    script.classify(b"_Z1fv"),
                    (!local).then_some(ExportVersion::Node(0))
                );
            }
        }
    }
}

#[test]
fn default_symver_preserves_cpp_local_ties_with_exact_globals() {
    for lld in [false, true] {
        for global in ["_Z1fv", r#"extern "C++" { "f()"; }"#] {
            let text = format!(r#"A {{ global: {global}; local: extern "C++" {{ "f()"; }}; }};"#);
            let script = VersionScript::parse_with(&text, lld).unwrap();
            assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(0)));
            let mut script = script.with_default_version("D");
            assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(1)));
            script.append_text("B { global: another; };").unwrap();
            assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(1)));
        }
    }
}

#[test]
fn wildcard_only_scripts_reindex_exact_rules_after_append() {
    for lld in [false, true] {
        for local in [false, true] {
            for cpp in [false, true] {
                let mut script = VersionScript::parse_with(
                    r#"A { global: extern "C++" { f*; }; local: *; };"#,
                    lld,
                )
                .unwrap()
                .with_default_version("D");
                let globals = vec![(); 4096];
                assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(1)));
                assert_eq!(
                    script.classify_global(&globals, 0, b"_Z1fv", true),
                    Some(ExportVersion::Node(1))
                );
                let pattern = if cpp {
                    r#"extern "C++" { "f()"; }"#
                } else {
                    "_Z1fv"
                };
                script
                    .append_text(&format!(
                        "B {{ {}: {pattern}; }};",
                        if local { "local" } else { "global" }
                    ))
                    .unwrap();
                let expected = (!local).then_some(ExportVersion::Node(2));
                assert_eq!(script.classify(b"_Z1fv"), expected);
                assert_eq!(
                    script.classify_global(&globals, 0, b"_Z1fv", true),
                    expected
                );
                assert_eq!(script.classify(b"_Z1gv"), None);
            }
        }
    }
}
