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
    assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(3)));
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
