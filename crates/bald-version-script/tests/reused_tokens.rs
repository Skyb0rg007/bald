use bald_version_script::VersionScript;
use bald_version_script_lex::tokenize_gnu_implicit;

#[test]
fn checked_implicit_tokens_keep_parent_merge_order_and_raw_literals() {
    let mut script = VersionScript::parse("FIRST { global: first; };").unwrap();
    let body = b"SECOND { global: \"raw\xff\"; second; } FIRST;";
    script
        .append_tokenized(body, tokenize_gnu_implicit(body).unwrap())
        .unwrap();
    assert!(script.has_named_version());
    let duplicate = b"FIRST { global: third; };";
    assert!(
        script
            .append_tokenized(duplicate, tokenize_gnu_implicit(duplicate).unwrap())
            .is_err()
    );
}

#[test]
fn checked_implicit_tokens_keep_symbol_and_node_policies() {
    for body in [
        b"V { global: plain; }; W { local: plain; };".as_slice(),
        b"A$B { global: plain; };",
    ] {
        assert!(
            VersionScript::parse_tokenized(body, tokenize_gnu_implicit(body).unwrap(), false)
                .is_err()
        );
    }
}
