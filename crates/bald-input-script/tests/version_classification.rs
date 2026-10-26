use bald_input_script::parse_for;

#[test]
fn gnu_implicit_version_rejects_bytes_ignored_by_explicit_version_lexer() {
    for label in [
        b"\"VER\"".as_slice(),
        b"VER_\xff",
        b"\"VER_\xff\"",
        b"VER_\xc3",
        b"VER-1",
    ] {
        let source = [
            b"VERSION { ".as_slice(),
            label,
            b" { global: plain; local: *; }; }",
        ]
        .concat();
        assert!(
            parse_for(&source, None, false).unwrap().is_none(),
            "{label:?}"
        );
        assert!(bald_script::parse_linking_bytes_for(&source, None, false, false).is_ok());
    }
}

#[test]
fn implicit_version_keeps_raw_quoted_patterns_and_comments() {
    for lld in [false, true] {
        for source in [
            b"VERSION { V1 { global: \"raw\xff\"; local:*; }; }".as_slice(),
            b"VERSION { /* raw\xff } */ V1 { global: plain; # raw\xc3 }\n local:*; }; }",
            b"VERSION { V1 { global: extern \"C++\" { \"foo()\"; }; local:*; }; }",
        ] {
            assert!(
                parse_for(source, None, lld).unwrap().is_some(),
                "lld={lld}: {source:?}"
            );
        }
    }
    assert!(
        parse_for(b"VERSION { \"VER\" { global: plain; }; }", None, true)
            .unwrap()
            .is_some()
    );
}
