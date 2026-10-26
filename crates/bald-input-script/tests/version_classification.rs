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

#[test]
fn implicit_version_cache_moves_with_directives_and_keeps_original_bytes() {
    let source = b"VERSION { A { global: first; }; } VERSION { B { global: \"raw\xff\"; } A; }";
    let mut script = parse_for(source, None, false).unwrap().unwrap();
    let expected = script.version.join(&b'\n');
    assert_eq!(script.implicit_version.as_ref().unwrap().text, expected);
    let directives = bald_input_script::directives("input.ld", &mut script).unwrap();
    assert!(script.implicit_version.is_none());
    let checked = directives.implicit_version.unwrap();
    assert_eq!(checked.text, expected);
    assert_eq!(
        checked.tokens,
        bald_version_script_lex::tokenize_bytes_for(&expected, false).unwrap()
    );
    assert!(
        parse_for(source, None, true)
            .unwrap()
            .unwrap()
            .implicit_version
            .is_none()
    );
    assert!(
        parse_for(b"INPUT(input.o)", None, false)
            .unwrap()
            .unwrap()
            .implicit_version
            .is_none()
    );
}
