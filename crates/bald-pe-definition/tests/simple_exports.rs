use bald_pe_definition::{parse_module_definition, simple_gnu_export};

#[test]
fn simple_gnu_lowering_matches_the_full_checked_model() {
    for value in [
        b"pub0=step0".as_slice(),
        b"foo",
        b"_Z3foov=_Z4realv",
        b"foo=private",
        b"data",
    ] {
        let fast = simple_gnu_export("test", value).unwrap();
        let text = [b"EXPORTS\n".as_slice(), value, b"\n"].concat();
        let full = parse_module_definition("test", &text, true);
        assert_eq!(
            fast.ok(),
            full.ok().and_then(|mut def| def.exports.pop()),
            "{value:?}"
        );
    }
}

#[test]
fn grammar_bearing_forms_fall_back_to_the_def_lexer() {
    for value in [
        b"foo @3".as_slice(),
        b"foo @3 NONAME",
        b"foo==bar",
        b"foo,@3",
        b"foo DATA",
        b"foo=other.dll",
        b"foo=DATA",
        b"\"foo\"=bar",
        b"foo,NONAME,@3",
        b"foo @0",
        b"Foo=bar",
        b"foo=bar junk",
    ] {
        assert!(simple_gnu_export("test", value).is_none(), "{value:?}");
    }
}
