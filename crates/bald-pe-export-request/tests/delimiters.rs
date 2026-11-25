use bald_pe_export_request::parse_export;

type Parsed = Result<(Vec<u8>, Vec<u8>, bool, Option<u16>, bool, bool, bool), String>;

fn parse(value: &[u8]) -> Parsed {
    parse_export(value, "audit")
        .map(|r| (r.name.into(), r.target.into(), r.forwarder, r.ordinal, r.noname, r.data, r.private))
        .map_err(|error| format!("{error:#}"))
}

fn ok(name: &str, target: &str, forwarder: bool) -> Parsed {
    Ok((name.into(), target.into(), forwarder, None, false, false, false))
}

#[test]
fn the_first_equals_sign_splits_name_and_target_and_a_dot_makes_a_forwarder() {
    assert_eq!(parse(b"a"), ok("a", "a", false));
    assert_eq!(parse(b"a.b"), ok("a.b", "a.b", false));
    assert_eq!(parse(b"a=b"), ok("a", "b", false));
    assert_eq!(parse(b"a=b=c"), ok("a", "b=c", false));
    assert_eq!(parse(b"a==b"), ok("a", "=b", false));
    assert_eq!(parse(b"a=M.t"), ok("a", "M.t", true));
    assert_eq!(parse(b"\xff=x"), Ok((vec![0xff], b"x".to_vec(), false, None, false, false, false)));
    for length in [15, 16, 31, 32, 63, 64, 255, 256, 1023] {
        let name = "n".repeat(length);
        assert_eq!(parse(format!("{name}=MODULE.target").as_bytes()), ok(&name, "MODULE.target", true));
        assert_eq!(parse(format!("{name},@17,NONAME").as_bytes()).unwrap().3, Some(17));
    }
}

#[test]
fn empty_names_options_and_forwarder_parts_are_errors() {
    let empty = "audit: /EXPORT directive has an empty public or target name";
    for value in ["", ",", "=", "a=", "=a"] {
        assert_eq!(parse(value.as_bytes()), Err(empty.into()), "{value:?}");
    }
    for value in ["a=M.", "a=.t"] {
        assert_eq!(parse(value.as_bytes()), Err("audit: /EXPORT forwarder has an empty module or symbol".into()));
    }
    assert_eq!(parse(b"a,,DATA"), Ok((b"a".to_vec(), b"a".to_vec(), false, None, false, true, false)));
    assert_eq!(parse(b"a,DATA,"), parse(b"a,,DATA"));
    assert_eq!(parse(b"a=b,c"), Err("audit: unsupported /EXPORT option `c`".into()));
    assert_eq!(parse(b"a,=="), Err("audit: unsupported /EXPORT option `==`".into()));
    assert_eq!(
        parse(b"a,DATA,NONAME,PRIVATE"),
        Err("audit: a NONAME export requires an explicit ordinal before NONAME".into())
    );
}
