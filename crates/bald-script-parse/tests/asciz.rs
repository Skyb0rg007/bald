use bald_script_expr::Expr;
use bald_script_parse::parse_linking_bytes_for;
use bald_script_sections::{Command, SecCommand};

fn bytes(text: &str, lld: bool) -> Vec<u8> {
    let source = format!("SECTIONS {{ .data : {{ BYTE(90); ASCIZ \"{text}\" BYTE(165); }} }}");
    raw_bytes(source.as_bytes(), lld)
}

fn raw_bytes(source: &[u8], lld: bool) -> Vec<u8> {
    let script = parse_linking_bytes_for(source, None, false, lld).unwrap();
    let sections = script.sections.unwrap();
    let Command::Output(output) = &sections.commands()[0] else {
        panic!()
    };
    output
        .body
        .iter()
        .map(|command| match command {
            SecCommand::Data(data) => {
                assert_eq!(data.size, 1);
                let Expr::Num(value) = data.expr else {
                    panic!()
                };
                u8::try_from(value).unwrap()
            }
            SecCommand::Assign(_) | SecCommand::Input(_) | SecCommand::Fill(_) => panic!(),
        })
        .collect()
}

#[test]
fn gnu_limits_octal_consumption_to_a_byte() {
    for (source, expected) in [
        (r"\377", &b"\xff"[..]),
        (r"\400", &b" 0"[..]),
        (r"\477", &b"'7"[..]),
        (r"\7777", &b"?77"[..]),
        (r"\378", &b"\x1f8"[..]),
        (r"\000", &b"\0"[..]),
        (r"\1234", &b"S4"[..]),
    ] {
        let mut wanted = vec![90];
        wanted.extend_from_slice(expected);
        wanted.extend_from_slice(&[0, 165]);
        assert_eq!(bytes(source, false), wanted, "{source}");
    }
}

#[test]
fn lld_consumes_asciz_without_emitting_even_a_terminator() {
    for text in ["", "abc", r"\400", r"\000", r"\n", "é"] {
        assert_eq!(bytes(text, true), [90, 165]);
    }
}

#[test]
fn payload_bytes_and_source_nuls_are_distinct_from_escaped_zero() {
    for text in [
        b"raw\xff".as_slice(),
        b"raw\x80",
        b"raw\xc3",
        b"\0tail",
        b"a\0b\0",
        b"a\0",
    ] {
        let source = [
            b"SECTIONS { .data : { BYTE(90); ASCIZ \"".as_slice(),
            text,
            b"\" BYTE(165); } }",
        ]
        .concat();
        let mut expected = vec![90];
        expected.extend_from_slice(text.split(|&b| b == 0).next().unwrap());
        expected.extend_from_slice(&[0, 165]);
        assert_eq!(raw_bytes(&source, false), expected);
        assert_eq!(raw_bytes(&source, true), [90, 165]);
    }
    assert_eq!(bytes(r"a\000b", false), b"Za\0b\0\xa5");
}
