use bald_script_expr::Expr;
use bald_script_parse::parse_linking_for;
use bald_script_sections::{Command, SecCommand};

fn bytes(text: &str, lld: bool) -> Vec<u8> {
    let source = format!("SECTIONS {{ .data : {{ BYTE(90); ASCIZ \"{text}\" BYTE(165); }} }}");
    let script = parse_linking_for(&source, None, false, lld).unwrap();
    let sections = script.sections.unwrap();
    let Command::Output(output) = &sections.commands[0] else {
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
            _ => panic!(),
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
