use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::{Parser, State};

fn fill(src: &str) -> Vec<u8> {
    let mut st = State::default();
    let mut p = Parser {
        src: src.as_bytes(),
        pos: 0,
        st: &mut st,
        load: None,
        include_eof: false,
        output_address: false,
    };
    p.fill_value().unwrap().bytes
}

#[test]
fn conditional_chains_count_toward_the_nesting_limit() {
    let deep = format!("{}0", "0 ? 0 : ".repeat(100_000));
    let mut st = State::default();
    let mut p = Parser {
        src: deep.as_bytes(),
        pos: 0,
        st: &mut st,
        load: None,
        include_eof: false,
        output_address: false,
    };
    let error = p.expr().unwrap_err().to_string();
    assert!(error.contains("nested more than"), "{error}");
    assert_eq!(st.expr_depth, 0);
    let mut st = State::default();
    let mut p = Parser {
        src: b"1 ? 2 ? 3 : 4 : 0 ? 5 : 6",
        pos: 0,
        st: &mut st,
        load: None,
        include_eof: false,
        output_address: false,
    };
    assert!(p.expr().is_ok());
}

#[test]
fn fill_width_follows_the_literal_as_in_ld() {
    assert_eq!(fill("0x90"), [0x90]);
    assert_eq!(fill("0x90 /* nop */"), [0x90]);
    assert_eq!(fill("(0x90)"), [0x90]);
    assert_eq!(fill("+( 0x9090 )"), [0x90, 0x90]);
    assert_eq!(fill("-0x90"), [0xff, 0xff, 0xff, 0x70]);
    assert_eq!(fill("0x90 + 0"), [0, 0, 0, 0x90]);
    assert_eq!(fill("0x10K"), [0, 0, 0x40, 0]);
    assert_eq!(
        fill("0x0102030405060708090a"),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );
    assert_eq!(
        fill("+(0X123456789abcdef0123)"),
        [1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 1, 0x23]
    );
}
#[test]
fn quoted_expression_names_are_never_reclassified() {
    use bald_script_expr::Expr;
    for lld in [false, true] {
        for name in [
            "SIZEOF_HEADERS",
            "sizeof_headers",
            "FFH",
            "ABCh",
            ".",
            "ALIGN",
        ] {
            let source = format!("\"{name}\"");
            let mut st = State {
                lld,
                ..State::default()
            };
            let mut p = Parser {
                src: source.as_bytes(),
                pos: 0,
                st: &mut st,
                load: None,
                include_eof: false,
                output_address: false,
            };
            assert_eq!(p.expr().unwrap(), Expr::Sym(name.into()));
        }
    }
}

#[test]
fn assert_messages_follow_frontend_token_grammar() {
    for lld in [false, true] {
        for (source, accepted) in [
            ("(1)", false),
            ("(1, unquoted)", true),
            ("(1, \"quoted\")", true),
            ("(1, 123)", lld),
            ("(1,)", false),
        ] {
            let mut st = State {
                lld,
                ..State::default()
            };
            let mut p = Parser {
                src: source.as_bytes(),
                pos: 0,
                st: &mut st,
                load: None,
                include_eof: false,
                output_address: false,
            };
            assert_eq!(p.assert_call().is_ok(), accepted, "lld={lld} {source}");
        }
    }
}
