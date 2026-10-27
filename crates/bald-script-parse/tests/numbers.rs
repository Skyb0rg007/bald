use bald_script_expr::Expr;
use bald_script_parse::parse_expression;

#[expect(clippy::wildcard_enum_match_arm)]
fn value(text: &str) -> u64 {
    match parse_expression(text).unwrap_or_else(|e| panic!("{text}: {e}")) {
        Expr::Num(value) => value,
        other => panic!("{text} is {other:?}"),
    }
}

#[test]
fn radix_suffixes_and_dollar_hex_are_numbers() {
    assert_eq!(value("1000h"), 0x1000);
    assert_eq!(value("$100"), 0x100);
    assert_eq!(value("10b"), 2);
    assert_eq!(value("17o"), 15);
    assert_eq!(value("10d"), 10);
    assert_eq!(value("$10K + 0x10M + 4K"), 0x4000 + 0x100_0000 + 0x1000);
}

#[test]
fn dollar_names_stay_symbols() {
    assert!(matches!(parse_expression("$1fh").unwrap(), Expr::Sym(name) if name == "$1fh"));
    assert!(matches!(parse_expression("$x").unwrap(), Expr::Sym(name) if name == "$x"));
}

#[test]
fn trailing_letters_are_still_malformed() {
    for text in ["10hx", "0x10h", "1q"] {
        assert!(parse_expression(text).is_err(), "accepted {text}");
    }
}
