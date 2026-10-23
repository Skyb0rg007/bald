use bald_script::{parse, parse_expression_for};
use bald_script_expr::Expr;

#[test]
fn region_alias_chains_resolve_to_the_original_region() {
    let script = parse(
        "MEMORY { ram : ORIGIN = 0x1000, LENGTH = 0x1000 } \
         REGION_ALIAS(\"first\", ram) REGION_ALIAS(\"second\", first) \
         REGION_ALIAS(\"third\", second) SECTIONS {}",
    )
    .unwrap();
    let sections = script.sections.unwrap();
    for name in ["first", "second", "third"] {
        assert_eq!(sections.region_of(name), "ram");
    }
    assert!(parse("REGION_ALIAS(\"a\", b) REGION_ALIAS(\"b\", a) SECTIONS {}").is_err());
}

#[test]
fn lld_hex_suffix_is_numeric_even_without_a_leading_digit() {
    for (text, value) in [("0ah", 10), ("ffh", 255), ("FfH", 255)] {
        assert_eq!(parse_expression_for(text, true).unwrap(), Expr::Num(value));
    }
    assert_eq!(
        parse_expression_for("h", true).unwrap(),
        Expr::Sym("h".into())
    );
    assert_eq!(
        parse_expression_for("ffh", false).unwrap(),
        Expr::Sym("ffh".into())
    );
    assert!(parse_expression_for("10000000000000000h", true).is_err());
}
