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
        assert_eq!(sections.region_of(name.as_bytes()), b"ram");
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
    assert_eq!(parse_expression_for("ffh", false).unwrap(), Expr::Num(255));
    assert!(parse_expression_for("10000000000000000h", true).is_err());
}

#[test]
fn redeclaration_through_long_region_alias_chains_updates_the_original() {
    for count in [7, 8, 9, 16, 128] {
        let mut text = String::from("MEMORY { ram : ORIGIN = 0x1000, LENGTH = 0x1000 } ");
        let mut target = String::from("ram");
        for index in 0..count {
            text.push_str(&format!("REGION_ALIAS(\"a{index}\", {target}) "));
            target = format!("a{index}");
        }
        text.push_str(&format!(
            "MEMORY {{ {target} : ORIGIN = 0x2000, LENGTH = 0x3000 }} SECTIONS {{}}"
        ));
        let script = parse(&text).unwrap();
        let sections = script.sections.unwrap();
        assert_eq!(sections.regions().len(), 1, "chain length {count}");
        assert_eq!(sections.regions()[0].name, "ram");
        assert_eq!(sections.regions()[0].origin, Expr::Num(0x2000));
        assert_eq!(sections.regions()[0].length, Expr::Num(0x3000));
        assert_eq!(sections.region_of(target.as_bytes()), b"ram");
        assert_eq!(script.warnings.len(), 1);
    }
}

#[test]
fn region_alias_names_and_targets_are_validated_at_declaration() {
    let memory = "MEMORY { ram : ORIGIN = 0x1000, LENGTH = 0x1000 } ";
    for text in [
        format!("{memory} REGION_ALIAS(\"a\", ram) REGION_ALIAS(\"a\", ram)"),
        format!("{memory} REGION_ALIAS(\"ram\", ram)"),
        format!("REGION_ALIAS(\"a\", ram) {memory}"),
        format!("REGION_ALIAS(\"a\", b) REGION_ALIAS(\"b\", a) {memory}"),
        format!("{memory} REGION_ALIAS(\"a\", missing)"),
    ] {
        assert!(parse(&text).is_err(), "accepted {text}");
    }
}
