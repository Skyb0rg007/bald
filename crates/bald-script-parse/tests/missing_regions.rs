use bald_script_expr::Expr;
use bald_script_parse::parse_linking_for;

#[test]
fn gnu_fill_creates_an_undeclared_region_before_later_aliases() {
    let script = "SECTIONS { .data : { FILL(ORIGIN(missing) + LENGTH(missing)) BYTE(1) } } REGION_ALIAS(\"alias\", missing)";
    let parsed = parse_linking_for(script, None, false, false).unwrap();
    let regions = parsed.sections.unwrap();
    assert_eq!(regions.regions().len(), 1);
    assert_eq!(regions.regions()[0].name.as_bytes(), b"missing");
    assert_eq!(regions.regions()[0].origin, Expr::Num(0));
    assert_eq!(regions.regions()[0].length, Expr::Num(u64::MAX));
    assert_eq!(regions.region_of(b"alias"), b"missing");
    assert_eq!(parsed.warnings.len(), 1);
    assert!(parse_linking_for(script, None, false, true).is_err());
}

#[test]
fn lazy_queries_and_untaken_fill_operands_do_not_predeclare_regions() {
    for script in [
        "x = ORIGIN(missing); REGION_ALIAS(\"alias\", missing)",
        "MEMORY { ram : ORIGIN = ORIGIN(missing), LENGTH = 4096 } REGION_ALIAS(\"alias\", missing)",
        "SECTIONS { .data : { QUAD(ORIGIN(missing)) } } REGION_ALIAS(\"alias\", missing)",
        "SECTIONS { .data : { FILL(0 ? ORIGIN(missing) : 0) BYTE(1) } } REGION_ALIAS(\"alias\", missing)",
    ] {
        assert!(
            parse_linking_for(script, None, false, false).is_err(),
            "{script}"
        );
    }
}

#[test]
fn lld_rejects_undefined_region_queries_during_script_parsing() {
    for script in [
        "x = ORIGIN(missing);",
        "SECTIONS { .data : { QUAD(ORIGIN(missing)) } }",
        "SECTIONS { .data : { QUAD(0 ? LENGTH(missing) : 0) } }",
        "MEMORY { ram : ORIGIN = ORIGIN(later), LENGTH = 4096 later : ORIGIN = 0, LENGTH = 4096 }",
    ] {
        assert!(
            parse_linking_for(script, None, false, true).is_err(),
            "{script}"
        );
    }
}

#[test]
fn gnu_selectors_create_regions_before_later_aliases_and_redeclarations() {
    for selector in [">missing", "AT>missing"] {
        let text = format!(
            "SECTIONS {{ .text 0x400000 : {{ *(.text) }} {selector} }} REGION_ALIAS(\"a\", missing)"
        );
        let parsed = parse_linking_for(&text, None, false, false).unwrap();
        let sections = parsed.sections.unwrap();
        assert_eq!(sections.region_of(b"a"), b"missing");
        assert_eq!(sections.regions()[0].origin, Expr::Num(0));
        assert_eq!(sections.regions()[0].length, Expr::Num(u64::MAX));
        assert_eq!(parsed.warnings.len(), 1);
    }
    let text = "SECTIONS { .text 0x400000 : { *(.text) } >missing } MEMORY { missing : ORIGIN = 0x400000, LENGTH = 4096 }";
    let parsed = parse_linking_for(text, None, false, false).unwrap();
    assert_eq!(
        parsed.sections.unwrap().regions()[0].origin,
        Expr::Num(0x400000)
    );
    assert_eq!(parsed.warnings.len(), 2);
    assert!(bald_script_parse::parse_expression_for("ORIGIN(missing)", true).is_ok());
}

#[test]
fn cached_reference_hints_keep_alias_and_region_names_distinct() {
    let source = "MEMORY { first : ORIGIN = 0x400000, LENGTH = 4096 second : ORIGIN = 0x500000, LENGTH = 4096 } REGION_ALIAS(\"code\", first) REGION_ALIAS(\"data\", second) SECTIONS { .a : { BYTE(1) } >code .b : { BYTE(1) } >code .c : { BYTE(1) } >second .d : { BYTE(1) } >data .e : { BYTE(1) } >first .f : { BYTE(1) } >missing .g : { BYTE(1) } >missing .h : { BYTE(1) } >code }";
    let parsed = parse_linking_for(source, None, false, false).unwrap();
    assert_eq!(parsed.warnings.len(), 1);
    let sections = parsed.sections.unwrap();
    assert_eq!(sections.regions().len(), 3);
    assert_eq!(sections.region_of(b"code"), b"first");
    assert_eq!(sections.region_of(b"data"), b"second");
    assert_eq!(sections.regions()[2].name.as_bytes(), b"missing");
}

#[test]
fn ordered_alias_hints_keep_each_binding_and_restore_the_first() {
    let mut source = "MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x200000 } ".to_owned();
    for index in 0..128 {
        source.push_str(&format!("REGION_ALIAS(\"a{index}\", ram) "));
    }
    source.push_str("SECTIONS { ");
    for index in 0..128 {
        source.push_str(&format!(".s{index} : {{ BYTE(1) }} >a{index} "));
    }
    source.push_str(".back : { BYTE(1) } >a0 }");
    let parsed = parse_linking_for(&source, None, false, false).unwrap();
    assert!(parsed.warnings.is_empty());
    let sections = parsed.sections.unwrap();
    assert_eq!(sections.regions().len(), 1);
    for index in 0..128 {
        assert_eq!(sections.region_of(format!("a{index}").as_bytes()), b"ram");
    }
}
