use bald_script_parse::parse_linking_for;

fn parse(before: &str, after: &str, lld: bool) -> Result<bald_script_types::Script, String> {
    parse_linking_for(&format!("\"NOLOAD\" = 0x420000; \"READONLY\" = 0x420000; \"DSECT\" = 0x420000; base = 0x420000; SECTIONS {{ .probe {before} : {after} {{ BYTE(1) }} }}"),None,false,lld).map_err(|error| error.to_string())
}

#[test]
fn placement_options_enforce_cardinality_and_order() {
    for lld in [false, true] {
        for after in [
            "AT(0x430000) AT(0x430000)",
            "ALIGN(16) ALIGN(16)",
            "SUBALIGN(4) SUBALIGN(4)",
            "ALIGN(16) AT(0x430000)",
            "SUBALIGN(4) ALIGN(16)",
            "ONLY_IF_RO ALIGN(16)",
            "ONLY_IF_RW ONLY_IF_RO",
            "ONLY_IF_RO ONLY_IF_RO",
            "\"ALIGN\"(16)",
        ] {
            assert!(parse("0x420000", after, lld).is_err(), "{after}, lld={lld}");
        }
        for after in [
            "",
            "AT(0x430000)",
            "ALIGN(16)",
            "SUBALIGN(4)",
            "AT(0x430000) ALIGN(16) SUBALIGN(4)",
            "ALIGN(16) SUBALIGN(4) ONLY_IF_RO",
        ] {
            assert!(parse("0x420000", after, lld).is_ok(), "{after}, lld={lld}");
        }
    }
    assert!(parse("0x420000", "ONLY_IF_RO ONLY_IF_RW", false).is_err());
    assert!(parse("0x420000", "ONLY_IF_RO ONLY_IF_RW", true).is_ok());
    for after in [
        "ALIGN_WITH_INPUT",
        "SPECIAL",
        "AT(0x430000) ALIGN_WITH_INPUT SUBALIGN(4) SPECIAL",
    ] {
        assert!(parse("0x420000", after, false).is_ok());
        assert!(parse("0x420000", after, true).is_err());
    }
}

#[test]
fn one_type_group_precedes_the_colon_after_any_address() {
    for lld in [false, true] {
        for before in [
            "0x420000 (NOLOAD) (NOLOAD)",
            "0x420000 (TYPE = 0x70000001) (TYPE = 0x70000002)",
            "0x420000 (NOLOAD) (TYPE = 0x70000001)",
            "(NOLOAD) 0x420000",
            "(NOLOAD + 1)",
            "0x420000 (\"NOLOAD\")",
            "0x420000 (\"TYPE\" = 1)",
        ] {
            assert!(parse(before, "", lld).is_err(), "{before}, lld={lld}");
        }
        for before in [
            "0x420000 (NOLOAD)",
            "0x420000 (TYPE = 0x70000001)",
            "(0x420000) (NOLOAD)",
            "base (TYPE = 0x70000001)",
            "(\"NOLOAD\")",
        ] {
            assert!(parse(before, "", lld).is_ok(), "{before}, lld={lld}");
        }
    }
    for before in [
        "0x420000 (READONLY)",
        "0x420000 (DSECT)",
        "0x420000 (READONLY (TYPE = 0x70000001))",
        "base (READONLY (TYPE = 0x70000001))",
    ] {
        assert!(parse(before, "", false).is_ok(), "{before}");
        assert!(parse(before, "", true).is_err(), "{before}");
    }
    assert!(parse("0x420000 (READONLY TYPE = 0x70000001)", "", false).is_err());
    assert!(parse("0x420000 (READONLY) (READONLY)", "", false).is_err());
    assert!(parse("0x420000 (READONLY) (NOLOAD)", "", false).is_err());
}

#[test]
fn unsupported_lld_type_words_remain_valid_ordinary_address_symbols() {
    for before in ["(READONLY)", "(DSECT + 1)", "(\"READONLY\")"] {
        let script = parse(before, "", true).unwrap();
        let sections = script.sections.unwrap();
        let probe = sections.output(b".probe").unwrap();
        assert!(probe.addr.is_some());
        assert!(!probe.readonly && !probe.noload && !probe.nonalloc);
    }
}
