use bald_script_parse::{parse, parse_linking_for};

#[test]
fn header_load_address_and_region_conflict_even_for_empty_overlay_groups() {
    for members in ["", ".one { BYTE(1) }"] {
        for trailer in ["AT>ROM", ">RAM AT>ROM"] {
            let text = format!(
                "MEMORY {{ RAM : ORIGIN = 0x400000, LENGTH = 0x1000000 ROM : ORIGIN = 0x900000, LENGTH = 0x10000 }} SECTIONS {{ OVERLAY 0x900000 : AT(0x900000) {{ {members} }} {trailer} }}"
            );
            let error = parse(&text).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("both a load address and a load region")
            );
        }
    }
}

#[test]
fn gnu_overlay_defaults_run_region_to_load_region_and_keeps_explicit_run_region() {
    for (trailer, expected) in [("AT>ROM", "ROM"), (">RAM AT>ROM", "RAM")] {
        let text = format!(
            "MEMORY {{ RAM : ORIGIN = 0x400000, LENGTH = 0x1000000 ROM : ORIGIN = 0x900000, LENGTH = 0x10000 }} SECTIONS {{ OVERLAY 0x900000 : {{ .one {{ BYTE(1) }} .two {{ BYTE(2) }} }} {trailer} }}"
        );
        let sections = parse(&text).unwrap().sections.unwrap();
        for name in [b".one".as_slice(), b".two"] {
            let section = sections.output(name).unwrap();
            assert_eq!(section.region.as_deref(), Some(expected.as_bytes()));
            assert_eq!(section.lma_region.as_deref(), Some(b"ROM".as_slice()));
        }
    }
    let ordinary = parse("MEMORY { ROM : ORIGIN = 0x900000, LENGTH = 0x10000 } SECTIONS { .one 0x500000 : { BYTE(1) } AT>ROM }").unwrap().sections.unwrap();
    assert!(ordinary.output(b".one").unwrap().region.is_none());
}

#[test]
fn empty_gnu_load_region_group_and_lld_run_region_keep_their_existing_policies() {
    let empty = parse("MEMORY { ROM : ORIGIN = 0x900000, LENGTH = 0x10000 } SECTIONS { OVERLAY 0x500000 : {} AT>ROM }").unwrap().sections.unwrap();
    assert_eq!(empty.names().count(), 0);
    let lld = parse_linking_for("MEMORY { RAM : ORIGIN = 0x500000, LENGTH = 0x10000 } SECTIONS { OVERLAY 0x500000 : AT(0x900000) { .one { BYTE(1) } } >RAM }", None, false, true).unwrap().sections.unwrap();
    assert_eq!(
        lld.output(b".one").unwrap().region.as_deref(),
        Some(b"RAM".as_slice())
    );
    assert!(lld.output(b".one").unwrap().lma_region.is_none());
}

#[test]
fn ordinary_load_address_region_conflict_is_independent_of_section_contents_and_flags() {
    for lld in [false, true] {
        for (kind, body) in [
            ("", "BYTE(1)"),
            ("", ""),
            ("", "*(.zero)"),
            ("(NOLOAD)", "*(.probe)"),
        ] {
            for trailer in ["AT>ROM", ">RAM AT>ROM"] {
                let prefix = "MEMORY { RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000000 ROM (rwx) : ORIGIN = 0x900000, LENGTH = 0x10000 }";
                let conflict = format!(
                    "{prefix} SECTIONS {{ .probe 0x500000 {kind} : AT(0x900000) {{ {body} }} {trailer} }}"
                );
                assert!(parse_linking_for(&conflict, None, false, lld).is_err());
                let valid = format!(
                    "{prefix} SECTIONS {{ .probe 0x500000 {kind} : {{ {body} }} {trailer} }}"
                );
                assert!(parse_linking_for(&valid, None, false, lld).is_ok());
            }
        }
    }
}

#[test]
fn discarded_sections_parse_single_load_clauses_and_reject_the_conflict() {
    for lld in [false, true] {
        for (header, trailer, valid) in [
            ("AT(0x900000)", ">RAM", true),
            ("", ">RAM AT>ROM", true),
            ("AT(0x900000)", ">RAM AT>ROM", false),
        ] {
            let text = format!(
                "MEMORY {{ RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000000 ROM (rwx) : ORIGIN = 0x900000, LENGTH = 0x10000 }} SECTIONS {{ /DISCARD/ : {header} {{ *(.probe) }} {trailer} }}"
            );
            let result = parse_linking_for(&text, None, false, lld);
            assert_eq!(result.is_ok(), valid, "lld={lld}: {header} {trailer}");
            if let Ok(script) = result {
                assert!(matches!(
                    script.sections.unwrap().commands()[0],
                    bald_script_sections::Command::Discard(_)
                ));
            }
        }
        for (expression, valid) in [("missing", true), ("1 / 0", lld)] {
            let text = format!("SECTIONS {{ /DISCARD/ : AT({expression}) {{ *(.probe) }} }}");
            assert_eq!(parse_linking_for(&text, None, false, lld).is_ok(), valid);
        }
    }
}
