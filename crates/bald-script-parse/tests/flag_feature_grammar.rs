use bald_script_parse::parse_linking_for;
use bald_script_sections::SecCommand;

fn flags(text: &str, lld: bool) -> Result<(u64, u64, Vec<String>), String> {
    let text = format!("SECTIONS {{ .custom : {{ INPUT_SECTION_FLAGS({text}) *(.one .two) }} }}");
    let script = parse_linking_for(&text, None, false, lld).map_err(|error| error.to_string())?;
    let sections = script.sections.unwrap();
    let output = sections.output(b".custom").unwrap();
    let (want, reject) = output
        .body
        .iter()
        .find_map(|command| match command {
            SecCommand::Input(spec) => Some((spec.want_flags, spec.reject_flags)),
            SecCommand::Assign(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
        })
        .unwrap();
    Ok((want, reject, script.warnings))
}

#[test]
fn input_flag_conjunctions_require_operands_and_separators() {
    for lld in [false, true] {
        for text in [
            "",
            "& SHF_ALLOC",
            "SHF_ALLOC &",
            "SHF_ALLOC && SHF_WRITE",
            "SHF_ALLOC SHF_WRITE",
            "! SHF_WRITE",
            "SHF_ALLOC | SHF_WRITE",
        ] {
            assert!(flags(text, lld).is_err(), "{text}, lld={lld}");
        }
        for text in [
            "SHF_ALLOC & !SHF_WRITE",
            "SHF_ALLOC&!SHF_WRITE",
            "\"SHF_ALLOC\" & !SHF_WRITE",
        ] {
            let (want, reject, warnings) = flags(text, lld).unwrap();
            assert_eq!((want, reject), (2, 1));
            assert!(warnings.is_empty());
        }
    }
}

#[test]
fn lld_masks_use_full_width_frontend_literals() {
    for (text, want, reject) in [
        ("2", 2, 0),
        ("02", 2, 0),
        ("010", 10, 0),
        ("0X2", 2, 0),
        ("FFH", 255, 0),
        ("2K", 2048, 0),
        ("0xffffffffffffffff", u64::MAX, 0),
        ("18014398509481984K", 0, 0),
        ("2&!0x1", 2, 1),
        ("!010", 0, 10),
        ("0", 0, 0),
        ("\"2\"", 2, 0),
    ] {
        let (actual_want, actual_reject, warnings) = flags(text, true).unwrap();
        assert_eq!((actual_want, actual_reject), (want, reject), "{text}");
        assert!(warnings.is_empty());
    }
    for text in [
        "18446744073709551616",
        "0x10000000000000000",
        "0x",
        "0b10",
        "+2",
        "-2",
        "2G",
        "2o",
        "K",
        "h",
        "\"\"",
        "!",
        "!!SHF_ALLOC",
    ] {
        assert!(flags(text, true).is_err(), "{text}");
    }
}

#[test]
fn gnu_unknowns_warn_and_can_never_match_even_when_negated() {
    for text in [
        "UNKNOWN",
        "!UNKNOWN",
        "!!SHF_ALLOC",
        "!",
        "\"\"",
        "SHF_GNU_RETAIN",
        "SHF_COMPRESSED",
        "2",
        "!2",
        "0x10000000000000000",
        "SHF_ALLOC & UNKNOWN",
    ] {
        let (want, reject, warnings) = flags(text, false).unwrap();
        assert_ne!(want & reject, 0, "{text}");
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("unrecognized INPUT_SECTION_FLAG")),
            "{text}"
        );
    }
    assert!(flags("SHF_COMPRESSED", true).unwrap().2.is_empty());
}

#[test]
fn gnu_features_use_ascii_case_and_all_ascii_separators() {
    for text in [
        "sane_expr",
        "SaNe_ExPr",
        "SANE_EXPR\tSANE_EXPR",
        "SANE_EXPR\nSANE_EXPR",
        "SANE_EXPR\rSANE_EXPR",
        "SANE_EXPR\x0bSANE_EXPR",
        "SANE_EXPR\x0cSANE_EXPR",
    ] {
        let script = parse_linking_for(
            &format!("LD_FEATURE(\"{text}\") SECTIONS {{ chosen = 1; }}"),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(script.sections.unwrap().sane_expr(), "{text:?}");
    }
    for text in ["", ", ,\t\n\r\x0b\x0c"] {
        let script = parse_linking_for(
            &format!("LD_FEATURE(\"{text}\") SECTIONS {{ chosen = 1; }}"),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(!script.sections.unwrap().sane_expr());
    }
    for text in ["UNKNOWN", "SANE_EXPR\u{a0}"] {
        assert!(parse_linking_for(&format!("LD_FEATURE(\"{text}\")"), None, false, false).is_err());
    }
    let script = parse_linking_for(
        "LD_FEATURE(\"sane_expr\") LD_FEATURE(\" \t\") SECTIONS { chosen = 1; }",
        None,
        false,
        false,
    )
    .unwrap();
    assert!(script.sections.unwrap().sane_expr());
}
