use bald_script_parse::{parse_linking_bytes_for, parse_linking_for, parse_with};
use bald_script_sections::{Command, SecCommand};

#[test]
fn ignored_elf_commands_do_not_enter_the_fill_stream() {
    for lld in [false, true] {
        let script = parse_linking_for(
            "SECTIONS { .data : { FILL(0x1234) CONSTRUCTORS SORT(CONSTRUCTORS) \
             SORT_BY_NAME(CONSTRUCTORS) CREATE_OBJECT_SYMBOLS BYTE(7) } }",
            None,
            false,
            lld,
        )
        .unwrap();
        let sections = script.sections.unwrap();
        let Command::Output(output) = &sections.commands()[0] else {
            panic!()
        };
        assert_eq!(output.body.len(), 2);
        assert!(matches!(&output.body[0], SecCommand::Fill(fill) if !fill.bytes.is_empty()));
        assert!(matches!(&output.body[1], SecCommand::Data(data) if data.size == 1));
    }
}

#[test]
fn lld_squad_has_no_data_ids_or_evaluation_effects() {
    for operand in [
        "7",
        "missing",
        "1 / 0",
        "",
        "?",
        "foo bar",
        "1 +",
        "1 /* ) */ / 0",
        "\"x)\"",
    ] {
        let source = format!("SECTIONS {{ .data : {{ BYTE(1) SQUAD({operand}) BYTE(2) }} }}");
        let script = parse_linking_for(&source, None, false, true).unwrap();
        let sections = script.sections.unwrap();
        let Command::Output(output) = &sections.commands()[0] else {
            panic!()
        };
        assert_eq!(output.body.len(), 2, "{operand}");
        let SecCommand::Data(data) = &output.body[1] else {
            panic!()
        };
        assert_eq!(data.id.index(), 1);
    }
    let script =
        parse_linking_for("SECTIONS { .data : { SQUAD(7) } }", None, false, false).unwrap();
    let sections = script.sections.unwrap();
    let Command::Output(output) = &sections.commands()[0] else {
        panic!()
    };
    assert!(matches!(&output.body[0], SecCommand::Data(data) if data.size == 8));
    assert!(
        parse_linking_for(
            "SECTIONS { .data : { SQUAD(ALIGN(16)) } }",
            None,
            false,
            true
        )
        .is_err()
    );
}

#[test]
fn empty_feature_lists_preserve_prior_and_included_state() {
    for empty in ["", " ", ",", ", ,"] {
        for enabled in [false, true] {
            let prefix = if enabled {
                "LD_FEATURE(\"SANE_EXPR\") "
            } else {
                ""
            };
            let text = format!(
                "{prefix}LD_FEATURE(\"{empty}\") INCLUDE child SECTIONS {{ .data : {{ BYTE(1) }} }}"
            );
            let load = |_: &std::path::Path| Ok(format!("LD_FEATURE(\"{empty}\")").into_bytes());
            let script = parse_with(&text, Some(&load)).unwrap();
            assert_eq!(script.sections.unwrap().sane_expr(), enabled);
        }
    }
    assert!(parse_with("LD_FEATURE(\"SANE_EXPR,UNKNOWN\")", None).is_err());
}

#[test]
fn lld_squad_ignores_raw_quoted_literal_bytes() {
    let script = parse_linking_bytes_for(
        b"SECTIONS { .data : { BYTE(1) SQUAD(\"\xff)\") BYTE(2) } }",
        None,
        false,
        true,
    )
    .unwrap();
    let sections = script.sections.unwrap();
    let Command::Output(output) = &sections.commands()[0] else {
        panic!()
    };
    assert_eq!(output.body.len(), 2);
}
