use bald_script_parse::parse_linking_for;

#[test]
fn lld_counter_arithmetic_waits_for_input_placement() {
    for assignment in [
        ". = . + 64 / (. - ADDR(.data));",
        ". += 64 / (. - ADDR(.data));",
        ". = ALIGN(64 / (. - ADDR(.data)));",
        ". = . + 64 / SIZEOF(.data);",
    ] {
        let script = format!("SECTIONS {{ .data : {{ *(.data) {assignment} }} }}");
        parse_linking_for(&script, None, false, true).unwrap();
    }
    parse_linking_for(
        "SECTIONS { st = .; .data : { *(.data) } . = . + 64 / (. - st); }",
        None,
        false,
        true,
    )
    .unwrap();
}

#[test]
fn constant_counter_divisors_still_fail_early() {
    for expression in ["64 / 0", "64 % 0", "64 / (2 - 2)"] {
        let script = format!("SECTIONS {{ . = {expression}; }}");
        assert!(parse_linking_for(&script, None, false, true).is_err());
    }
}
