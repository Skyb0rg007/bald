use bald_script::parse_linking_for;
use bald_script_sections::SecCommand;

#[test]
fn lld_fill_values_have_four_bytes_and_reject_overflow() {
    for (expression, bytes) in [
        ("0x90", vec![0, 0, 0, 0x90]),
        ("+(0x1234)", vec![0, 0, 0x12, 0x34]),
        ("0x90 + 0", vec![0, 0, 0, 0x90]),
    ] {
        let text = format!("SECTIONS {{ .probe : {{ FILL({expression}); . += 7; }} }}");
        let script = parse_linking_for(&text, None, false, true).unwrap();
        let output = script.sections.as_ref().unwrap().output(b".probe").unwrap();
        assert!(matches!(&output.body[0], SecCommand::Fill(fill) if fill.bytes == bytes));
    }
    for expression in ["0x100000000", "0xffffffffffffffff", "-1"] {
        let text = format!("SECTIONS {{ .probe : {{ FILL({expression}); }} }}");
        assert!(parse_linking_for(&text, None, false, true).is_err());
        assert!(parse_linking_for(&text, None, false, false).is_ok());
    }
}
