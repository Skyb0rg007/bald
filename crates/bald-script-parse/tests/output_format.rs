use bald_script_parse::parse;

fn targets(text: &str) -> Vec<String> {
    parse(text)
        .unwrap_or_else(|e| panic!("{text}: {e}"))
        .target_constraints
}

#[test]
fn three_name_output_format_keeps_endian_alternatives() {
    assert_eq!(
        targets(
            "OUTPUT_FORMAT(\"elf64-littleaarch64\", \"elf64-bigaarch64\", \"elf64-littleaarch64\")"
        ),
        ["elf64-littleaarch64,elf64-bigaarch64,elf64-littleaarch64"]
    );
    assert_eq!(
        targets("OUTPUT_FORMAT(binary , binary , binary)"),
        ["binary"]
    );
    assert_eq!(targets("OUTPUT_FORMAT(elf64-x86-64)"), ["elf64-x86-64"]);
}
