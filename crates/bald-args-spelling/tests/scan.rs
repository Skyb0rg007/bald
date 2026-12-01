use bald_args_spelling::scan::gnu_operands;

#[test]
fn gnu_operand_counts_follow_long_only_and_optional_values() {
    for arg in ["-o", "--output", "-Map", "--Map", "-rpath", "--rpath", "--version-scr", "-T", "--version-script", "-P"]
    {
        assert_eq!(gnu_operands(arg), Some(1), "{arg}");
    }
    for arg in ["-oout", "--output=out", "-Map=out", "--rpath=lib", "--build-id", "--demangle", "-output", "-static"] {
        assert_eq!(gnu_operands(arg), Some(0), "{arg}");
    }
    assert_eq!(gnu_operands("input.o"), None);
    assert_eq!(gnu_operands("--rpa"), None, "GNU rejects an ambiguous abbreviation");
}
