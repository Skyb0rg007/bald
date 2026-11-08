use bald_pe_names::diagnostic_symbol;

#[test]
fn gnu_diagnostics_demangle_with_the_target_prefix_and_honor_no_demangle() {
    assert_eq!(diagnostic_symbol(b"_Z7missingi", false, true), "missing(int)");
    assert_eq!(diagnostic_symbol(b"__Z7missingi", true, true), "missing(int)");
    assert_eq!(diagnostic_symbol(b"__Z7missingi", true, false), "__Z7missingi");
    assert_eq!(diagnostic_symbol(b"_plain", true, true), "_plain");
}
