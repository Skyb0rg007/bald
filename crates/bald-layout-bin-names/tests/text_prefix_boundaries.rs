use bald_layout_bin_names::orphan_output_name;

#[test]
fn kept_text_groups_require_a_complete_prefix_component() {
    for group in ["hot", "unknown", "unlikely", "startup", "exit", "split"] {
        let output = format!(".text.{group}");
        for input in [output.clone(), format!("{output}.function")] {
            assert_eq!(orphan_output_name("a.o", input.as_bytes(), true, true), output.as_bytes());
        }
        let ordinary = format!("{output}suffix");
        assert_eq!(orphan_output_name("a.o", ordinary.as_bytes(), true, true), b".text");
        assert_eq!(orphan_output_name("a.o", output.as_bytes(), false, true), b".text");
    }
}
