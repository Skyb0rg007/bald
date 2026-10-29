use bald_layout_script_output::pass::absent_header;
use bald_script_expr::Expr;
use bald_script_sections::OutputSection;

#[test]
fn invalid_absent_section_alignment_keeps_flavor_and_literal_error_payload() {
    let output = OutputSection {
        align: Some(Expr::Num(3)),
        ..Default::default()
    };
    let error = absent_header(&output, 0, 0, true, |_, _, _| Ok(3)).unwrap_err();
    assert_eq!(
        error.downcast_ref::<&str>(),
        Some(&"alignment must be power of 2")
    );
    assert!(error.source().is_none());
    assert_eq!(error.chain().count(), 1);
    assert!(absent_header(&output, 0, 0, false, |_, _, _| Ok(3)).is_ok());
}
