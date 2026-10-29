use bald_layout_script_output::pass::absent_header;
use bald_script_expr::Expr;
use bald_script_sections::OutputSection;

#[test]
fn invalid_absent_section_alignment_keeps_flavor_and_literal_error_payload() {
    let output = OutputSection {
        align: Some(Expr::Num(3)),
        ..Default::default()
    };
    let error = absent_header(&output, 0, 0, true, false, |_, _, _| Ok(3)).unwrap_err();
    assert_eq!(
        error.downcast_ref::<&str>(),
        Some(&"alignment must be power of 2")
    );
    assert!(error.source().is_none());
    assert_eq!(error.chain().count(), 1);
    assert!(absent_header(&output, 0, 0, false, false, |_, _, _| Ok(3)).is_ok());
}

#[test]
fn assignment_owned_empty_output_retains_at_without_forcing_unused_at() {
    let output = OutputSection {
        at: Some(Expr::Num(0x700000)),
        align: Some(Expr::Num(4096)),
        ..Default::default()
    };
    let evaluate = |expression: &Expr, _: u64, _: bool| {
        let Expr::Num(value) = expression else {
            panic!("expected constant header expression")
        };
        Ok(*value)
    };
    assert_eq!(
        absent_header(&output, 0x403008, 0x403008, false, true, evaluate).unwrap(),
        (0x404000, 4096, Some(0x700000))
    );
    assert_eq!(
        absent_header(&output, 0x403008, 0x403008, false, false, evaluate)
            .unwrap()
            .2,
        None
    );
}
