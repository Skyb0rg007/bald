use bald_plt_unwind::Plan;

#[test]
fn invalid_cie_and_missing_output_keep_their_original_literal_payloads() {
    let invalid = match Plan::new(true, 1, Some(2), &[]) {
        Err(error) => error,
        Ok(_) => panic!("CIE following its FDE accepted"),
    };
    assert_eq!(
        invalid.downcast_ref::<&str>(),
        Some(&"reused PLT CIE follows its FDE")
    );
    assert_eq!(invalid.chain().count(), 1);
    let plan = Plan::new(true, 0, None, &[]).unwrap();
    let missing = plan.write(&mut [], 0, &[]).unwrap_err();
    assert_eq!(
        missing.downcast_ref::<&str>(),
        Some(&"PLT CIE exceeds EH output")
    );
    assert_eq!(missing.chain().count(), 1);
    assert!(missing.source().is_none());
}
