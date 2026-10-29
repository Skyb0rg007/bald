use bald_eh_frame_rewrite::{cfi, cie};

#[test]
fn missing_fields_and_invalid_instructions_keep_their_original_error_payloads() {
    let missing = match cie(&[], 8, false) {
        Err(error) => error,
        Ok(_) => panic!("truncated CIE accepted"),
    };
    assert_eq!(missing.to_string(), "eh_frame: truncated CIE");
    assert_eq!(
        missing.downcast_ref::<&str>(),
        Some(&"eh_frame: truncated CIE")
    );
    assert_eq!(missing.chain().count(), 1);
    assert!(missing.source().is_none());

    let truncated = cfi::locations(&[1], 0, 8).unwrap_err();
    assert_eq!(
        truncated.downcast_ref::<&str>(),
        Some(&"eh_frame: truncated CFI instruction")
    );
    assert_eq!(truncated.chain().count(), 1);

    let unknown = cfi::locations(&[0x1f], 0, 8).unwrap_err();
    let message = "eh_frame: unknown CFI instruction 0x1f in absolute conversion".to_owned();
    assert_eq!(unknown.to_string(), message);
    assert_eq!(unknown.downcast_ref::<String>(), Some(&message));
    assert!(unknown.source().is_none());
    let context = unknown.context("reading unwind input");
    assert_eq!(context.chain().count(), 2);
    assert_eq!(context.downcast_ref::<String>(), Some(&message));
}
