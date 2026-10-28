use bald_response::Arguments;

#[test]
fn raw_first_argument_is_seen_before_expansion() {
    let expected = std::env::args_os().nth(1);
    let error = Arguments::load_with_raw_first(|first| {
        assert_eq!(first, expected.as_deref().and_then(|arg| arg.to_str()));
        Err(bald_error::categorize(
            bald_error::ErrorKind::Environment,
            anyhow::anyhow!("intercepted raw invocation"),
        )
        .into_anyhow())
    })
    .err()
    .unwrap();
    assert_eq!(error.kind(), bald_error::ErrorKind::Environment);
    assert!(error.to_string().contains("intercepted raw invocation"));
}

#[test]
fn expanded_handoff_rejects_truncation_and_invalid_utf8() {
    assert!(Arguments::from_expanded(None, b"unterminated".to_vec()).is_err());
    assert!(Arguments::from_expanded(None, vec![0xff, 0]).is_err());
    let empty = Arguments::from_expanded(None, Vec::new()).unwrap();
    assert_eq!(empty.iter().count(), 0);
    let bytes = "input\u{b}λ.obj\0input\u{c}é.obj\0".as_bytes().to_vec();
    let literal = Arguments::from_expanded(None, bytes).unwrap();
    assert_eq!(
        literal.iter().collect::<Vec<_>>(),
        ["input\u{b}λ.obj", "input\u{c}é.obj"]
    );
}
