use bald_args_defsym_lex::wrapper;
use bald_script_expr::Expr;

#[test]
fn expression_state_names_end_at_equals_without_spaces() {
    for (kind, provide, hidden) in [
        ("HIDDEN", false, true),
        ("PROVIDE", true, false),
        ("PROVIDE_HIDDEN", true, true),
    ] {
        for text in [
            format!("{kind}(name=0x1234)"),
            format!("{kind}(name = 0x1234)"),
        ] {
            let assign = wrapper(&text, false).unwrap().unwrap();
            assert_eq!(assign.name.as_bytes(), b"name");
            assert_eq!((assign.provide, assign.hidden), (provide, hidden));
            assert!(matches!(assign.expr, Expr::Num(0x1234)));
        }
    }
}

#[test]
fn wrapper_rejects_trailing_or_missing_assignments_and_stays_gnu_only() {
    for text in ["HIDDEN(a=)", "PROVIDE(a=3);b=4", "PROVIDE_HIDDEN(a 3)"] {
        assert!(wrapper(text, false).is_err(), "{text}");
    }
    assert!(wrapper("HIDDEN(a=3)", true).unwrap().is_none());
}

#[test]
fn wrapper_compound_errors_keep_owned_messages() {
    for kind in ["HIDDEN", "PROVIDE", "PROVIDE_HIDDEN"] {
        let error = wrapper(&format!("{kind}(name+=3)"), false).unwrap_err();
        let expected = format!("{kind} requires `=`");
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.downcast_ref::<String>(), Some(&expected));
    }
}
