use bald_args_values::{DefsymRhs, parse_defsym};

#[test]
fn numeric_suffixes_are_expressions_instead_of_aliases() {
    for lld in [false, true] {
        for text in ["ffh", "FFH", "abh", "abcdh", "Ah", "fH"] {
            assert!(
                matches!(parse_defsym(&format!("x={text}"), lld).unwrap().1, DefsymRhs::Expr(value) if value == text)
            );
        }
        for text in ["ffx", "FFX"] {
            let rhs = parse_defsym(&format!("x={text}"), lld).unwrap().1;
            assert_eq!(matches!(rhs, DefsymRhs::Alias(_)), lld);
        }
        for text in ["ffh_extra", "ffh.more", "ffh$tail", "ffhello", "other"] {
            assert!(
                matches!(parse_defsym(&format!("x={text}"), lld).unwrap().1, DefsymRhs::Alias(value) if value == text)
            );
        }
    }
}
