use bald_script::parse_expression_for;
use bald_script_expr::{ConstEnv, eval};

#[test]
fn lld_does_not_evaluate_untaken_constant_branches() {
    let env = ConstEnv {
        lld: true,
        max_page_size: 4096,
        common_page_size: 4096,
    };
    for (text, value) in [
        ("0 && (1 / 0)", 0),
        ("1 || (1 / 0)", 1),
        ("1 ? 7 : (1 / 0)", 7),
        ("0 ? (1 % 0) : 9", 9),
        ("0 && (1 / 0) && (2 / 0)", 0),
        ("1 || (1 / 0) || (2 / 0)", 1),
    ] {
        let expr = parse_expression_for(text, true).unwrap();
        assert_eq!(eval(&expr, &env).unwrap(), value, "{text}");
        assert!(parse_expression_for(text, false).is_err(), "GNU: {text}");
    }
    for text in ["1 && (1 / 0)", "0 || (1 / 0)", "0 ? 7 : (1 / 0)"] {
        let expr = parse_expression_for(text, true).unwrap();
        assert!(eval(&expr, &env).is_err(), "taken: {text}");
    }
}
