use bald_args_values::parse_prot;

#[test]
fn protection_grammar_matches_lld() {
    for (text, expected) in [
        ("", 0),
        ("-", 0),
        ("--", 0),
        ("r", 1),
        ("w", 2),
        ("x", 4),
        ("rw", 3),
        ("rwx", 7),
        ("r-x", 5),
        ("rw-", 3),
        ("-r", 1),
        ("x-w-r", 7),
        ("rr--r", 1),
    ] {
        assert_eq!(parse_prot(text).unwrap(), expected, "{text:?}");
    }
    for text in ["none", "NONE", "R", "RW", "RX", "q", "r w", "r\t", "é"] {
        assert!(parse_prot(text).is_err(), "{text:?}");
    }
}
