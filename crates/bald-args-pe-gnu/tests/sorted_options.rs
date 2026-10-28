use bald_args_pe_gnu::{LONG_OPTIONS, long_option};

#[test]
fn sorted_option_table_accepts_every_exact_spelling() {
    assert!(LONG_OPTIONS.windows(2).all(|pair| pair[0] < pair[1]));
    for option in LONG_OPTIONS {
        assert_eq!(
            long_option(&format!("-{option}")),
            Some(format!("--{option}"))
        );
        assert_eq!(
            long_option(&format!("-{option}=value")),
            Some(format!("--{option}=value"))
        );
        assert_eq!(long_option(&format!("-{option}-unknown")), None);
    }
}
