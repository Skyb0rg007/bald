use bald_args_pe_gnu::{long_option, long_options};

#[test]
fn sorted_option_table_accepts_every_exact_spelling() {
    let options: Vec<_> = long_options().collect();
    assert!(options.windows(2).all(|pair| pair[0] < pair[1]));
    for option in options {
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
