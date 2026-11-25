use bald_args_pe_gnu::{long_option, long_options};

#[test]
fn sorted_option_table_accepts_every_exact_spelling() {
    let options: Vec<_> = long_options().collect();
    assert!(options.windows(2).all(|pair| pair[0] < pair[1]));
    for option in options {
        assert_eq!(long_option(&format!("-{option}")), Some(format!("--{option}")));
        assert_eq!(long_option(&format!("-{option}=value")), Some(format!("--{option}=value")));
        assert_eq!(long_option(&format!("-{option}-unknown")), None);
    }
}

#[test]
fn only_single_dash_lowercase_spellings_are_long_options() {
    assert_eq!(long_option("-dll"), Some("--dll".to_owned()));
    assert_eq!(long_option("-stack=0x1000"), Some("--stack=0x1000".to_owned()));
    for arg in ["dll", "--dll", "---dll", "-DLL", "-", "-=", "-o", "-unknown-option", "-dll-unknown", "-é"] {
        assert_eq!(long_option(arg), None, "{arg:?}");
    }
}
