mod frozen;

#[test]
fn frozen_gnu_pe_long_option_language_agrees() {
    let source = include_str!("frozen/mod.rs");
    let names = source.split('"').skip(1).step_by(2).filter(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    for name in names.chain(["", "o", "é", "--", "unknown-option"]) {
        for spelling in [
            name.to_owned(),
            name.to_uppercase(),
            format!("{name}-unknown"),
        ] {
            for prefix in ["", "-", "--", "---"] {
                for suffix in ["", "=", "=value=tail"] {
                    let arg = format!("{prefix}{spelling}{suffix}");
                    assert_eq!(
                        bald_args_pe_gnu::long_option(&arg),
                        frozen::long_option(&arg),
                        "{arg:?}"
                    );
                }
            }
        }
    }
}
