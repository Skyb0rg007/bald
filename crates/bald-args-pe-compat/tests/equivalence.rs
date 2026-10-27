mod frozen;

#[test]
fn frozen_link_exe_ignored_value_grammar_agrees() {
    let names = include_str!("frozen/mod.rs")
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphabetic()));
    for name in names.chain(["", "nologo", "é", "unknown"]) {
        for spelling in [
            name.to_owned(),
            name.to_uppercase(),
            format!("{name}-unknown"),
        ] {
            for value in [None, Some(""), Some("value"), Some("a:b")] {
                assert_eq!(
                    bald_args_pe_compat::ignored(&spelling, value),
                    frozen::ignored(&spelling, value),
                    "{spelling:?}, {value:?}"
                );
            }
        }
    }
}
