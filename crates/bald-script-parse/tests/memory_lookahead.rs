use bald_script_parse::parse_linking_for;

#[test]
fn gnu_memory_lookahead_keeps_expression_numeric_tokens() {
    for name in [
        "bad", "BAD", "faceh", "abcO", "abDX", "$bad", "bad-ram", "bad,ram",
    ] {
        for lld in [false, true] {
            for length in ["1", "(1)", "1 + 0", "LENGTH(base)"] {
                let prefix = format!(
                    "MEMORY {{ base : ORIGIN = 0, LENGTH = 3 first : ORIGIN = 1, LENGTH = {length} "
                );
                let source = format!("{prefix}{name} : ORIGIN = 8, LENGTH = 9 }}");
                // LLD also rejects the comma inside an unquoted NAME.
                assert_eq!(
                    parse_linking_for(&source, None, false, lld).is_ok(),
                    lld && name != "bad,ram",
                    "{lld}: {source}"
                );
                for separator in [",", ""] {
                    let source =
                        format!("{prefix}{separator}\"{name}\" : ORIGIN = 8, LENGTH = 9 }}");
                    assert_eq!(
                        parse_linking_for(&source, None, false, lld).is_ok(),
                        separator.is_empty() || !lld,
                        "{lld}: {source}"
                    );
                }
                if !lld {
                    let source = format!("{prefix}, {name} : ORIGIN = 8, LENGTH = 9 }}");
                    assert_eq!(
                        parse_linking_for(&source, None, false, false).is_ok(),
                        name != "$bad",
                        "{source}"
                    );
                }
            }
        }
    }
}

#[test]
fn longer_expression_names_and_initial_script_names_remain_names() {
    for name in [
        "badram",
        "abc",
        "cafe",
        "bad_",
        "bad.ram",
        "bad/ram",
        "badK",
        "$badx",
        "fffffffffffffffffhRAM",
        "$fffffffffffffffff_name",
    ] {
        let source =
            format!("MEMORY {{ first : ORIGIN = 1, LENGTH = 2 {name} : ORIGIN = 8, LENGTH = 9 }}");
        assert!(
            parse_linking_for(&source, None, false, false).is_ok(),
            "{source}"
        );
    }
    for name in ["bad", "faceh", "$bad"] {
        let source = format!("MEMORY {{ {name} : ORIGIN = 1, LENGTH = 2 }}");
        assert_eq!(
            parse_linking_for(&source, None, false, false).is_ok(),
            name != "$bad",
            "{source}"
        );
    }
}
