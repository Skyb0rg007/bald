use bald_symbol_pattern::Pattern;

#[test]
fn llvm_empty_negated_classes_consume_one_byte() {
    for pattern in ["[!]", "[^]"] {
        let pattern = Pattern::parse_lld(pattern).unwrap();
        for byte in 0..=255 {
            assert!(pattern.matches(&[byte]));
        }
        assert!(!pattern.matches(b""));
        assert!(!pattern.matches(b"aa"));
    }
    let pattern = Pattern::parse_lld("[!]]").unwrap();
    assert!(pattern.matches(b"a]"));
    assert!(pattern.matches(b"]]"));
    assert!(!pattern.matches(b"a"));
}

#[test]
fn incomplete_gnu_ranges_never_become_literal_brackets() {
    for pattern in ["[a-", "*[a-", "x[a-", "[!a-"] {
        assert!(!Pattern::parse(pattern).matches(pattern.as_bytes()));
    }
    for pattern in ["[", "[a", "[ab"] {
        assert!(Pattern::parse(pattern).matches(pattern.as_bytes()));
    }
}

#[cfg(unix)]
#[test]
fn gnu_uses_environment_locale_while_llvm_consumes_bytes() {
    let Ok(locale) = std::env::var("BALD_TEST_LOCALE") else {
        for locale in ["C", "C.UTF-8"] {
            assert!(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("gnu_uses_environment_locale_while_llvm_consumes_bytes")
                    .env("LC_ALL", locale)
                    .env("BALD_TEST_LOCALE", locale)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        return;
    };
    let utf8 = locale == "C.UTF-8";
    for pattern in ["f?", "f[!a]"] {
        assert_eq!(Pattern::parse(pattern).matches("fé".as_bytes()), utf8);
        assert!(
            !Pattern::parse_lld(pattern)
                .unwrap()
                .matches("fé".as_bytes())
        );
    }
    assert!(Pattern::parse_lld("f??").unwrap().matches("fé".as_bytes()));
}
