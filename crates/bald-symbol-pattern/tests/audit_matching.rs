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

#[test]
fn locale_predicate_excludes_byte_only_and_llvm_patterns() {
    for text in [
        "name",
        "*",
        "prefix*",
        "*suffix",
        "a*b*c",
        r"literal\?",
        r"literal\[",
    ] {
        assert!(
            !bald_symbol_pattern::Pattern::parse(text).needs_locale(),
            "{text}"
        );
    }
    assert!(
        !bald_symbol_pattern::Pattern::parse_bytes(b"f\\?\xff*", false)
            .unwrap()
            .needs_locale()
    );
    for bytes in [b"f?".as_slice(), b"[a-z]*", b"\xff?"] {
        assert_eq!(
            bald_symbol_pattern::Pattern::parse_bytes(bytes, false)
                .unwrap()
                .needs_locale(),
            cfg!(unix)
        );
        assert!(
            !bald_symbol_pattern::Pattern::parse_bytes(bytes, true)
                .unwrap()
                .needs_locale()
        );
        assert!(!bald_symbol_pattern::Pattern::exact_bytes(bytes).needs_locale());
    }
}
