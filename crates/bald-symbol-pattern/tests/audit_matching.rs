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
fn gnu_and_llvm_patterns_consume_bytes_in_every_environment_locale() {
    if std::env::var_os("BALD_TEST_LOCALE").is_none() {
        for locale in ["C", "C.UTF-8"] {
            assert!(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("gnu_and_llvm_patterns_consume_bytes_in_every_environment_locale")
                    .env("LC_ALL", locale)
                    .env("BALD_TEST_LOCALE", locale)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        return;
    }
    for pattern in ["f?", "f[!a]"] {
        assert!(!Pattern::parse(pattern).matches("fé".as_bytes()));
        assert!(!Pattern::parse_lld(pattern).unwrap().matches("fé".as_bytes()));
    }
    assert!(Pattern::parse("f??").matches("fé".as_bytes()));
    assert!(Pattern::parse_lld("f??").unwrap().matches("fé".as_bytes()));
}
