use bald_llvm_glob::{class_len, has_wildcards, normalize};
#[test]
fn exact_names_and_common_globs_need_no_normalization() {
    for text in [r"f\oo", "foo", "f*", "f?o", "f[a-z]o", "f[]a]o", "f[!a]o"] {
        assert_eq!(normalize(text.as_bytes()).unwrap(), None, "{text}");
    }
    assert!(!has_wildcards(br"f\oo"));
}
#[test]
fn llvm_class_bytes_escape_gnu_extensions() {
    assert_eq!(normalize(b"f[[:alpha:]]o").unwrap(), Some(br"f[\[:alpha:]]o".to_vec()));
    assert_eq!(normalize(br"f[\a]o").unwrap(), Some(br"f[\\a]o".to_vec()));
    assert_eq!(class_len(b"[[:alpha:]]").unwrap(), Some(10));
}
#[test]
fn malformed_globs_fail_before_matching() {
    for text in ["f[]o", "f[b-a]o", "f[ao", "f*\\"] {
        assert!(normalize(text.as_bytes()).is_err(), "{text}");
    }
}
#[test]
fn empty_negated_class_becomes_single_wildcard() {
    assert_eq!(normalize(b"f[!]o").unwrap(), Some(b"f?o".to_vec()));
    assert_eq!(normalize(b"[^]").unwrap(), Some(b"?".to_vec()));
}
