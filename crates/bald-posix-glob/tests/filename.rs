use bald_posix_glob::matches;

#[test]
fn native_patterns_preserve_escaping_classes_and_byte_identities() {
    for (pattern, name) in [
        (b"[ab].conf".as_slice(), b"a.conf".as_slice()),
        (b"[^z].conf", b"a.conf"),
        (b"a\\*.conf", b"a*.conf"),
        (b"\\[ab\\]", b"[ab]"),
        (b"[[:digit:]]", b"4"),
        (b"*.conf", b"a\xff.conf"),
        (b"?.conf", b"a.conf"),
    ] {
        assert!(matches(pattern, name).unwrap(), "{pattern:?} {name:?}");
    }
    assert!(!matches(b"*.conf", b".hidden.conf").unwrap());
    assert!(matches(b"\\.hidden.conf", b".hidden.conf").unwrap());
    assert!(!matches(b"[ab].conf", b"z.conf").unwrap());
}

#[cfg(unix)]
#[test]
fn concurrent_matching_restores_each_threads_original_locale() {
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                // SAFETY: a null argument queries the calling thread's locale.
                let before = unsafe { libc::uselocale(std::ptr::null_mut()) };
                assert!(matches(b"[[:digit:]]", b"4").unwrap());
                assert!(!matches(b"[!z]", b"z").unwrap());
                // SAFETY: this again only queries the calling thread's locale.
                let after = unsafe { libc::uselocale(std::ptr::null_mut()) };
                assert_eq!(before, after);
            });
        }
    });
}
