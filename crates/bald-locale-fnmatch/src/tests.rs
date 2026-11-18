use crate::{api, matches};

#[test]
fn matching_ignores_the_environment_locale_and_restores_the_thread() {
    const CHILD: &str = "BALD_LOCALE_CACHE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for locale in ["C", "C.UTF-8", "en_US.utf8"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::matching_ignores_the_environment_locale_and_restores_the_thread"])
                .env(CHILD, "1")
                .env("LC_ALL", locale)
                .status()
                .unwrap();
            assert!(status.success(), "{locale}");
        }
        return;
    }
    let api = api::get().unwrap();
    let previous = unsafe { (api.uselocale)(std::ptr::null_mut()) };
    // Bytes, not characters: `é` is two of them in every locale.
    assert!(!matches(b"f?", "fé".as_bytes(), 0).unwrap());
    assert!(matches(b"f??", "fé".as_bytes(), 0).unwrap());
    assert!(!matches(b"[[=e=]]", "é".as_bytes(), 0).unwrap());
    assert!(!matches(b"[[:alpha:]]?", "é".as_bytes(), 0).unwrap());
    assert!(matches(b"*.[[:alpha:]]", b"input.o", 0).unwrap());
    assert!(matches(b"*.[!a-n]", b"input.o", 0).unwrap());
    assert_eq!(unsafe { (api.uselocale)(std::ptr::null_mut()) }, previous);
    assert!(matches(b"bad\0pattern", b"name", 0).is_err());
    assert!(matches(b"*", b"bad\0name", 0).is_err());
    let long = vec![b'a'; 4096];
    assert!(matches(&long, &long, 0).unwrap());
    assert!(!matches(&long, b"a", 0).unwrap());
}
