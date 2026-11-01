use crate::{api, cache, matches, matches_symbols};
use bald_execution::Scope;

#[test]
fn locale_cache_refreshes_between_embedded_invocations_and_restores_the_thread() {
    const CHILD: &str = "BALD_LOCALE_CACHE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::locale_cache_refreshes_between_embedded_invocations_and_restores_the_thread",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    // The subprocess has one test thread; no worker is alive during mutation.
    let api = api::get().unwrap();
    let previous = unsafe { (api.uselocale)(std::ptr::null_mut()) };
    for (locale, expected) in [("C.UTF-8", true), ("C", false), ("C.UTF-8", true)] {
        unsafe {
            std::env::set_var("LC_ALL", locale);
        }
        let scope = Scope::enter(None).unwrap();
        let before = cache::CREATIONS.with(|count| count.get());
        for _ in 0..1024 {
            assert_eq!(matches_symbols(b"f?", "fé".as_bytes()).unwrap(), expected);
        }
        assert_eq!(cache::CREATIONS.with(|count| count.get()), before + 1);
        assert_eq!(matches(b"f?", "fé".as_bytes(), 0).unwrap(), expected);
        assert_eq!(cache::CREATIONS.with(|count| count.get()), before + 2);
        assert_eq!(matches_symbols(b"f?", "fé".as_bytes()).unwrap(), expected);
        assert_eq!(cache::CREATIONS.with(|count| count.get()), before + 2);
        assert_eq!(unsafe { (api.uselocale)(std::ptr::null_mut()) }, previous);
        let generation = bald_execution::generation();
        let pool = bald_execution::build(rayon::ThreadPoolBuilder::new().num_threads(2)).unwrap();
        pool.broadcast(|_| {
            assert_eq!(bald_execution::generation(), generation);
            let before = cache::CREATIONS.with(|count| count.get());
            for _ in 0..32 {
                assert_eq!(matches_symbols(b"f?", "fé".as_bytes()).unwrap(), expected);
            }
            assert_eq!(cache::CREATIONS.with(|count| count.get()), before + 1);
        });
        drop(pool);
        drop(scope);
    }
    let available = unsafe {
        (api.newlocale)(libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK, c"en_US.utf8".as_ptr(), std::ptr::null_mut())
    };
    if !available.is_null() {
        unsafe {
            (api.freelocale)(available);
            std::env::set_var("LC_ALL", "en_US.utf8");
        }
        let scope = Scope::enter(None).unwrap();
        assert!(!matches_symbols(b"[[=e=]]", "é".as_bytes()).unwrap());
        assert!(matches(b"[[=e=]]", "é".as_bytes(), 0).unwrap());
        assert!(matches_symbols(b"[[:alpha:]]", "é".as_bytes()).unwrap());
        assert!(!matches_symbols(b"[a-z]", "é".as_bytes()).unwrap());
        assert_eq!(unsafe { (api.uselocale)(std::ptr::null_mut()) }, previous);
        drop(scope);
    }
    assert!(matches(b"bad\0pattern", b"name", 0).is_err());
    assert!(matches(b"*", b"bad\0name", 0).is_err());
    let long = vec![b'a'; 4096];
    assert!(matches(&long, &long, 0).unwrap());
    assert!(!matches(&long, b"a", 0).unwrap());
}
