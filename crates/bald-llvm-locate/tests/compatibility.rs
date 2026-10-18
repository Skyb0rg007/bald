use bald_llvm_locate::compatibility::Selection;
use std::path::Path;

#[test]
fn unknown_versions_keep_default_libraries_usable() {
    let library = Path::new("libLTO");
    assert!(Selection::new(None).accepts(library, Some(18)));
    assert!(Selection::new(Some(25)).accepts(library, None));
    assert!(Selection::new(None).accepts(library, None));
    assert!(Selection::new(None).fallback(&["lib/libLTO.so"]).is_none());
}

#[test]
fn readers_must_be_at_least_as_new_as_the_bitcode() {
    let library = Path::new("libLTO");
    let mut search = Selection::new(Some(25));
    assert!(!search.accepts(library, Some(24)));
    assert!(search.accepts(library, Some(25)));
    assert!(search.accepts(library, Some(26)));
}

#[test]
fn diagnostic_keeps_the_first_incompatible_default() {
    let mut search = Selection::new(Some(25));
    assert_eq!(search.found_description(), "none was found");
    assert!(!search.accepts(Path::new("build-sdk/libLTO"), Some(18)));
    assert!(!search.accepts(Path::new("host/libLTO"), Some(20)));
    assert_eq!(
        search.found_description(),
        "only LLVM 18's build-sdk/libLTO was found"
    );
}
