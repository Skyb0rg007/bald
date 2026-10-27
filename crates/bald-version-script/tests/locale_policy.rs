use bald_version_script::{DynamicList, VersionScript};
#[test]
fn cached_locale_requirements_follow_ingestion_and_append() {
    let mut script = VersionScript::parse("V { global: exact; pre*; a*b*c; local: *; };").unwrap();
    assert!(!script.needs_locale());
    script.append_text("W { global: f?; } V;").unwrap();
    assert_eq!(script.needs_locale(), cfg!(unix));
    assert!(
        !VersionScript::parse_with("V { global: f?; local: *; };", true)
            .unwrap()
            .needs_locale()
    );
    let mut list = DynamicList::default();
    list.add_str("prefix*");
    list.add_cpp_new();
    list.add_all_data();
    assert!(!list.needs_locale());
    list.add_file("{ extern \"C++\" { f?; }; };").unwrap();
    assert_eq!(list.needs_locale(), cfg!(unix));
    let mut llvm = DynamicList::default();
    llvm.add_file_for("{ f?; };", true).unwrap();
    assert!(!llvm.needs_locale());
}
