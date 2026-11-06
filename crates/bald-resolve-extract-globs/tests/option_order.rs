use bald_input_types::LazySym;
use bald_resolve_extract_globs::expand;
use bald_script_name::Name;

#[test]
fn lld_globs_follow_options_and_keep_first_match_archive_order() {
    let a = [LazySym::StrongDef(b"plugin_alpha"), LazySym::StrongDef(b"plugin_extra")];
    let b = [LazySym::StrongDef(b"beta_plugin")];
    let c = [LazySym::StrongDef(b"plugin_alpha")];
    let globs = vec!["beta_*".into(), "plugin_*".into(), "*".into()];
    let prefix = vec![Name::from(b"direct_root".as_slice())];
    let names = |lld| expand(lld, &prefix, &globs, [a.as_slice(), b.as_slice(), c.as_slice()].into_iter());
    assert_eq!(names(true), ["direct_root", "beta_plugin", "plugin_alpha", "plugin_extra"].map(Name::from));
    assert_eq!(names(false), ["direct_root", "plugin_alpha", "plugin_extra", "beta_plugin"].map(Name::from));
}
