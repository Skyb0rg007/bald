use bald_args_pe::PeArgs;
use bald_args_pe_compat::lto_option;

#[test]
fn thin_lto_flags_preserve_paths_and_validate_remapping_grammar() {
    let mut args = PeArgs::default();
    assert!(!lto_option("unrelated", None, &mut args).unwrap());
    assert!(args.lto_tuning.thin_lto.is_none());
    lto_option("thinlto-index-only", Some("One.TXT"), &mut args).unwrap();
    lto_option("thinlto-emit-imports-files", None, &mut args).unwrap();
    lto_option("thinlto-prefix-replace", Some("Old;New;Native"), &mut args).unwrap();
    lto_option("thinlto-object-suffix-replace", Some(".OBJ;.bc"), &mut args).unwrap();
    let thin = args.lto_tuning.thin_lto.as_ref().unwrap();
    assert!(thin.index_only && thin.emit_imports);
    assert_eq!(
        thin.linked_objects.as_deref().unwrap().to_str(),
        Some("One.TXT")
    );
    assert_eq!(thin.prefix_replace.as_deref(), Some("Old;New;Native"));
    assert_eq!(thin.suffix_replace.as_deref(), Some(".OBJ;.bc"));
    for (name, value) in [
        ("thinlto-prefix-replace", Some("missing-separator")),
        ("thinlto-object-suffix-replace", Some("a;b;c")),
        ("thinlto-emit-imports-files", Some("bad")),
    ] {
        assert!(lto_option(name, value, &mut args).is_err());
    }
    lto_option("thinlto-index-only", None, &mut args).unwrap();
    assert!(
        args.lto_tuning
            .thin_lto
            .as_ref()
            .unwrap()
            .linked_objects
            .is_none()
    );
}
