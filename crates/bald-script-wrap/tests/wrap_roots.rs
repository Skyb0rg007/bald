use bald_script_name::Name;
use bald_script_wrap::roots::wrap_roots;

#[test]
fn gc_roots_apply_lld_wrapping_without_changing_gnu_names() {
    let roots: Vec<Name> = ["foo", "__real_foo", "__wrap_foo", "__real_other"]
        .into_iter()
        .map(Name::from)
        .collect();
    let wrap = ["foo".to_owned()];
    let bytes = |names: Vec<Name>| {
        names
            .into_iter()
            .map(|name| name.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        bytes(wrap_roots(roots.clone(), &wrap, true)),
        [
            b"__wrap_foo".to_vec(),
            b"foo".to_vec(),
            b"__wrap_foo".to_vec(),
            b"__real_other".to_vec()
        ]
    );
    assert_eq!(bytes(wrap_roots(roots.clone(), &wrap, false)), bytes(roots));
}

#[test]
fn original_script_reads_are_preserved_before_lld_wrap_redirection() {
    let script =
        bald_script::parse("a = foo; b = __real_foo; c = DEFINED(foo); PROVIDE(unused = foo);")
            .unwrap();
    let mut roots = Vec::new();
    bald_script_wrap::roots::original_reads(
        script.sections.as_ref(),
        &[("alias".into(), "foo".into())],
        &["foo".into()],
        &mut roots,
    );
    assert_eq!(
        roots
            .iter()
            .filter(|(_, condition)| condition.is_none())
            .map(|(n, _)| n.as_bytes())
            .collect::<Vec<_>>(),
        [b"foo", b"foo"]
    );
    assert!(roots.iter().any(|(name, condition)| {
        name.as_bytes() == b"foo"
            && condition
                .as_ref()
                .is_some_and(|name| name.as_bytes() == b"unused")
    }));
}
