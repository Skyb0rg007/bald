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
