use bald_input_storage::LinkStorage;
use bald_resolve_types::wrap_rename::build_wrap_rename;
use std::collections::HashMap;

#[test]
fn length_rejections_preserve_exact_wraps_and_removals() {
    for wraps in [
        Vec::new(),
        vec!["malloc".to_owned(), "free".to_owned()],
        vec!["foo".to_owned(), "__real_foo".to_owned(), "foo".to_owned()],
        vec![String::new(), "é".repeat(32)],
        [1, 63, 64, 65, 127, 128, 129, 256]
            .map(|length| "x".repeat(length))
            .to_vec(),
    ] {
        let storage = LinkStorage::new();
        let mut actual = build_wrap_rename(&storage, &wraps);
        let mut expected = HashMap::new();
        let mut queries: Vec<Vec<u8>> = (0..=320).map(|length| vec![b'x'; length]).collect();
        for name in &wraps {
            let original = name.as_bytes().to_vec();
            let real = format!("__real_{name}").into_bytes();
            let wrapped = format!("__wrap_{name}").into_bytes();
            queries.extend([original.clone(), real.clone(), wrapped.clone()]);
            expected.insert(original.clone(), wrapped);
            expected.entry(real).or_insert(original);
        }
        queries.extend([b"not_wrapped".to_vec(), vec![0xff; 64]]);
        let check = |actual: &bald_resolve_types::WrapRenames<'_>,
                     expected: &HashMap<Vec<u8>, Vec<u8>>| {
            assert_eq!(actual.is_empty(), expected.is_empty());
            for query in &queries {
                assert_eq!(
                    actual.get(query).copied(),
                    expected.get(query).map(Vec::as_slice),
                    "wraps={wraps:?}, query={query:?}"
                );
            }
        };
        check(&actual, &expected);
        for query in &queries {
            actual.remove(query);
            expected.remove(query);
            check(&actual, &expected);
        }
    }
}

#[test]
fn explicit_wrap_precedes_real_alias_in_either_order() {
    for wraps in [["__real_x", "x"], ["x", "__real_x"]] {
        let storage = LinkStorage::new();
        let names = wraps.map(str::to_owned);
        let renames = build_wrap_rename(&storage, &names);
        assert_eq!(
            renames.get(b"__real_x").copied(),
            Some(b"__wrap___real_x".as_slice())
        );
    }
}
#[test]
fn lld_real_alias_uses_option_order() {
    for (wraps, expected) in [
        (["__real_x", "x"], b"x".as_slice()),
        (["x", "__real_x"], b"__wrap___real_x".as_slice()),
    ] {
        let storage = LinkStorage::new();
        let names = wraps.map(str::to_owned);
        let renames =
            bald_resolve_types::wrap_rename::build_wrap_rename_mode(&storage, &names, true);
        assert_eq!(renames.get(b"__real_x").copied(), Some(expected));
    }
}
