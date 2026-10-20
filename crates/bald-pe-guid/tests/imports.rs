use bald_pe_guid::{GuidHash, GuidImports};
fn hash(objects: &[&[u8]], imports: &[&[&[u8]]]) -> [u8; 16] {
    let mut hash = GuidHash::new();
    for object in objects {
        hash.mix(object);
    }
    let mut reduction = GuidImports::default();
    for fields in imports {
        reduction.record(fields.iter().copied());
    }
    reduction.mix_into(&mut hash);
    hash.finish()
}
#[test]
fn import_traversal_permutations_preserve_identity_but_object_order_does_not() {
    let a = [b"machine".as_slice(), b"first.dll", b"function"];
    let b = [b"machine".as_slice(), b"second.dll", b"data"];
    let c = [b"other-machine".as_slice(), b"first.dll", b"data"];
    for imports in [
        [&a[..], &b[..], &c[..]],
        [&b[..], &c[..], &a[..]],
        [&c[..], &a[..], &b[..]],
    ] {
        assert_eq!(
            hash(&[b"one", b"two"], &imports),
            hash(&[b"one", b"two"], &[&a, &b, &c])
        );
    }
    assert_ne!(
        hash(&[b"one", b"two"], &[&a]),
        hash(&[b"two", b"one"], &[&a])
    );
}
#[test]
fn record_multiplicity_and_field_boundaries_remain_observable() {
    let one = [b"ab".as_slice(), b"c"];
    let other = [b"a".as_slice(), b"bc"];
    assert_ne!(hash(&[], &[&one]), hash(&[], &[&other]));
    assert_ne!(hash(&[], &[&one, &one]), hash(&[], &[]));
    assert_ne!(hash(&[], &[&one, &other, &one]), hash(&[], &[&one, &other]));
    let mut old = GuidHash::new();
    old.mix(b"object");
    assert_eq!(hash(&[b"object"], &[]), old.finish());
}

#[test]
fn generated_auto_import_serialization_is_derived_from_hashed_inputs() {
    let identity = |generated: [u8; 16], source: [u8; 16]| {
        let mut hash = GuidHash::new();
        hash.object("source.obj", &source);
        hash.object("<auto-import>", &generated);
        hash.finish()
    };
    assert_eq!(identity([1; 16], [2; 16]), identity([3; 16], [2; 16]));
    assert_ne!(identity([1; 16], [2; 16]), identity([1; 16], [4; 16]));
}
