use bald_layout_bin_names::init_priority;

#[test]
fn lld_default_priority_ties_65536_and_gnu_keeps_its_distinct_default() {
    let output = b".init_array";
    assert!(
        init_priority(b".init_array.bad", output, true)
            == init_priority(b".init_array.65536", output, true)
    );
    assert!(
        init_priority(b".init_array", output, true)
            == init_priority(b".init_array.65536", output, true)
    );
    assert!(
        init_priority(b".init_array.bad", output, false)
            > init_priority(b".init_array.65536", output, false)
    );
    for lld in [false, true] {
        assert!(
            init_priority(b".init_array.00001", output, lld)
                == init_priority(b".init_array.1", output, lld)
        );
        assert!(
            init_priority(b".ctors.65534", output, lld)
                == init_priority(b".init_array.1", output, lld)
        );
        assert!(
            init_priority(b".init_array.0", output, lld)
                < init_priority(b".init_array.1", output, lld)
        );
    }
}

#[test]
fn lld_signed_decimal_last_component() {
    let out = b".init_array";
    let priority = |name: &[u8]| init_priority(name, out, true);
    assert!(priority(b".init_array.-2147483648") < priority(b".init_array.-5"));
    assert!(priority(b".init_array.-5") < priority(b".init_array.0"));
    assert!(priority(b".init_array.x.5") == priority(b".init_array.5"));
    for name in [
        b".init_array.+7".as_slice(),
        b".init_array.2147483648",
        b".init_array.4294967295",
        b".init_array.-2147483649",
    ] {
        assert!(priority(name) == priority(b".init_array"));
    }
    assert!(priority(b".ctors.-2147483648") == priority(b".init_array.-2147418113"));
    assert!(priority(b".ctors.2147483647") < priority(b".init_array.0"));
}

#[test]
fn gnu_zero_empty_and_invalid_priorities() {
    use std::cmp::Ordering;
    let p = |name: &[u8]| init_priority(name, b".init_array", false);
    assert_eq!(
        p(b".init_array.0").gnu_compare(p(b".ctors.65535")),
        Some(Ordering::Equal)
    );
    assert_eq!(
        p(b".init_array.0").gnu_compare(p(b".init_array.1")),
        Some(Ordering::Less)
    );
    assert_eq!(p(b".init_array.").gnu_compare(p(b".init_array.1")), None);
    assert_eq!(p(b".ctors.65536").gnu_compare(p(b".init_array.1")), None);
    assert!(p(b".init_array.") < p(b".init_array"));
}

#[test]
fn gnu_nested_suffix_uses_last_dot_without_legacy_inversion() {
    let p = |name: &[u8]| init_priority(name, b".init_array", false);
    assert!(p(b".init_array.1.2") == p(b".init_array.2"));
    assert!(p(b".init_array.x.5") == p(b".init_array.5"));
    assert!(p(b".ctors.a.300") == p(b".init_array.300"));
    assert!(p(b".ctors.300") == p(b".init_array.65235"));
}
