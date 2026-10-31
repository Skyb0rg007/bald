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
