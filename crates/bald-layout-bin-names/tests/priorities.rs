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
