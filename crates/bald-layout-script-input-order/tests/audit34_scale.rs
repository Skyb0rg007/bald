use bald_layout_script_input_order::init_priority_of;

/// GNU ld 2.42/2.44 `get_init_priority` reads the digits after the
/// last `.` with `strtoul`, which saturates at `ULONG_MAX` on overflow; for
/// `.ctors.N`/`.dtors.N` the priority is `65535 - N` in unsigned long, so
/// any N of 2^64 - 1 or more gives priority 65536 and sorts with
/// `.ctors.18446744073709551615`.
#[test]
fn ctors_priority_saturates_like_strtoul() {
    assert_eq!(init_priority_of(b".ctors.18446744073709551615"), Some(65536));
    assert_eq!(init_priority_of(b".ctors.99999999999999999999"), Some(65536));
    assert_eq!(init_priority_of(b".dtors.99999999999999999999"), Some(65536));
    // `.init_array` keeps the saturated value, which is above INT_MAX.
    assert_eq!(init_priority_of(b".init_array.99999999999999999999"), None);
    assert_eq!(init_priority_of(b".ctors.5a"), None);
}
