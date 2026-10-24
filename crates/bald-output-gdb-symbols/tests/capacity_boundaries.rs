use bald_output_gdb_symbols::table::table_size;

#[test]
fn capacity_transitions_leave_an_empty_probe_slot() {
    for (symbols, slots) in [
        (0usize, 1024usize),
        (1, 1024),
        (767, 1024),
        (768, 2048),
        (1535, 2048),
        (1536, 4096),
        (3071, 4096),
        (3072, 8192),
    ] {
        assert_eq!(table_size(symbols).unwrap(), slots);
        assert!(slots > symbols && slots.is_power_of_two());
    }
}

#[test]
fn oversized_load_factors_fail_without_allocating() {
    assert!(table_size(usize::MAX).is_err());
    assert!(table_size(usize::MAX / 4 + 1).is_err());
}
