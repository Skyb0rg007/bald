use bald_parallel_write::par_flatten;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn empty_inputs_and_nonempty_zero_sized_values_keep_their_semantics() {
    for parts in [
        Vec::<Vec<u32>>::new(),
        vec![Vec::new(), Vec::new()],
        vec![Vec::with_capacity(8), Vec::with_capacity(16)],
    ] {
        let flattened = par_flatten(parts);
        assert!(flattened.is_empty());
        assert_eq!(flattened.capacity(), 0);
    }
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Marker;
    impl Drop for Marker {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let values = par_flatten(vec![(0..17).map(|_| Marker).collect(), Vec::new()]);
    assert_eq!(values.len(), 17);
    assert_eq!(DROPS.load(Ordering::Relaxed), 0);
    drop(values);
    assert_eq!(DROPS.load(Ordering::Relaxed), 17);
}

#[test]
fn overflowing_zero_sized_lengths_are_still_rejected() {
    let parts = vec![Vec::from([(); usize::MAX]), vec![()]];
    assert!(std::panic::catch_unwind(|| par_flatten(parts)).is_err());
}
