use bald_input_storage::LinkStorage;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counted(Arc<AtomicUsize>);
impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn parallel_allocation_and_cross_thread_final_destruction_drop_each_value_once() {
    let storage = LinkStorage::new();
    let drops = Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let storage = &storage;
            let drops = &drops;
            scope.spawn(move || {
                for _ in 0..1000 {
                    storage.with_arena(|arena| {
                        arena.boxed(Counted(drops.clone()));
                    });
                    storage.retain(Counted(drops.clone()));
                }
            });
        }
    });
    assert_eq!(drops.load(Ordering::Relaxed), 0);
    std::thread::spawn(move || drop(storage)).join().unwrap();
    assert_eq!(drops.load(Ordering::Relaxed), 16000);
}

#[test]
fn unwinding_a_constructor_preserves_prior_allocations_and_zero_sized_drops() {
    static ZST_DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Zst;
    impl Drop for Zst {
        fn drop(&mut self) {
            ZST_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let storage = LinkStorage::new();
    let drops = Arc::new(AtomicUsize::new(0));
    for _ in 0..32 {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            storage.with_arena(|arena| {
                arena.boxed(Counted(drops.clone()));
                arena.boxed(Zst);
                let _partial = Counted(drops.clone());
                panic!("constructor failed");
            });
        }));
        assert!(result.is_err());
    }
    assert_eq!(drops.load(Ordering::Relaxed), 32);
    drop(storage);
    assert_eq!(drops.load(Ordering::Relaxed), 64);
    assert_eq!(ZST_DROPS.load(Ordering::Relaxed), 32);
}

#[test]
fn switching_owners_never_reuses_live_bytes_and_allocations_remain_disjoint() {
    let a = LinkStorage::new();
    let b = LinkStorage::new();
    let left = a.with_arena(|arena| {
        let bytes = arena.alloc(17);
        bytes.fill(0x55);
        bytes
    });
    b.with_arena(|arena| {
        let bytes = arena.alloc(17);
        bytes.fill(0x66);
    });
    let right = a.with_arena(|arena| {
        let bytes = arena.alloc(17);
        bytes.fill(0x77);
        bytes
    });
    assert_eq!(left, &[0x55; 17]);
    assert_eq!(right, &[0x77; 17]);
    assert_ne!(left.as_ptr(), right.as_ptr());
}
