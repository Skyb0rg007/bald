use bald_input_cache_state::CacheHandles;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Released(Arc<AtomicUsize>);
impl Drop for Released {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn failed_links_discard_jobs_without_executing_them() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let storage = LinkStorage::new();
    {
        let cache = CacheHandles::new(None);
        let context = InputContext::new(&storage, cache.recorder(), false, false, None);
        let first = Released(dropped.clone());
        let second = Released(dropped.clone());
        context.defer(move |_| {
            drop(first);
            panic!("job ran after failure");
        });
        context.defer_before_cache(move |_| {
            drop(second);
            panic!("job ran after failure");
        });
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
}
