use super::*;
fn context(storage: &LinkStorage, dependencies: bool) -> InputContext<'_> {
    let cache = cache::CacheHandles::new(None);
    InputContext::new(storage, cache.recorder(), dependencies, false, None)
}
#[test]
fn no_mappings_skip_the_shard_locks() {
    let storage = LinkStorage::new();
    let context = context(&storage, false);
    let guards = context
        .mapped_inputs
        .iter()
        .map(|shard| shard.lock().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(context.input_page_chunks(), (Vec::new(), 0));
    drop(guards);
}
#[test]
fn forced_small_and_parallel_mappings_publish_presence_before_return() {
    for parallel in [false, true] {
        let storage = LinkStorage::new();
        let context = context(&storage, false);
        let publish = || {
            let file = tempfile::tempfile().unwrap();
            file.set_len(8192).unwrap();
            let bytes = map_large(&context, Path::new("forced-small"), &file, Some(8192)).unwrap();
            assert_eq!(bytes.len(), 8192);
            assert!(context.has_mapped_inputs.load(Ordering::Acquire));
        };
        if parallel {
            std::thread::scope(|scope| {
                for _ in 0..16 {
                    scope.spawn(publish);
                }
            });
        } else {
            publish();
        }
        assert_eq!(context.input_page_chunks(), (Vec::new(), 0));
    }
}
