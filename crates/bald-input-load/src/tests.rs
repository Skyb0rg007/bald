use super::*;
fn context(storage: &LinkStorage, dependencies: bool) -> InputContext<'_> {
    let cache = cache::CacheHandles::new(None);
    InputContext::new(storage, cache.recorder(), dependencies, false, None)
}
#[test]
fn direct_dependency_order_survives_out_of_order_reads_and_duplicate_inputs() {
    let storage = LinkStorage::new();
    let reporting = context(&storage, true);
    reporting.note_dependency_inputs([Path::new("b.o"), Path::new("a.o"), Path::new("b.o")]);
    for path in ["a.o", "b.o", "b.o"] {
        reporting.dependencies.record(Path::new(path));
    }
    assert_eq!(reporting.dependencies(), [PathBuf::from("b.o"), PathBuf::from("a.o")]);
    let disabled = context(&storage, false);
    disabled.note_dependency_inputs(std::iter::from_fn(|| panic!("disabled reporting must not visit paths")));
    assert!(disabled.dependencies().is_empty());
}
#[test]
fn direct_dependency_order_uses_the_loaders_remap_position() {
    let storage = LinkStorage::new();
    let cache = cache::CacheHandles::new(None);
    let context = InputContext::new(
        &storage,
        cache.recorder(),
        true,
        false,
        Some(Box::new(|path, position| Some(PathBuf::from(format!("{}.mapped{position}", path.display()))))),
    );
    context.note_dependency_inputs([Path::new("b.o"), Path::new("a.o")]);
    context.dependencies.record(Path::new("a.o.mapped0"));
    context.dependencies.record(Path::new("b.o.mapped0"));
    assert_eq!(context.dependencies(), [PathBuf::from("b.o.mapped0"), PathBuf::from("a.o.mapped0")]);
}
#[test]
fn no_mappings_skip_the_shard_locks() {
    let storage = LinkStorage::new();
    let context = context(&storage, false);
    let guards = context.mapped_inputs.iter().map(|shard| shard.lock().unwrap()).collect::<Vec<_>>();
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
