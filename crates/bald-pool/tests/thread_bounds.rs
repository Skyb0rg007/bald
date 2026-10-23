use bald_env::WorkerConfig;
use bald_pool::{sized_builder, threads};
use bald_pool_policy::MAX_THREADS;

#[test]
fn huge_embedding_requests_are_bounded_before_any_pool_allocation() {
    let config = WorkerConfig::default();
    assert_eq!(threads(config, Some(usize::MAX)), MAX_THREADS);
    assert_eq!(threads(config, Some(8)), 8);
    let builder = sized_builder(config, Some(usize::MAX), 1, Some(1), false, false);
    assert_eq!(builder.get_num_threads(), MAX_THREADS);
}
