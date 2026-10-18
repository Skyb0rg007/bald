#[test]
fn concurrent_full_recordings_have_distinct_nonzero_identities() {
    let generations: Vec<[u8; 16]> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    (0..64)
                        .map(|_| bald_cache_generation::fresh())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    assert!(!generations.contains(&[0; 16]));
    let unique: std::collections::HashSet<_> = generations.iter().collect();
    assert_eq!(unique.len(), generations.len());
}
