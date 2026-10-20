use bald_input_fingerprint::probe_hash;
/// `probe_hash` of each of `inputs`, on scoped threads once there is
/// enough to share.
pub fn parallel_hashes(inputs: &[&[u8]]) -> Vec<u64> {
    const PER_THREAD: usize = 4 << 20;
    let bytes: usize = inputs.iter().map(|input| input.len()).sum();
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(bytes / PER_THREAD)
        .min(inputs.len());
    if threads <= 1 {
        return inputs.iter().map(|input| probe_hash(input)).collect();
    }
    let per = inputs.len().div_ceil(threads);
    bald_execution::threads::scope(|scope| {
        let workers: Vec<_> = (inputs.chunks(per))
            .map(|part| {
                scope.spawn(|| {
                    part.iter()
                        .map(|input| probe_hash(input))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        (workers.into_iter())
            .flat_map(|worker| worker.join().unwrap_or_default())
            .collect()
    })
}
