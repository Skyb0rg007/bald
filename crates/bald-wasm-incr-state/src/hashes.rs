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
    hash_chunks(inputs, per, probe_hash)
}

fn hash_chunks(inputs: &[&[u8]], per: usize, hash: impl Fn(&[u8]) -> u64 + Sync) -> Vec<u64> {
    // Each worker owns a disjoint output range; no worker result needs copying.
    // Initialization also makes partial writes safe if a worker panics.
    let mut hashes = vec![0; inputs.len()];
    let hash = &hash;
    let failed = bald_execution::threads::scope(|scope| {
        let workers: Vec<_> = inputs
            .chunks(per)
            .zip(hashes.chunks_mut(per))
            .map(|(part, output)| {
                scope.spawn(move || {
                    for (value, input) in output.iter_mut().zip(part) {
                        *value = hash(input);
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .enumerate()
            .filter_map(|(index, worker)| worker.join().err().map(|_| index))
            .collect::<Vec<_>>()
    });
    if !failed.is_empty() {
        // The old join/flatten omitted failed workers entirely. Compact only
        // on this exceptional path, retaining successful chunks in order.
        let mut failed = failed.into_iter().peekable();
        let mut written = 0;
        for start in (0..hashes.len()).step_by(per) {
            let end = (start + per).min(hashes.len());
            if failed.peek() == Some(&(start / per)) {
                failed.next();
            } else {
                hashes.copy_within(start..end, written);
                written += end - start;
            }
        }
        hashes.truncate(written);
    }
    hashes
}

#[cfg(test)]
mod tests {
    use super::{hash_chunks, parallel_hashes};
    use bald_input_fingerprint::probe_hash;

    #[test]
    fn partially_failed_chunks_are_omitted_in_native_and_embedded_execution() {
        let bytes: Vec<_> = (0..9).map(|i| [i]).collect();
        let inputs: Vec<_> = bytes.iter().map(|b| b.as_slice()).collect();
        for embedded in [false, true] {
            let _scope = embedded.then(|| bald_execution::Scope::enter(None).unwrap());
            for mask in 0..32 {
                let output = hash_chunks(&inputs, 2, |input| {
                    let index = input[0];
                    if mask & (1 << (index / 2)) != 0 && (index % 2 == 1 || index == 8) {
                        panic!("injected worker failure");
                    }
                    u64::from(index)
                });
                let expected: Vec<_> = (0..9)
                    .filter(|index| mask & (1 << (index / 2)) == 0)
                    .collect();
                assert_eq!(output, expected);
            }
        }
        assert!(hash_chunks(&[], 1, probe_hash).is_empty());
    }

    #[test]
    fn native_and_embedded_hashes_match_serial_at_thresholds_and_uneven_chunks() {
        let bytes: Vec<_> = (0..(20 << 20) + 64)
            .map(|i: usize| (i.wrapping_mul(4051) >> 7) as u8)
            .collect();
        for embedded in [false, true] {
            let _scope = embedded.then(|| bald_execution::Scope::enter(None).unwrap());
            let mut cases = vec![Vec::new(), vec![&bytes[..0]], vec![&bytes[..13]]];
            for total in [(8 << 20) - 1, 8 << 20, (8 << 20) + 1] {
                cases.push(vec![
                    &bytes[..total / 2],
                    &bytes[..0],
                    &bytes[total / 2..total],
                ]);
            }
            for count in [3, 8, 9, 17] {
                cases.push((0..count).map(|i| &bytes[i..i + (1 << 20)]).collect());
            }
            cases.push(
                (0..65)
                    .map(|i| {
                        if i == 64 {
                            &bytes[..16 << 20]
                        } else {
                            &bytes[..0]
                        }
                    })
                    .collect(),
            );
            for inputs in cases {
                let expected: Vec<_> = inputs.iter().map(|input| probe_hash(input)).collect();
                assert_eq!(parallel_hashes(&inputs), expected);
            }
        }
    }
}
