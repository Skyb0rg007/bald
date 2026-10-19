use bald_icf_partition::refine_classes;
use rayon::ThreadPoolBuilder;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

fn reference(initial: &[u32], dependencies: &[Vec<usize>]) -> Vec<u32> {
    let mut classes = initial.to_vec();
    loop {
        let mut groups = BTreeMap::new();
        let next: Vec<u32> = (0..classes.len())
            .map(|node| {
                let signature: Vec<u32> =
                    dependencies[node].iter().map(|&to| classes[to]).collect();
                *groups
                    .entry((classes[node], signature))
                    .or_insert(node as u32)
            })
            .collect();
        if next == classes {
            return next;
        }
        classes = next;
    }
}

fn run(initial: &[u32], dependencies: &[Vec<usize>], workers: usize, collide: bool) -> Vec<u32> {
    let calls: Vec<AtomicUsize> = (0..initial.len()).map(|_| AtomicUsize::new(0)).collect();
    ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .unwrap()
        .install(|| {
            refine_classes(
                initial.to_vec(),
                |node| {
                    let mut targets = dependencies[node].clone();
                    // The API requires the dependency multiset, not iterator order.
                    if !calls[node]
                        .fetch_add(1, Ordering::Relaxed)
                        .is_multiple_of(2)
                    {
                        targets.reverse();
                    }
                    targets.into_iter()
                },
                |node, classes| {
                    if collide {
                        return 0;
                    }
                    dependencies[node]
                        .iter()
                        .fold(classes[node] as u64, |hash, &to| {
                            hash.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                                .wrapping_add(classes[to] as u64)
                        })
                },
                |a, b, classes| {
                    dependencies[a].len() == dependencies[b].len()
                        && dependencies[a]
                            .iter()
                            .zip(&dependencies[b])
                            .all(|(&a, &b)| classes[a] == classes[b])
                },
            )
        })
}

#[test]
fn admission_boundary_spills_and_reordered_edges_match_exact_reference() {
    for n in [(1 << 16) - 1, 1 << 16] {
        let mut initial: Vec<u32> = (0..n as u32).collect();
        let mut dependencies = vec![Vec::new(); n];
        initial[1] = 0;
        initial[3] = 2;
        dependencies[2] = vec![4, 4];
        dependencies[3] = vec![5, 5];
        for first in (6..22).step_by(2) {
            initial[first + 1] = first as u32;
            dependencies[first] = vec![first + 1; 3];
            dependencies[first + 1] = vec![first; 3];
        }
        for (node, target) in [(0, 2), (1, 3)] {
            dependencies[node] = [target, target]
                .into_iter()
                .chain(6..22)
                .chain([target, target])
                .collect();
        }
        let expected = reference(&initial, &dependencies);
        for workers in [1, 4] {
            assert_eq!(
                run(&initial, &dependencies, workers, true),
                expected,
                "nodes={n}, workers={workers}"
            );
        }
    }
}

#[test]
fn duplicate_heavy_parallel_changes_keep_earliest_representatives() {
    let pairs = 1 << 14;
    let n = 6 * pairs + 2;
    let mut initial: Vec<u32> = (0..n as u32).collect();
    let mut dependencies = vec![Vec::new(); n];
    for layer in 0..3 {
        for pair in 0..pairs {
            let first = layer * 2 * pairs + 2 * pair;
            initial[first + 1] = first as u32;
            for side in 0..2 {
                let target = if layer == 2 {
                    n - 2 + side
                } else {
                    (layer + 1) * 2 * pairs + 2 * pair + side
                };
                dependencies[first + side] = vec![target; 24];
            }
        }
    }
    let expected: Vec<u32> = (0..n as u32).collect();
    for workers in [1, 4] {
        assert_eq!(
            run(&initial, &dependencies, workers, false),
            expected,
            "workers={workers}"
        );
    }
}
