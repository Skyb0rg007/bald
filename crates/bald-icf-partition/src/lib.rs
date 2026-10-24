//! Exact, deterministic partition refinement shared by native ICF backends.
pub mod folds;
pub mod retained;
use bald_parallel_write::SharedMut;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// Refinement only splits existing classes.
/// Input classes must name the earliest node in each exact initial partition;
/// dependencies must enumerate every node whose class can affect equality.
/// Hashes must agree for equal signatures; collisions are resolved by equality.
/// After the first pass, a class needs another comparison only when a
/// dependency points to a node whose class changed. Whole affected classes are
/// rescheduled: visiting only individual affected nodes could split equals.
pub fn refine_classes<D: Iterator<Item = usize>>(
    mut classes: Vec<u32>,
    dependencies: impl Fn(usize) -> D + Sync,
    hash: impl Fn(usize, &[u32]) -> u64 + Sync,
    equal: impl Fn(usize, usize, &[u32]) -> bool + Sync,
) -> Vec<u32> {
    let n = classes.len();
    assert!(u32::try_from(n).is_ok(), "partition node count exceeds u32");
    let (active, _) = shared_nodes(&classes);
    if active.is_empty() {
        return classes;
    }
    // First refine without a dependency graph. Many initial classes become
    // singletons immediately; they need neither reverse edges nor membership
    // lists. A stable first pass needs no graph at all.
    let (next, _) = partition(
        active.len(),
        |i| hash(active[i], &classes),
        |a, b| classes[active[a]] == classes[active[b]] && equal(active[a], active[b], &classes),
    );
    let view = SharedMut::new(&mut classes);
    // Every node must be written, so no short-circuiting `any`.
    let first_changed: Vec<usize> = active
        .par_iter()
        .enumerate()
        .filter_map(|(i, &node)| {
            let class = active[next[i] as usize] as u32;
            // SAFETY: active nodes are distinct, so each is read and written
            // by this iteration only.
            unsafe {
                let changed = view.as_mut_ptr().add(node).read() != class;
                view.write(node, class);
                changed.then_some(node)
            }
        })
        .collect();
    if first_changed.is_empty() {
        return classes;
    }
    drop(next);
    let (active, mut live) = shared_nodes(&classes);
    if active.is_empty() {
        return classes;
    }
    // A node the first pass changed may now be alone in its class, but its
    // dependents still see that change, so edges into it are kept.
    for &node in &first_changed {
        live[node] = true;
    }
    // A compact reverse adjacency index avoids one allocation per candidate.
    // Initial singletons can never change or split, so omit both their incoming
    // and outgoing work. Repeated edges are harmless; class scheduling dedups,
    // and the order within one target's dependents never matters: scheduling
    // visits whole classes and sorts the next active set. Both passes over the
    // edges therefore run in parallel.
    let live_target = |target: usize| live[target];
    let counts: Vec<AtomicU32> = (0..=n).into_par_iter().map(|_| AtomicU32::new(0)).collect();
    active.par_iter().for_each(|&node| {
        for target in dependencies(node) {
            if live_target(target) {
                counts[target + 1].fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let mut offsets: Vec<usize> = counts
        .into_par_iter()
        .map(|count| count.into_inner() as usize)
        .collect();
    prefix_sums(&mut offsets);
    let slots: Vec<AtomicU32> = (0..offsets[n])
        .into_par_iter()
        .map(|_| AtomicU32::new(0))
        .collect();
    let cursors: Vec<AtomicUsize> = offsets[..n]
        .par_iter()
        .map(|&offset| AtomicUsize::new(offset))
        .collect();
    active.par_iter().for_each(|&node| {
        for target in dependencies(node) {
            if live_target(target) {
                let at = cursors[target].fetch_add(1, Ordering::Relaxed);
                slots[at].store(node as u32, Ordering::Relaxed);
            }
        }
    });
    drop(cursors);
    let dependents: Vec<u32> = slots.into_par_iter().map(AtomicU32::into_inner).collect();
    drop(live);
    // Intrusive membership lists let a split rebuild only the classes visited
    // in this round. Every active class contains all its current members.
    let mut heads = vec![u32::MAX; n];
    let mut next_member = vec![u32::MAX; n];
    for &node in active.iter().rev() {
        let class = classes[node] as usize;
        next_member[node] = heads[class];
        heads[class] = node as u32;
    }
    let mut scheduled = vec![false; n];
    let mut changed = Vec::new();
    let mut next_active = Vec::new();
    // Only the classes whose members' targets the first pass changed can
    // split; the rest already agree with it.
    let graph = Graph {
        dependents: &dependents,
        offsets: &offsets,
    };
    let mut active = Vec::new();
    graph.schedule(
        &first_changed,
        &classes,
        (&heads, &next_member),
        &mut scheduled,
        &mut active,
    );
    while !active.is_empty() {
        let (next, _) = partition(
            active.len(),
            |i| hash(active[i], &classes),
            |a, b| {
                classes[active[a]] == classes[active[b]] && equal(active[a], active[b], &classes)
            },
        );
        for &node in &active {
            heads[classes[node] as usize] = u32::MAX;
        }
        changed.clear();
        for (i, &node) in active.iter().enumerate() {
            let class = active[next[i] as usize] as u32;
            if classes[node] != class {
                changed.push(node);
                classes[node] = class;
            }
        }
        if changed.is_empty() {
            break;
        }
        for &node in active.iter().rev() {
            let class = classes[node] as usize;
            next_member[node] = heads[class];
            heads[class] = node as u32;
        }
        graph.schedule(
            &changed,
            &classes,
            (&heads, &next_member),
            &mut scheduled,
            &mut next_active,
        );
        std::mem::swap(&mut active, &mut next_active);
    }
    classes
}

/// Each node's dependents, by reverse edge.
struct Graph<'a> {
    dependents: &'a [u32],
    offsets: &'a [usize],
}

impl Graph<'_> {
    /// Replace `out` with every member of each shared class a dependent of
    /// `changed` belongs to, in node order.
    fn schedule(
        &self,
        changed: &[usize],
        classes: &[u32],
        (heads, next_member): (&[u32], &[u32]),
        scheduled: &mut [bool],
        out: &mut Vec<usize>,
    ) {
        out.clear();
        // Chrome's first round schedules from a million changed nodes.
        if changed.len() >= 1 << 14 {
            self.schedule_parallel(changed, classes, (heads, next_member), out);
            return;
        }
        for &target in changed {
            for &dependent in &self.dependents[self.offsets[target]..self.offsets[target + 1]] {
                let class = classes[dependent as usize] as usize;
                if scheduled[class] {
                    continue;
                }
                let head = heads[class];
                if head == u32::MAX || next_member[head as usize] == u32::MAX {
                    continue;
                }
                scheduled[class] = true;
                let mut node = head;
                while node != u32::MAX {
                    out.push(node as usize);
                    node = next_member[node as usize];
                }
            }
        }
        // Partition IDs must still choose the earliest original input node,
        // independently of reverse-edge order and which class changed first.
        out.sort_unstable();
        for &node in out.iter() {
            scheduled[classes[node] as usize] = false;
        }
    }
}

impl Graph<'_> {
    /// `schedule` for many changed nodes: claim each class once, then
    /// gather and sort the claimed classes' members in parallel.
    fn schedule_parallel(
        &self,
        changed: &[usize],
        classes: &[u32],
        (heads, next_member): (&[u32], &[u32]),
        out: &mut Vec<usize>,
    ) {
        let claimed: Vec<AtomicBool> = (0..classes.len())
            .into_par_iter()
            .map(|_| AtomicBool::new(false))
            .collect();
        let shared: Vec<u32> = changed
            .par_iter()
            .flat_map_iter(|&target| {
                self.dependents[self.offsets[target]..self.offsets[target + 1]].iter()
            })
            .filter_map(|&dependent| {
                let class = classes[dependent as usize] as usize;
                let head = heads[class];
                let shared = head != u32::MAX && next_member[head as usize] != u32::MAX;
                (shared
                    && !claimed[class].load(Ordering::Relaxed)
                    && !claimed[class].swap(true, Ordering::Relaxed))
                .then_some(head)
            })
            .collect();
        *out = shared
            .par_iter()
            .flat_map_iter(|&head| {
                std::iter::successors(Some(head), |&node| {
                    Some(next_member[node as usize]).filter(|&next| next != u32::MAX)
                })
                .map(|node| node as usize)
            })
            .collect();
        out.par_sort_unstable();
    }
}

/// Nodes whose class has another member, in order, and that membership per
/// node. A class is named by its earliest member, whose own class is itself,
/// so any other node naming a class marks it shared.
fn shared_nodes(classes: &[u32]) -> (Vec<usize>, Vec<bool>) {
    let n = classes.len();
    let shared: Vec<AtomicBool> = (0..n)
        .into_par_iter()
        .map(|_| AtomicBool::new(false))
        .collect();
    classes.par_iter().enumerate().for_each(|(node, &class)| {
        let class = class as usize;
        // Load first: a large class would otherwise contend on one line.
        if node != class && !shared[class].load(Ordering::Relaxed) {
            shared[class].store(true, Ordering::Relaxed);
        }
    });
    let live: Vec<bool> = (0..n)
        .into_par_iter()
        .map(|node| classes[node] as usize != node || shared[node].load(Ordering::Relaxed))
        .collect();
    let active = (0..n).into_par_iter().filter(|&node| live[node]).collect();
    (active, live)
}

/// Replace each value with the sum of it and every value before it.
fn prefix_sums(values: &mut [usize]) {
    const CHUNK: usize = 1 << 16;
    let totals: Vec<usize> = values
        .par_chunks_mut(CHUNK)
        .map(|chunk| {
            let mut sum = 0;
            for value in chunk {
                sum += *value;
                *value = sum;
            }
            sum
        })
        .collect();
    let mut base = 0;
    let bases: Vec<usize> = totals
        .iter()
        .map(|total| {
            let start = base;
            base += total;
            start
        })
        .collect();
    values
        .par_chunks_mut(CHUNK)
        .zip(bases)
        .for_each(|(chunk, base)| chunk.iter_mut().for_each(|value| *value += base));
}

/// Partition at most u32::MAX nodes by exact equality, using hashes as buckets.
/// Equal nodes must have equal hashes. Class IDs are the earliest member's
/// node ID, making output deterministic.
// Intrusive collision lists keep the common one-class-per-hash case allocation-free.
pub fn partition(
    n: usize,
    hash: impl Fn(usize) -> u64 + Sync,
    equal: impl Fn(usize, usize) -> bool + Sync,
) -> (Vec<u32>, usize) {
    assert!(u32::try_from(n).is_ok(), "partition node count exceeds u32");
    if n < 16384 || rayon::current_num_threads() == 1 {
        return partition_serial(n, hash, equal);
    }
    // Hash groups are compared serially within a shard; Chrome's initial
    // ICF round spent 20-50 ms in each of 32 shards on 40 workers.
    const SHARDS: usize = 256;
    // Hashing a candidate walks its relocation targets: Chrome's 64k-node
    // second round hashed on four threads with fixed 16k-node batches.
    let batch = n.div_ceil(rayon::current_num_threads() * 4).max(1024);
    let batches: Vec<_> = (0..n)
        .into_par_iter()
        .step_by(batch)
        .map(|start| {
            let mut shards: [Vec<(u64, u32)>; SHARDS] = std::array::from_fn(|_| Vec::new());
            // Generate this batch's node IDs without a temporary index vector.
            for i in start..start + (n - start).min(batch) {
                let hash = hash(i);
                shards[(hash >> 56) as usize].push((hash, i as u32));
            }
            shards
        })
        .collect();
    let mut classes = vec![0u32; n];
    let writer = SharedMut::new(&mut classes);
    let count = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let mut heads: FxHashMap<u64, usize> = FxHashMap::default();
            let mut representatives: Vec<(u32, usize)> = Vec::new();
            // Indexed batches preserve node order in each shard. Intrusive exact
            // collision chains avoid one allocation per hash group and retain the
            // earliest equivalent node without sorting all candidate hashes.
            for batch in &batches {
                for &(hash, node) in &batch[shard] {
                    let head = heads.entry(hash).or_insert(usize::MAX);
                    let mut index = *head;
                    while index != usize::MAX
                        && !equal(node as usize, representatives[index].0 as usize)
                    {
                        index = representatives[index].1;
                    }
                    let representative = if index != usize::MAX {
                        representatives[index].0
                    } else {
                        representatives.push((node, *head));
                        *head = representatives.len() - 1;
                        node
                    };
                    // SAFETY: every original node is assigned to exactly one shard.
                    unsafe { writer.write(node as usize, representative) };
                }
            }
            representatives.len()
        })
        .sum();
    (classes, count)
}

fn partition_serial(
    n: usize,
    hash: impl Fn(usize) -> u64 + Sync,
    equal: impl Fn(usize, usize) -> bool,
) -> (Vec<u32>, usize) {
    let mut buckets: FxHashMap<u64, u32> = FxHashMap::default();
    let mut next = vec![u32::MAX; n];
    let mut classes = vec![0; n];
    let mut count = 0;
    // Hashing code and relocation targets dominates large refinement rounds.
    // Comparisons and representative assignment stay in input order so hashes
    // remain only accelerators and the earliest equivalent section still wins.
    let hashes = (n >= 1024).then(|| {
        (0..n)
            .into_par_iter()
            .with_min_len(256)
            .map(&hash)
            .collect::<Vec<_>>()
    });
    for i in 0..n {
        let value = hashes.as_ref().map_or_else(|| hash(i), |values| values[i]);
        let head = buckets.entry(value).or_insert(u32::MAX);
        let mut representative = *head;
        while representative != u32::MAX && !equal(i, representative as usize) {
            representative = next[representative as usize];
        }
        if representative == u32::MAX {
            representative = i as u32;
            next[i] = *head;
            *head = representative;
            count += 1;
        }
        classes[i] = representative;
    }
    (classes, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHasher;
    use std::hash::{Hash, Hasher};
    fn reference_fixpoint(
        mut classes: Vec<u32>,
        hash: impl Fn(usize, &[u32]) -> u64 + Sync,
        equal: impl Fn(usize, usize, &[u32]) -> bool + Sync,
    ) -> Vec<u32> {
        loop {
            let (next, _) = partition(
                classes.len(),
                |i| hash(i, &classes),
                |a, b| equal(a, b, &classes),
            );
            if next == classes {
                return classes;
            }
            classes = next;
        }
    }

    #[test]
    fn sharded_partition_preserves_exact_classes_under_hash_collisions() {
        let n = 20000;
        let hash = |_: usize| 7;
        let equal = |a: usize, b: usize| a % 127 == b % 127;
        let expected = partition_serial(n, hash, equal);
        let actual = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap()
            .install(|| partition(n, hash, equal));
        assert_eq!(actual, expected);
        assert_eq!(actual.1, 127);
    }

    #[test]
    fn singleton_pruning_matches_full_refinement_with_cycles_and_collisions() {
        for seed in 0..32usize {
            let n = 256;
            let targets: Vec<_> = (0..n).map(|i| (i * 37 + seed * 11) % n).collect();
            let (initial, _) = partition(n, |i| (i % 7) as u64, |a, b| a % 7 == b % 7);
            // Deliberately force every hash to collide. Exact refinement must
            // still propagate changes through the graph and keep earliest IDs.
            let equal = |a: usize, b: usize, classes: &[u32]| {
                classes[a] == classes[b] && classes[targets[a]] == classes[targets[b]]
            };
            let mut reference = initial.clone();
            loop {
                let (next, _) = partition(n, |_| 0, |a, b| equal(a, b, &reference));
                if next == reference {
                    break;
                }
                reference = next;
            }
            assert_eq!(
                refine_classes(initial, |i| std::iter::once(targets[i]), |_, _| 0, equal),
                reference
            );
        }
    }

    #[test]
    fn large_refinement_matches_the_fixpoint() {
        // Large enough for parallel hashing and parallel scheduling.
        let n = 50_000;
        let targets: Vec<_> = (0..n).map(|i| (i * 7919 + 13) % n).collect();
        let (initial, _) = partition(n, |i| (i % 5) as u64, |a, b| a % 5 == b % 5);
        let equal = |a: usize, b: usize, classes: &[u32]| {
            classes[a] == classes[b] && classes[targets[a]] == classes[targets[b]]
        };
        let hash = |i: usize, classes: &[u32]| {
            u64::from(classes[i]) << 32 | u64::from(classes[targets[i]])
        };
        let reference = reference_fixpoint(initial.clone(), hash, equal);
        assert_eq!(
            refine_classes(initial, |i| std::iter::once(targets[i]), hash, equal),
            reference
        );
    }

    #[test]
    fn dependency_worklist_reactivates_classes_after_delayed_splits() {
        // A split must travel through a long chain whose upstream classes were
        // unchanged in earlier rounds. A large disconnected class stays equal.
        let depth = 64;
        let n = 2 * depth + 512;
        let dependencies: Vec<Vec<usize>> = (0..n)
            .map(|i| {
                if i < 2 * (depth - 1) {
                    vec![i + 2, i + 2]
                } else {
                    vec![]
                }
            })
            .collect();
        let initial: Vec<u32> = (0..n)
            .map(|i| {
                if i < 2 * depth {
                    (i / 2 * 2) as u32
                } else {
                    (2 * depth) as u32
                }
            })
            .collect();
        let equal = |a: usize, b: usize, classes: &[u32]| {
            classes[a] == classes[b]
                && (a == 2 * depth - 1) == (b == 2 * depth - 1)
                && dependencies[a]
                    .iter()
                    .map(|&i| classes[i])
                    .eq(dependencies[b].iter().map(|&i| classes[i]))
        };
        let mut reference = initial.clone();
        let mut full_visits = 0;
        loop {
            full_visits += n;
            let (next, _) = partition(n, |_| 0, |a, b| equal(a, b, &reference));
            if next == reference {
                break;
            }
            reference = next;
        }
        let visits = AtomicUsize::new(0);
        let actual = refine_classes(
            initial,
            |i| dependencies[i].iter().copied(),
            |_, _| {
                visits.fetch_add(1, Ordering::Relaxed);
                0
            },
            equal,
        );
        assert_eq!(actual, reference);
        assert!(visits.load(Ordering::Relaxed) * 10 < full_visits);
    }

    #[test]
    fn sharded_worklist_matches_full_graph_refinement() {
        for workers in [1, 4] {
            rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap()
                .install(|| {
                    let n = 20000;
                    let targets: Vec<_> = (0..n).map(|i| (i * 37 + i / 128) % n).collect();
                    let initial: Vec<_> = (0..n).map(|i| (i % 128) as u32).collect();
                    let signature = |i: usize, classes: &[u32]| {
                        (classes[i], classes[targets[i]], i.is_multiple_of(997))
                    };
                    let hash = |i: usize, classes: &[u32]| {
                        let mut h = FxHasher::default();
                        signature(i, classes).hash(&mut h);
                        h.finish()
                    };
                    let equal = |a: usize, b: usize, classes: &[u32]| {
                        signature(a, classes) == signature(b, classes)
                    };
                    let reference = reference_fixpoint(initial.clone(), hash, equal);
                    assert_eq!(
                        refine_classes(initial, |i| std::iter::once(targets[i]), hash, equal),
                        reference
                    );
                });
        }
    }

    #[test]
    fn first_refinement_can_finish_without_reverse_edges() {
        for unique in [false, true] {
            let expected: Vec<_> = (0..17).map(|i| if unique { i } else { 0 }).collect();
            assert_eq!(
                refine_classes(
                    vec![0; 17],
                    |_| -> std::iter::Empty<usize> { panic!("unnecessary dependency graph") },
                    |i, _| if unique { i as u64 } else { 0 },
                    |a, b, _| !unique || a == b,
                ),
                expected
            );
        }
    }

    #[test]
    fn hash_collisions_do_not_fold_unequal_sections() {
        for n in [6, 16384] {
            let (classes, count) = partition(n, |_| 0, |a, b| a % 3 == b % 3);
            assert_eq!(classes, (0..n).map(|i| (i % 3) as u32).collect::<Vec<_>>());
            assert_eq!(count, 3);
        }
    }
}
