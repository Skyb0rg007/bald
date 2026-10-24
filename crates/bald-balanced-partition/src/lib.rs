//! Deterministic recursive balanced partitioning of sparse utility sets.
//!
//! The objective concentrates shared utilities in the same half:
//! sum(count * log2(count + 1)) across both buckets. Utilities can represent
//! compression substrings or temporal-profile prefixes. Each accepted balanced
//! swap strictly improves that objective; recursion orders the resulting halves.
use rustc_hash::FxHashMap;

/// Return input indices in optimized order. Every utility list must be sorted
/// and duplicate-free. The initial order supplies deterministic tie breaking.
pub fn order(utilities: &[Vec<u32>]) -> Vec<usize> {
    debug_assert!(utilities.iter().all(|u| u.windows(2).all(|w| w[0] < w[1])));
    let mut nodes: Vec<_> = (0..utilities.len()).collect();
    // Uniform inputs retain their original order without a cost table.
    if should_bisect(&nodes, utilities) {
        let costs: Vec<f64> = (0..=utilities.len())
            .map(|n| n as f64 * (n as f64 + 1.0).log2())
            .collect();
        bisect(&mut nodes, utilities, &costs);
    }
    nodes
}

fn should_bisect(nodes: &[usize], utilities: &[Vec<u32>]) -> bool {
    nodes.len() > 2 && nodes.iter().any(|&n| utilities[n] != utilities[nodes[0]])
}

fn gain(count: [usize; 2], side: usize, costs: &[f64]) -> f64 {
    let [left, right] = count;
    let (from, to) = if side == 0 {
        (left, right)
    } else {
        (right, left)
    };
    costs[from - 1] + costs[to + 1] - costs[from] - costs[to]
}

fn pair_gain(
    left: &[u32],
    right: &[u32],
    counts: &FxHashMap<u32, [usize; 2]>,
    costs: &[f64],
) -> f64 {
    let (mut l, mut r, mut result) = (0, 0, 0.0);
    while l < left.len() || r < right.len() {
        if r == right.len() || (l < left.len() && left[l] < right[r]) {
            result += gain(counts[&left[l]], 0, costs);
            l += 1;
        } else if l == left.len() || right[r] < left[l] {
            result += gain(counts[&right[r]], 1, costs);
            r += 1;
        } else {
            // A shared utility has exactly the same bucket counts after a swap.
            l += 1;
            r += 1;
        }
    }
    result
}

fn bisect(nodes: &mut [usize], utilities: &[Vec<u32>], costs: &[f64]) {
    let middle = nodes.len() / 2;
    let mut sides: Vec<_> = (0..nodes.len()).map(|i| usize::from(i >= middle)).collect();
    let mut counts = FxHashMap::<u32, [usize; 2]>::default();
    for (i, &node) in nodes.iter().enumerate() {
        for &utility in &utilities[node] {
            counts.entry(utility).or_default()[sides[i]] += 1;
        }
    }
    let mut buckets = [
        Vec::with_capacity(middle),
        Vec::with_capacity(nodes.len() - middle),
    ];
    let mut next = Vec::with_capacity(nodes.len() - middle);
    loop {
        for bucket in &mut buckets {
            bucket.clear();
        }
        for (i, &node) in nodes.iter().enumerate() {
            let side = sides[i];
            let value: f64 = utilities[node]
                .iter()
                .filter_map(|u| {
                    let count = counts[u];
                    (count != [middle, nodes.len() - middle]).then(|| gain(count, side, costs))
                })
                .sum();
            buckets[side].push((value, i));
        }
        // Original node IDs are unique, so the tie break defines a total
        // order without needing stable sort's temporary allocation.
        for bucket in &mut buckets {
            bucket.sort_unstable_by(|&(a, i), &(b, j)| {
                b.total_cmp(&a).then_with(|| nodes[i].cmp(&nodes[j]))
            });
        }
        let mut changed = false;
        // Slots are visited in increasing order and only removed. A forward
        // list preserves that order with one allocation and constant-time
        // removal, avoiding a tree rebuild for every refinement round.
        let end = buckets[1].len();
        next.clear();
        next.extend(1..=end);
        let mut head = 0;
        for &(left_gain, left) in &buckets[0] {
            let mut previous = None;
            let mut slot = head;
            while slot < end && left_gain + buckets[1][slot].0 > 1e-9 {
                if pair_gain(
                    &utilities[nodes[left]],
                    &utilities[nodes[buckets[1][slot].1]],
                    &counts,
                    costs,
                ) > 1e-9
                {
                    break;
                }
                previous = Some(slot);
                slot = next[slot];
            }
            if slot == end || left_gain + buckets[1][slot].0 <= 1e-9 {
                continue;
            }
            let right = buckets[1][slot].1;
            if let Some(previous) = previous {
                next[previous] = next[slot];
            } else {
                head = next[slot];
            }
            for (index, from, to) in [(left, 0, 1), (right, 1, 0)] {
                for utility in &utilities[nodes[index]] {
                    let count = counts.get_mut(utility).unwrap();
                    count[from] -= 1;
                    count[to] += 1;
                }
                sides[index] = to;
            }
            changed = true;
        }
        if !changed {
            break;
        }
    }
    // Nodes enter in original input order: true at the root, and preserved
    // by this stable partition for both recursive halves. The first node
    // therefore orients the halves; no comparison sort is needed.
    let first_side = sides[0];
    let mut result = Vec::with_capacity(nodes.len());
    for side in [first_side, 1 - first_side] {
        result.extend(
            nodes
                .iter()
                .zip(&sides)
                .filter_map(|(&node, &bucket)| (bucket == side).then_some(node)),
        );
    }
    let split = if first_side == 0 {
        middle
    } else {
        nodes.len() - middle
    };
    nodes.copy_from_slice(&result);
    let (left, right) = nodes.split_at_mut(split);
    for half in [left, right] {
        if should_bisect(half, utilities) {
            bisect(half, utilities, costs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clusters_interleaved_families_and_preserves_ties() {
        let utilities: Vec<_> = (0..64).map(|i| vec![i % 8]).collect();
        let result = order(&utilities);
        assert_eq!(result.len(), 64);
        for group in result.as_chunks::<8>().0 {
            assert!(group.iter().all(|&n| utilities[n] == utilities[group[0]]));
        }
        assert_eq!(order(&vec![Vec::new(); 31]), (0..31).collect::<Vec<_>>());
        assert_eq!(result, order(&utilities));
    }
    #[test]
    fn thousands_of_sections_with_universal_and_family_utilities() {
        let utilities: Vec<_> = (0..4096).map(|i| vec![0, 1 + i % 64]).collect();
        let result = order(&utilities);
        let mut permutation = result.clone();
        permutation.sort_unstable();
        assert_eq!(permutation, (0..4096).collect::<Vec<_>>());
        for family in result.as_chunks::<64>().0 {
            assert!(family.iter().all(|&n| utilities[n] == utilities[family[0]]));
        }
    }
}
