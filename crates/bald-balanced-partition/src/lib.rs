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
    let costs: Vec<f64> = (0..=utilities.len())
        .map(|n| n as f64 * (n as f64 + 1.0).log2())
        .collect();
    let mut nodes: Vec<_> = (0..utilities.len()).collect();
    bisect(&mut nodes, utilities, &costs);
    nodes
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
    if nodes.len() <= 2 || nodes.iter().all(|&n| utilities[n] == utilities[nodes[0]]) {
        return;
    }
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
    loop {
        for bucket in &mut buckets {
            bucket.clear();
        }
        for (i, &node) in nodes.iter().enumerate() {
            let side = sides[i];
            let value: f64 = utilities[node]
                .iter()
                .filter(|u| counts[u] != [middle, nodes.len() - middle])
                .map(|u| gain(counts[u], side, costs))
                .sum();
            buckets[side].push((value, i));
        }
        for bucket in &mut buckets {
            bucket
                .sort_by(|&(a, i), &(b, j)| b.total_cmp(&a).then_with(|| nodes[i].cmp(&nodes[j])));
        }
        let mut changed = false;
        let mut available: std::collections::BTreeSet<usize> = (0..buckets[1].len()).collect();
        for &(left_gain, left) in &buckets[0] {
            let candidate = available
                .iter()
                .copied()
                .take_while(|&slot| left_gain + buckets[1][slot].0 > 1e-9)
                .find(|&slot| {
                    pair_gain(
                        &utilities[nodes[left]],
                        &utilities[nodes[buckets[1][slot].1]],
                        &counts,
                        costs,
                    ) > 1e-9
                });
            let Some(slot) = candidate else { continue };
            let right = buckets[1][slot].1;
            available.remove(&slot);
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
    // Orient both halves by their earliest original input, keeping startup
    // order meaningful despite the partition objective's symmetric halves.
    let first = nodes.iter().enumerate().min_by_key(|(_, n)| **n).unwrap().0;
    let first_side = sides[first];
    let mut result: Vec<_> = nodes.iter().copied().zip(sides).collect();
    result.sort_by_key(|&(node, side)| (side != first_side, node));
    let split = result
        .iter()
        .take_while(|(_, side)| *side == first_side)
        .count();
    for (destination, (node, _)) in nodes.iter_mut().zip(result) {
        *destination = node;
    }
    let (left, right) = nodes.split_at_mut(split);
    bisect(left, utilities, costs);
    bisect(right, utilities, costs);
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
