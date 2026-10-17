//! Retain independent equivalence/dependency components across graph edits.
//! The initial exact partition is current. Equal initial signatures and the
//! ordered candidate dependencies completely determine later refinement.
use bald_relink_reuse::{Key, Session};
use std::collections::BTreeMap;
fn root(parents: &mut [usize], mut node: usize) -> usize {
    while parents[node] != node {
        parents[node] = parents[parents[node]];
        node = parents[node];
    }
    node
}
pub fn refine<D: Iterator<Item = usize>>(
    initial: Vec<u32>,
    dependencies: impl Fn(usize) -> D + Sync,
    hash: impl Fn(usize, &[u32]) -> u64 + Sync,
    equal: impl Fn(usize, usize, &[u32]) -> bool + Sync,
    session: Option<&Session>,
    phase: &'static str,
) -> Vec<u32> {
    let Some(session) = session else {
        return crate::refine_classes(initial, dependencies, hash, equal);
    };
    let n = initial.len();
    let mut counts = vec![0usize; n];
    for &class in &initial {
        counts[class as usize] += 1;
    }
    // Singleton classes cannot split. Their outgoing references cannot make
    // other partitions dependent on one another (notably a unique entry point).
    let edges: Vec<Vec<usize>> = (0..n)
        .map(|i| {
            if counts[initial[i] as usize] > 1 {
                dependencies(i).collect()
            } else {
                Vec::new()
            }
        })
        .collect();
    let mut parents: Vec<_> = (0..n).collect();
    for i in 0..n {
        for j in edges[i]
            .iter()
            .copied()
            .chain(std::iter::once(initial[i] as usize))
        {
            let a = root(&mut parents, i);
            let b = root(&mut parents, j);
            parents[a] = b;
        }
    }
    let mut groups = BTreeMap::<usize, Vec<usize>>::new();
    for i in 0..n {
        let r = root(&mut parents, i);
        groups.entry(r).or_default().push(i);
    }
    let (signatures, _) = crate::partition(
        n,
        |i| hash(i, &initial),
        |a, b| initial[a] == initial[b] && equal(a, b, &initial),
    );
    let mut proof_groups = Vec::new();
    let mut work = initial.clone();
    let mut reused = 0;
    for members in groups.values() {
        let index: BTreeMap<_, _> = members
            .iter()
            .copied()
            .enumerate()
            .map(|(i, n)| (n, i))
            .collect();
        let mut key = Key::default();
        key.bytes(b"icf-component-v1");
        key.bytes(phase.as_bytes());
        key.word(members.len() as u64);
        for &i in members {
            key.word(index[&(initial[i] as usize)] as u64);
            key.word(index[&(signatures[i] as usize)] as u64);
            key.word(edges[i].len() as u64);
            for j in &edges[i] {
                key.word(index[j] as u64);
            }
        }
        let key = key.finish();
        let saved = session
            .probe(key)
            .and_then(|b| serde_json::from_slice::<Vec<u32>>(&b).ok())
            .filter(|classes| {
                classes.len() == members.len()
                    && classes.iter().enumerate().all(|(i, &c)| {
                        (c as usize) < members.len()
                            && initial[members[i]] == initial[members[c as usize]]
                            && classes[c as usize] == c
                    })
            });
        if saved.is_some() {
            reused += members.len();
            for &i in members {
                work[i] = i as u32;
            }
        }
        proof_groups.push((members, key, saved));
    }
    let mut result = crate::refine_classes(work, |i| edges[i].iter().copied(), hash, equal);
    for (members, key, saved) in proof_groups {
        if let Some(classes) = saved {
            for (i, &c) in classes.iter().enumerate() {
                result[members[i]] = members[c as usize] as u32;
            }
        }
        let index: BTreeMap<_, _> = members
            .iter()
            .copied()
            .enumerate()
            .map(|(i, n)| (n, i))
            .collect();
        let classes: Vec<_> = members
            .iter()
            .map(|&i| index[&(result[i] as usize)] as u32)
            .collect();
        if let Ok(bytes) = serde_json::to_vec(&classes) {
            session.record(key, &bytes);
        }
    }
    session.account_plans(phase, reused, n - reused);
    result
}

#[cfg(test)]
#[path = "../tests/unit/retained.rs"]
mod tests;
