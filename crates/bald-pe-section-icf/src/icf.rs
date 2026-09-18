//! Exact partition refinement for PE identical COMDAT folding.
//!
//! Hashes only select comparison buckets: bytes, relocations, and associated
//! metadata are always compared before sections share a physical placement.
use std::hash::{Hash, Hasher};

use bald_coff::{CoffObject, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_parallel_write::{SharedMut, UninitVec};
use bald_pe_write_plan::Comdat;
use bald_pe_write_types::InputSectionRef;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Target<'a> {
    Candidate(u32, u32),
    Section(InputSectionRef, u32),
    Absolute(u32),
    Name(&'a [u8]),
}

impl Target<'_> {
    fn refined(self, classes: &[u32]) -> Self {
        match self {
            Self::Candidate(node, value) => Self::Candidate(classes[node as usize], value),
            other => other,
        }
    }
}

struct Node<'a> {
    input: InputSectionRef,
    targets: std::ops::Range<usize>,
    children: Vec<Target<'a>>,
}

fn eligible(object: &CoffObject<'_>, si: usize, role: &Option<Comdat<'_>>) -> bool {
    let chars = object.sections[si].characteristics;
    if role.is_none() || object.is_droppable_section(si) || chars & IMAGE_SCN_MEM_WRITE != 0 {
        return false;
    }
    // /OPT:ICF permits function address equality. Other read-only data can have
    // significant addresses, so only unwind metadata and vtables qualify here.
    chars & IMAGE_SCN_MEM_EXECUTE != 0
        || matches!(object.section_name_at(si), b".pdata" | b".xdata")
        || matches!(role, Some(Comdat::Leader { key, .. }) if key.starts_with(b"??_7") || key.starts_with(b"_ZTV"))
}

pub fn fold<'a>(
    objects: &'a [CoffObject<'a>],
    roles: &[Vec<Option<Comdat<'a>>>],
    kept: &[Vec<bool>],
    shared_definitions: Option<super::gc::Definitions<'a>>,
    unique: Option<&[Vec<bool>]>,
    phase: &mut dyn FnMut(&str),
) -> FxHashMap<InputSectionRef, InputSectionRef> {
    let mut ids: Vec<Vec<u32>> = objects
        .iter()
        .map(|o| vec![u32::MAX; o.sections.len()])
        .collect();
    let mut nodes = Vec::new();
    let mut target_count = 0usize;
    for (oi, object) in objects.iter().enumerate() {
        for si in 0..object.sections.len() {
            if kept[oi][si]
                && unique.is_none_or(|unique| !unique[oi][si])
                && eligible(object, si, &roles[oi][si])
            {
                ids[oi][si] = u32::try_from(nodes.len()).expect("too many PE ICF candidates");
                let target_end = target_count
                    .checked_add(object.relocs(si).len())
                    .expect("too many PE ICF relocations");
                nodes.push(Node {
                    input: InputSectionRef::from_indices_unchecked(oi, si),
                    targets: target_count..target_end,
                    children: Vec::new(),
                });
                target_count = target_end;
            }
        }
    }
    if nodes.len() < 2 {
        return FxHashMap::default();
    }
    let base = |i: usize| {
        let input = nodes[i].input;
        let object = &objects[input.object().index()];
        let si = input.section().index();
        let header = &object.sections[si];
        (
            object.header.machine,
            object.section_name_at(si),
            header.characteristics,
            header.virtual_size,
            header.size_of_raw_data,
            object.section_data(header),
        )
    };
    let relocs = |i: usize| {
        let input = nodes[i].input;
        objects[input.object().index()]
            .relocs(input.section().index())
            .map(|r| (r.virtual_address, r.rtype))
    };
    let (classes, class_count) = partition(
        nodes.len(),
        |i| {
            let mut h = FxHasher::default();
            base(i).hash(&mut h);
            for r in relocs(i) {
                r.hash(&mut h);
            }
            h.finish()
        },
        |a, b| base(a) == base(b) && relocs(a).eq(relocs(b)),
    );
    phase("pe-icf-base");
    if class_count == nodes.len() {
        return FxHashMap::default();
    }
    // Initial singleton classes can never fold or change representative.
    // Their outgoing relocations cannot influence another class, so resolve
    // targets only for candidates that still need an exact refinement pass.
    let mut sizes = vec![0u32; nodes.len()];
    for &class in &classes {
        sizes[class as usize] += 1;
    }
    target_count = 0;
    for (index, node) in nodes.iter_mut().enumerate() {
        let count = if sizes[classes[index] as usize] > 1 {
            node.targets.len()
        } else {
            0
        };
        node.targets = target_count..target_count + count;
        target_count += count;
    }
    let section_target = |input: InputSectionRef, value| {
        let id = ids[input.object().index()][input.section().index()];
        if id == u32::MAX {
            Target::Section(input, value)
        } else {
            Target::Candidate(id, value)
        }
    };
    let definitions = if let Some(shared) = shared_definitions {
        let definitions = shared.into_icf(kept, |definition| match definition {
            super::gc::Definition::Section(input, value) => section_target(input, value),
            super::gc::Definition::Absolute(value) => Target::Absolute(value),
            _ => unreachable!("shared ICF map contains only live sections and absolutes"),
        });
        phase("pe-icf-reused-definitions");
        definitions
    } else {
        let definition_groups: Vec<Vec<_>> = objects
            .par_iter()
            .enumerate()
            .map(|(oi, object)| {
                object
                    .symbols
                    .iter()
                    .filter_map(|symbol| {
                        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                            return None;
                        }
                        let target = if symbol.section_number > 0 {
                            let si = symbol.section_number as usize - 1;
                            if !kept[oi][si] || object.is_droppable_section(si) {
                                return None;
                            }
                            section_target(
                                InputSectionRef::from_indices_unchecked(oi, si),
                                symbol.value,
                            )
                        } else if symbol.section_number == -1 {
                            Target::Absolute(symbol.value)
                        } else {
                            return None;
                        };
                        Some((object.symbol_name(symbol), target))
                    })
                    .collect()
            })
            .collect();
        let definitions =
            bald_pe_write_plan::names::NameMap::from_groups(&definition_groups, |_, _| {});
        drop(definition_groups);
        definitions
    };
    phase("pe-icf-definitions");
    let mut targets = UninitVec::new(target_count);
    let writer = targets.writer();
    nodes
        .par_iter()
        .with_min_len(256)
        .filter(|node| !node.targets.is_empty())
        .for_each(|node| {
            let oi = node.input.object().index();
            let object = &objects[oi];
            let resolved = object.relocs(node.input.section().index()).map(|reloc| {
                let symbol = &object.symbols[reloc.symbol.index()];
                if symbol.section_number > 0 {
                    let si = symbol.section_number as usize - 1;
                    // Match relocation resolution's object-local definition first.
                    if kept[oi][si] && !object.is_droppable_section(si) {
                        return section_target(
                            InputSectionRef::from_indices_unchecked(oi, si),
                            symbol.value,
                        );
                    }
                } else if symbol.section_number == -1 {
                    return Target::Absolute(symbol.value);
                }
                let name = object.symbol_name(symbol);
                if let Some(&target) = definitions.get(name) {
                    return target;
                }
                // A weak name may have a different absolute fallback in each
                // object, even when its external spelling is identical.
                if let Some(fallback) = object
                    .weak_fallback_index(reloc.symbol)
                    .and_then(|id| object.symbols.get(id.index()))
                    && fallback.section_number == -1
                {
                    return Target::Absolute(fallback.value);
                }
                Target::Name(name)
            });
            for (index, target) in resolved.enumerate() {
                // SAFETY: checked prefix sums assign one range per node; the
                // immutable relocation iterator initializes every slot exactly once.
                unsafe { writer.write(node.targets.start + index, target) };
            }
        });
    // SAFETY: each relocation range has been initialized above.
    let targets = unsafe { targets.assume_init() };
    drop(definitions);
    phase("pe-icf-relocations");

    for (oi, object_roles) in roles.iter().enumerate() {
        for (si, role) in object_roles.iter().enumerate() {
            let Some(Comdat::Associative { parent }) = role else {
                continue;
            };
            let parent_id = ids[oi][parent.index()];
            let name = objects[oi].section_name_at(si);
            if parent_id == u32::MAX
                || sizes[classes[parent_id as usize] as usize] == 1
                || !kept[oi][si]
                || objects[oi].is_droppable_section(si)
                || matches!(name, b".gfids$y" | b".giats$y" | b".gljmp$y")
            {
                continue;
            }
            nodes[parent_id as usize].children.push(section_target(
                InputSectionRef::from_indices_unchecked(oi, si),
                0,
            ));
        }
    }
    drop(sizes);
    phase("pe-icf-targets");
    let classes = refine_classes(
        classes,
        |i| {
            targets[nodes[i].targets.clone()]
                .iter()
                .chain(&nodes[i].children)
                .filter_map(|target| match target {
                    Target::Candidate(node, _) => Some(*node as usize),
                    _ => None,
                })
        },
        |i, classes| {
            let mut h = FxHasher::default();
            classes[i].hash(&mut h);
            for target in &targets[nodes[i].targets.clone()] {
                target.refined(classes).hash(&mut h);
            }
            nodes[i].children.len().hash(&mut h);
            for child in &nodes[i].children {
                child.refined(classes).hash(&mut h);
            }
            h.finish()
        },
        |a, b, classes| {
            classes[a] == classes[b]
                && targets[nodes[a].targets.clone()]
                    .iter()
                    .map(|t| t.refined(classes))
                    .eq(targets[nodes[b].targets.clone()]
                        .iter()
                        .map(|t| t.refined(classes)))
                && nodes[a]
                    .children
                    .iter()
                    .map(|t| t.refined(classes))
                    .eq(nodes[b].children.iter().map(|t| t.refined(classes)))
        },
    );
    phase("pe-icf-refine");
    nodes
        .iter()
        .enumerate()
        .filter_map(|(i, node)| {
            let representative = nodes[classes[i] as usize].input;
            (node.input != representative).then_some((node.input, representative))
        })
        .collect()
}

// Refinement only splits existing classes. After the first pass, a class
// needs another comparison only when a relocation or associated child points
// to a node whose class changed. Keep reverse edges and schedule the complete
// affected class: visiting only individual affected nodes could split equals.
fn refine_classes<D: Iterator<Item = usize>>(
    mut classes: Vec<u32>,
    dependencies: impl Fn(usize) -> D,
    hash: impl Fn(usize, &[u32]) -> u64 + Sync,
    equal: impl Fn(usize, usize, &[u32]) -> bool + Sync,
) -> Vec<u32> {
    let n = classes.len();
    let mut sizes = vec![0u32; n];
    for &class in &classes {
        sizes[class as usize] += 1;
    }
    let mut active: Vec<_> = (0..n).filter(|&i| sizes[classes[i] as usize] > 1).collect();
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
    let mut changed = false;
    for (i, &node) in active.iter().enumerate() {
        let class = active[next[i] as usize] as u32;
        changed |= classes[node] != class;
        classes[node] = class;
    }
    if !changed {
        return classes;
    }
    drop(next);
    sizes.fill(0);
    for &class in &classes {
        sizes[class as usize] += 1;
    }
    active.retain(|&i| sizes[classes[i] as usize] > 1);
    if active.is_empty() {
        return classes;
    }
    // A compact reverse adjacency index avoids one allocation per candidate.
    // Initial singletons can never change or split, so omit both their incoming
    // and outgoing work. Repeated edges are harmless; class scheduling dedups.
    let mut offsets = vec![0usize; n + 1];
    for &node in &active {
        for target in dependencies(node) {
            if sizes[classes[target] as usize] > 1 {
                offsets[target + 1] += 1;
            }
        }
    }
    for i in 0..n {
        offsets[i + 1] += offsets[i];
    }
    let mut dependents = vec![0u32; offsets[n]];
    let mut cursors = offsets[..n].to_vec();
    for &node in &active {
        for target in dependencies(node) {
            if sizes[classes[target] as usize] > 1 {
                dependents[cursors[target]] = node as u32;
                cursors[target] += 1;
            }
        }
    }
    drop(cursors);
    drop(sizes);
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
        next_active.clear();
        for &target in &changed {
            for &dependent in &dependents[offsets[target]..offsets[target + 1]] {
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
                    next_active.push(node as usize);
                    node = next_member[node as usize];
                }
            }
        }
        // Partition IDs must still choose the earliest original input node,
        // independently of reverse-edge order and which class changed first.
        next_active.sort_unstable();
        for &node in &next_active {
            scheduled[classes[node] as usize] = false;
        }
        std::mem::swap(&mut active, &mut next_active);
    }
    classes
}

// Class IDs are the earliest member's node ID, making output deterministic.
// Intrusive collision lists keep the common one-class-per-hash case allocation-free.
fn partition(
    n: usize,
    hash: impl Fn(usize) -> u64 + Sync,
    equal: impl Fn(usize, usize) -> bool + Sync,
) -> (Vec<u32>, usize) {
    if n < 16384 || rayon::current_num_threads() == 1 {
        return partition_serial(n, hash, equal);
    }
    const SHARDS: usize = 32;
    let batches: Vec<_> = (0..n)
        .into_par_iter()
        .chunks(16384)
        .map(|indices| {
            let mut shards: [Vec<(u64, u32)>; SHARDS] = std::array::from_fn(|_| Vec::new());
            for i in indices {
                let hash = hash(i);
                shards[(hash >> 59) as usize].push((hash, i as u32));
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
    let hashes = (n >= 16384).then(|| (0..n).into_par_iter().map(&hash).collect::<Vec<_>>());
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
        let visits = std::sync::atomic::AtomicUsize::new(0);
        let actual = refine_classes(
            initial,
            |i| dependencies[i].iter().copied(),
            |_, _| {
                visits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                0
            },
            equal,
        );
        assert_eq!(actual, reference);
        assert!(visits.load(std::sync::atomic::Ordering::Relaxed) * 10 < full_visits);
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
                    let mut reference = initial.clone();
                    loop {
                        let (next, _) =
                            partition(n, |i| hash(i, &reference), |a, b| equal(a, b, &reference));
                        if next == reference {
                            break;
                        }
                        reference = next;
                    }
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
