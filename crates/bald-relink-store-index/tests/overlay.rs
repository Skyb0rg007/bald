use bald_relink_store_index::overlay::{Lookup, apply, get, set, visit};
use bald_relink_store_index::types::{Key, Location};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

struct Memory {
    at: usize,
    nodes: BTreeMap<usize, Arc<[u8]>>,
}
impl Memory {
    fn new() -> Self {
        Self {
            at: 1 << 20,
            nodes: BTreeMap::new(),
        }
    }
    fn put(&mut self, bytes: &[u8]) -> Option<Location> {
        let location = Location::new(self.at, bytes);
        self.at = location.end()?;
        assert!(
            self.nodes
                .insert(location.offset, Arc::from(bytes))
                .is_none()
        );
        Some(location)
    }
    fn load(&self, location: Location) -> Option<Arc<[u8]>> {
        self.nodes.get(&location.offset).cloned()
    }
}
fn value(n: u128) -> Location {
    Location {
        offset: (n % 257) as usize * 16,
        len: 8,
        digest: n.to_le_bytes(),
    }
}
fn update(
    memory: &RefCell<Memory>,
    root: Option<Location>,
    key: Key,
    value: Option<Location>,
) -> Location {
    let end = memory.borrow().at;
    set(
        root,
        key,
        value,
        end,
        |loc| memory.borrow().load(loc),
        |bytes| memory.borrow_mut().put(bytes),
    )
    .unwrap()
}
fn assert_lookup(memory: &Memory, root: Option<Location>, key: Key, expected: Lookup) {
    let mut reads = 0;
    assert_eq!(
        get(root, key, memory.at, |loc| {
            reads += 1;
            memory.load(loc)
        }),
        Some(expected)
    );
    assert!(reads <= 129);
}

#[test]
fn randomized_updates_tombstones_and_sorted_walk_match_independent_map() {
    let memory = RefCell::new(Memory::new());
    let mut root = None;
    let mut oracle = BTreeMap::new();
    let mut random = 9181u128;
    for round in 0..2048 {
        random = random
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let key = (random % 257).to_be_bytes();
        let current = if round % 7 == 0 {
            None
        } else {
            Some(value(random))
        };
        root = Some(update(&memory, root, key, current));
        oracle.insert(key, current);
        if round % 31 == 0 {
            let memory = memory.borrow();
            for n in 0..259u128 {
                let key = n.to_be_bytes();
                let expected = match oracle.get(&key) {
                    None => Lookup::Unchanged,
                    Some(None) => Lookup::Deleted,
                    Some(Some(value)) => Lookup::Value(*value),
                };
                assert_lookup(&memory, root, key, expected);
            }
            let mut actual = Vec::new();
            visit(
                root,
                memory.at,
                |loc| memory.load(loc),
                |key, value| {
                    actual.push((key, value));
                    Some(())
                },
            )
            .unwrap();
            assert_eq!(
                actual,
                oracle
                    .iter()
                    .map(|(key, value)| (*key, *value))
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn repeated_replacements_do_not_create_lookup_generation_chains() {
    let memory = RefCell::new(Memory::new());
    let mut root = None;
    for key in [0, 1, 1u128 << 127, u128::MAX] {
        root = Some(update(&memory, root, key.to_be_bytes(), Some(value(key))));
    }
    let original = root;
    let original_end = memory.borrow().at;
    for i in 0..4096 {
        root = Some(update(&memory, root, 1u128.to_be_bytes(), Some(value(i))));
    }
    let memory = memory.borrow();
    let mut read = 0;
    assert_eq!(
        get(root, 1u128.to_be_bytes(), memory.at, |loc| {
            read += 1;
            memory.load(loc)
        }),
        Some(Lookup::Value(value(4095)))
    );
    assert!(read <= 4, "read {read} nodes after 4096 generations");
    assert_eq!(
        get(original, 1u128.to_be_bytes(), original_end, |loc| memory
            .load(loc)),
        Some(Lookup::Value(value(1)))
    );
}

#[test]
fn unchanged_update_emits_no_nodes() {
    let memory = RefCell::new(Memory::new());
    let root = Some(update(&memory, None, [0; 16], Some(value(7))));
    let before = memory.borrow().at;
    assert_eq!(Some(update(&memory, root, [0; 16], Some(value(7)))), root);
    assert_eq!(memory.borrow().at, before);
}

#[test]
fn missing_corrupt_and_resealed_invalid_branch_never_become_absence() {
    let memory = RefCell::new(Memory::new());
    let root = Some(update(&memory, None, [0; 16], None));
    let root = update(&memory, root, [255; 16], Some(value(9)));
    let mut memory = memory.into_inner();
    let saved = memory.nodes.remove(&root.offset).unwrap();
    assert_eq!(
        get(Some(root), [255; 16], memory.at, |loc| memory.load(loc)),
        None
    );
    let mut damaged = saved.to_vec();
    damaged[20] ^= 1;
    memory.nodes.insert(root.offset, Arc::from(damaged));
    assert_eq!(
        get(Some(root), [255; 16], memory.at, |loc| memory.load(loc)),
        None
    );
    let mut aliased = saved.to_vec();
    let left = aliased[40..72].to_vec();
    aliased[72..104].copy_from_slice(&left);
    let changed = Location::new(root.offset, &aliased);
    memory.nodes.insert(root.offset, Arc::from(aliased));
    assert_eq!(
        get(Some(changed), [255; 16], memory.at, |loc| memory.load(loc)),
        None
    );
    assert_lookup(&memory, Some(changed), [0; 16], Lookup::Deleted);
    assert!(
        visit(
            Some(changed),
            memory.at,
            |loc| memory.load(loc),
            |_, _| Some(())
        )
        .is_none()
    );
    let mut bad_bit = saved.to_vec();
    bad_bit[32..40].copy_from_slice(&128u64.to_le_bytes());
    let changed = Location::new(root.offset, &bad_bit);
    memory.nodes.insert(root.offset, Arc::from(bad_bit));
    assert_eq!(
        get(Some(changed), [0; 16], memory.at, |loc| memory.load(loc)),
        None
    );
}

#[test]
fn bulk_updates_emit_one_leaf_per_key_and_one_branch_per_split() {
    let memory = RefCell::new(Memory::new());
    let updates: Vec<_> = (0..4096u128)
        .map(|i| (i.to_be_bytes(), Some(value(i))))
        .collect();
    let end = memory.borrow().at;
    let root = apply(
        None,
        &updates,
        end,
        |loc| memory.borrow().load(loc),
        |bytes| memory.borrow_mut().put(bytes),
    )
    .unwrap();
    let memory = memory.borrow();
    assert_eq!(memory.nodes.len(), 2 * updates.len() - 1);
    assert_eq!(
        memory.at - end,
        updates.len() * 72 + (updates.len() - 1) * 104
    );
    let mut actual = Vec::new();
    visit(
        root,
        memory.at,
        |loc| memory.load(loc),
        |key, value| {
            actual.push((key, value));
            Some(())
        },
    )
    .unwrap();
    assert_eq!(actual, updates);
}

#[test]
fn mixed_batches_match_map_for_raw_hash_keys_and_preserve_older_roots() {
    let memory = RefCell::new(Memory::new());
    let (mut root, mut oracle, mut seed) = (None, BTreeMap::new(), 7u128);
    for generation in 0..12 {
        let mut changes = BTreeMap::new();
        for i in 0..127 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            changes.insert(seed.to_le_bytes(), Some(value(seed)));
            if i % 7 == 0
                && let Some((&key, _)) = oracle.iter().nth(i % oracle.len().max(1))
            {
                changes.insert(key, None);
            }
        }
        let previous = (root, memory.borrow().at, oracle.clone());
        let rows: Vec<_> = changes.iter().map(|(key, value)| (*key, *value)).collect();
        let end = memory.borrow().at;
        root = apply(
            root,
            &rows,
            end,
            |loc| memory.borrow().load(loc),
            |bytes| memory.borrow_mut().put(bytes),
        )
        .unwrap();
        oracle.extend(changes);
        let memory = memory.borrow();
        for (key, expected) in &oracle {
            assert_lookup(
                &memory,
                root,
                *key,
                expected.map_or(Lookup::Deleted, Lookup::Value),
            );
        }
        for (key, expected) in previous.2 {
            assert_eq!(
                get(previous.0, key, previous.1, |loc| memory.load(loc)),
                Some(expected.map_or(Lookup::Deleted, Lookup::Value)),
                "generation {generation}"
            );
        }
    }
}

#[test]
fn noncanonical_batch_or_unpublished_value_is_rejected_before_writes() {
    let memory = RefCell::new(Memory::new());
    let end = memory.borrow().at;
    for rows in [
        vec![([2; 16], None), ([1; 16], None)],
        vec![([1; 16], None), ([1; 16], None)],
    ] {
        assert!(
            apply(
                None,
                &rows,
                end,
                |_| None,
                |_| panic!("invalid batch wrote a node")
            )
            .is_none()
        );
    }
    let future = Location::new(end + 1, &[7]);
    assert!(
        apply(
            None,
            &[([0; 16], Some(future))],
            end,
            |_| None,
            |_| panic!("unpublished value wrote a node")
        )
        .is_none()
    );
}
