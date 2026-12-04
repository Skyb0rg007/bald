//! Exact pattern names to the node that owns them, indexed in place: each
//! entry points at a pattern in its node, so no name is copied.
use crate::VersionNode;
use hashbrown::HashTable;
use std::hash::BuildHasher;

/// Which of a node's four pattern lists an index covers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct List {
    pub cpp: bool,
    pub local: bool,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    /// Where the indexed name is spelled.
    node: u32,
    pattern: u32,
    /// The first node to name it, which owns it.
    owner: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ExactIndex {
    /// Shared by clones, as the patterns it points at are.
    table: std::sync::Arc<HashTable<Entry>>,
    longest: usize,
}

fn hash(name: &[u8]) -> u64 {
    rustc_hash::FxBuildHasher.hash_one(name)
}

fn spelling<'a>(nodes: &'a [VersionNode], list: List, entry: &Entry) -> &'a [u8] {
    nodes[entry.node as usize].patterns(list.cpp, list.local)[entry.pattern as usize]
        .exact_name()
        .expect("an indexed pattern is exact")
}

impl ExactIndex {
    /// Index `list` across `order`'s nodes; the first node to name a pattern owns it.
    pub(crate) fn build(nodes: &[VersionNode], list: List, order: &[usize]) -> Self {
        let mut table = HashTable::new();
        let mut longest = 0;
        let count = order.iter().map(|&node| nodes[node].patterns(list.cpp, list.local).len()).sum();
        table.reserve(count, |entry| hash(spelling(nodes, list, entry)));
        for &node in order {
            for (pattern, name) in nodes[node].patterns(list.cpp, list.local).iter().enumerate() {
                let Some(name) = name.exact_name() else {
                    continue;
                };
                let key = hash(name);
                if table.find(key, |entry| spelling(nodes, list, entry) == name).is_some() {
                    continue;
                }
                let entry = Entry { node: node as u32, pattern: pattern as u32, owner: node as u32 };
                table.insert_unique(key, entry, |entry| hash(spelling(nodes, list, entry)));
                longest = longest.max(name.len());
            }
        }
        ExactIndex { table: std::sync::Arc::new(table), longest }
    }

    pub(crate) fn get(&self, nodes: &[VersionNode], list: List, name: &[u8]) -> Option<usize> {
        if name.len() > self.longest {
            return None;
        }
        let entry = self.table.find(hash(name), |entry| spelling(nodes, list, entry) == name)?;
        Some(entry.owner as usize)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Follow the nodes after one is inserted at the front.
    pub(crate) fn shift_nodes(&mut self) {
        for entry in std::sync::Arc::make_mut(&mut self.table).iter_mut() {
            entry.node += 1;
            entry.owner += 1;
        }
    }
}
