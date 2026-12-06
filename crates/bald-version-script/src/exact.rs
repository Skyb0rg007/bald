//! Exact pattern names to the node that owns them, indexed in place: each
//! entry points at a pattern in its node, so no name is copied.
use crate::VersionNode;
use bald_version_script_exact::Entry;

/// Which of a node's four pattern lists an index covers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct List {
    pub cpp: bool,
    pub local: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ExactIndex(bald_version_script_exact::ExactIndex);

fn spelling<'a>(nodes: &'a [VersionNode], list: List) -> impl Fn(&Entry) -> &'a [u8] + Sync {
    move |entry| {
        nodes[entry.node as usize].patterns(list.cpp, list.local)[entry.pattern as usize]
            .exact_name()
            .expect("an indexed pattern is exact")
    }
}

impl ExactIndex {
    /// Index `list` across `order`'s nodes; the first node to name a pattern owns it.
    pub(crate) fn build(nodes: &[VersionNode], list: List, order: &[usize]) -> Self {
        let lists: Vec<(u32, &[_])> =
            order.iter().map(|&node| (node as u32, nodes[node].patterns(list.cpp, list.local))).collect();
        ExactIndex(bald_version_script_exact::ExactIndex::build(&lists, spelling(nodes, list)))
    }

    pub(crate) fn get(&self, nodes: &[VersionNode], list: List, name: &[u8]) -> Option<usize> {
        self.0.get(name, spelling(nodes, list))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Follow the nodes after one is inserted at the front.
    pub(crate) fn shift_nodes(&mut self) {
        self.0.shift_nodes();
    }
}
