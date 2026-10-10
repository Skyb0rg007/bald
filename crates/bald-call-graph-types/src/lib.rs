//! Shared call-graph records that do not depend on argument parsing or layout.

/// One named edge read from `--call-graph-ordering-file`.
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedCallGraphEdge {
    pub caller: String,
    pub callee: String,
    pub weight: u64,
}

impl NamedCallGraphEdge {
    pub fn new(caller: String, callee: String, weight: u64) -> Self {
        Self {
            caller,
            callee,
            weight,
        }
    }
}

const _: [(); std::mem::size_of::<(String, String, u64)>()] =
    [(); std::mem::size_of::<NamedCallGraphEdge>()];

/// `--call-graph-profile-sort=`: how to order sections by the call graph.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CallGraphProfileSort {
    /// Leave the profile unused.
    None,
    /// lld's default, Call-Chain Clustering (C³), which it names `hfsort`.
    #[default]
    Hfsort,
    /// lld's Cache-Directed Sort.
    Cdsort,
}

impl CallGraphProfileSort {
    pub fn enabled(self) -> bool {
        self != Self::None
    }
}
