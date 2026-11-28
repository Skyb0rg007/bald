//! Order a program's functions by its call graph, so that functions which
//! call each other share pages: [`c3`] is lld's default heuristic and
//! [`cdsort`] its `--call-graph-profile-sort=cdsort`. Both take each node's
//! size, indexed by [`NodeId`], and the weighted calls between nodes.

pub mod c3;
pub mod cdsort;

/// One call, with its measured count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Edge {
    /// The caller.
    pub from: NodeId,
    /// The callee.
    pub to: NodeId,
    /// How many times the call was measured; zero-weight edges are ignored.
    pub weight: u64,
}

impl Edge {
    /// A call from `from` to `to`, measured `weight` times.
    #[inline]
    pub const fn new(from: NodeId, to: NodeId, weight: u64) -> Self {
        Self { from, to, weight }
    }
}

const _: [(); 16] = [(); std::mem::size_of::<Edge>()];

/// A node: an index into the `sizes` slice passed to a sort.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(u32);

impl NodeId {
    /// The node at `index` in `sizes`.
    #[inline]
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    /// For indices the graph's node count already bounds.
    #[inline]
    pub(crate) const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    /// The node's index in `sizes`.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl TryFrom<usize> for NodeId {
    type Error = std::num::TryFromIntError;

    #[inline]
    fn try_from(index: usize) -> Result<Self, Self::Error> {
        u32::try_from(index).map(Self)
    }
}

impl From<NodeId> for u32 {
    #[inline]
    fn from(node: NodeId) -> Self {
        node.0
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<NodeId>()];
