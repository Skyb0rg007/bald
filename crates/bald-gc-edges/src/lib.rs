use bald_input_types::{SectionId, SymbolId};

/// One edge in GC's compact relocation graph.
///
/// The representation is exactly one `u32`: global edges set the high bit and
/// carry a symbol/dense-target index; local edges carry a section ID. A local
/// reference into a merge section is an ordinary section edge (GC keeps or
/// drops a merge section whole). Precompute rejects files whose symbol or
/// section indices would reach the tag bit.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, bytemuck::Pod, bytemuck::Zeroable)]
pub struct GcEdge(pub u32);

/// Symbol and section indices an edge can carry.
pub const EDGE_INDEX_LIMIT: usize = 1 << 31;

/// A validated per-file compressed graph. Construction proves that offsets
/// cover every input section, are monotone, end at the edge-table length, and
/// that every local edge names a section in this file. Consumers can carry
/// this capability instead of repeatedly coupling two unrelated slices.
#[derive(Clone, Copy)]
pub struct GcFileEdges<'link> {
    edges: &'link [GcEdge],
    offsets: &'link [u32],
}

impl<'link> GcFileEdges<'link> {
    pub fn validated(edges: &'link [GcEdge], offsets: &'link [u32], section_count: usize) -> Option<Self> {
        if offsets.len() != section_count + 1
            || offsets.first().copied()? != 0
            || offsets.last().copied()? as usize != edges.len()
            || offsets.windows(2).any(|pair| pair[0] > pair[1])
            || edges
                .iter()
                .any(|&edge| matches!(edge.target(), GcEdgeTarget::Local(section) if section.index() >= section_count))
        {
            return None;
        }
        Some(Self { edges, offsets })
    }

    /// # Safety
    /// Offsets must partition the edges by input section and every local
    /// target must identify a section in this file.
    pub unsafe fn built(edges: &'link [GcEdge], offsets: &'link [u32], section_count: usize) -> Self {
        debug_assert_eq!(offsets.len(), section_count + 1);
        debug_assert_eq!(offsets.first(), Some(&0));
        debug_assert_eq!(offsets.last().copied().map(|n| n as usize), Some(edges.len()));
        Self { edges, offsets }
    }

    #[inline]
    pub fn edges(self) -> &'link [GcEdge] {
        self.edges
    }

    #[inline]
    pub fn offsets(self) -> &'link [u32] {
        self.offsets
    }

    #[inline]
    pub fn section_count(self) -> usize {
        self.offsets.len() - 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcEdgeTarget {
    Global(usize),
    Local(SectionId),
}

impl GcEdge {
    const GLOBAL_BIT: u32 = 1 << 31;

    #[inline]
    pub fn global_symbol(symbol: SymbolId) -> Self {
        debug_assert!((symbol.get() as usize) < EDGE_INDEX_LIMIT);
        Self(Self::GLOBAL_BIT | symbol.get())
    }

    #[inline]
    pub fn global_dense(index: u32) -> Self {
        debug_assert!((index as usize) < EDGE_INDEX_LIMIT);
        Self(Self::GLOBAL_BIT | index)
    }

    #[inline]
    pub fn global_index(self) -> Option<usize> {
        (self.0 & Self::GLOBAL_BIT != 0).then_some((self.0 & !Self::GLOBAL_BIT) as usize)
    }

    #[inline]
    pub fn target(self) -> GcEdgeTarget {
        match self.global_index() {
            Some(index) => GcEdgeTarget::Global(index),
            None => GcEdgeTarget::Local(SectionId::from_u32(self.0)),
        }
    }

    #[inline]
    pub fn local(section: SectionId) -> Self {
        debug_assert_eq!(section.get() & Self::GLOBAL_BIT, 0);
        Self(section.get())
    }

    #[inline]
    pub fn word(self) -> u32 {
        self.0
    }
}

const _: [(); 4] = [(); std::mem::size_of::<GcEdge>()];

/// Offset stored in a packed SHF_MERGE edge.
///
/// Fragment maps use `u32`; a larger but otherwise valid ELF offset is kept
/// as `OVERFLOW` so the final fragment lookup retains its existing diagnostic
/// instead of silently losing the root.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeOffset(pub u32);

impl MergeOffset {
    pub const OVERFLOW: Self = Self(u32::MAX);

    #[inline]
    pub fn from_relocation(value: i128) -> Option<Self> {
        (0..=u64::MAX as i128).contains(&value).then(|| u32::try_from(value).map(Self).unwrap_or(Self::OVERFLOW))
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[inline]
pub fn gc_edges(words: &[u32]) -> &[GcEdge] {
    bytemuck::cast_slice(words)
}

#[inline]
pub fn edge_words(edges: &[GcEdge]) -> &[u32] {
    bytemuck::cast_slice(edges)
}
