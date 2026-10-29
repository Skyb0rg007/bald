pub mod merge;
use bald_input_types::{SectionId, SymbolId};

/// One edge in GC's compact relocation graph.
///
/// The representation remains exactly one `u64`: global edges set the high
/// bit and carry a symbol/dense-target index; local edges carry either a
/// section ID or `(section ID, merge-fragment offset)`. Callers cannot mix
/// those fields or accidentally interpret the overflow marker as a symbol.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, bytemuck::Pod, bytemuck::Zeroable)]
pub struct GcEdge(pub u64);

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
    pub fn validated(
        edges: &'link [GcEdge],
        offsets: &'link [u32],
        section_count: usize,
    ) -> Option<Self> {
        if offsets.len() != section_count + 1
            || offsets.first().copied()? != 0
            || offsets.last().copied()? as usize != edges.len()
            || offsets.windows(2).any(|pair| pair[0] > pair[1])
            || edges.iter().any(|&edge| {
                matches!(edge.target(), GcEdgeTarget::Local(section) if section.index() >= section_count)
            })
        {
            return None;
        }
        Some(Self { edges, offsets })
    }

    /// # Safety
    /// Offsets must partition the edges by input section and every local
    /// target must identify a section in this file.
    pub unsafe fn built(
        edges: &'link [GcEdge],
        offsets: &'link [u32],
        section_count: usize,
    ) -> Self {
        debug_assert_eq!(offsets.len(), section_count + 1);
        debug_assert_eq!(offsets.first(), Some(&0));
        debug_assert_eq!(
            offsets.last().copied().map(|n| n as usize),
            Some(edges.len())
        );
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
    const GLOBAL_BIT: u64 = 1 << 63;

    #[inline]
    pub fn global_symbol(symbol: SymbolId) -> Self {
        Self(Self::GLOBAL_BIT | u64::from(symbol.get()))
    }

    #[inline]
    pub fn global_dense(index: u32) -> Self {
        Self(Self::GLOBAL_BIT | u64::from(index))
    }

    #[inline]
    pub fn global_index(self) -> Option<usize> {
        (self.0 & Self::GLOBAL_BIT != 0).then_some((self.0 & !Self::GLOBAL_BIT) as usize)
    }

    #[inline]
    pub fn target(self) -> GcEdgeTarget {
        match self.global_index() {
            Some(index) => GcEdgeTarget::Global(index),
            None => GcEdgeTarget::Local(self.local_section()),
        }
    }

    #[inline]
    pub fn local(section: SectionId) -> Self {
        debug_assert_eq!(section.get() & 0x8000_0000, 0);
        Self(u64::from(section.get()))
    }

    #[inline]
    pub fn merge(section: SectionId, offset: MergeOffset) -> Self {
        debug_assert_ne!(section.get(), 0);
        debug_assert_eq!(section.get() & 0x8000_0000, 0);
        Self((u64::from(section.get()) << 32) | u64::from(offset.get()))
    }

    #[inline]
    fn local_section(self) -> SectionId {
        debug_assert!(self.global_index().is_none());
        if self.0 > u64::from(u32::MAX) {
            SectionId::from_u32((self.0 >> 32) as u32)
        } else {
            SectionId::from_u32(self.0 as u32)
        }
    }

    #[inline]
    pub fn merge_parts(self) -> Option<(SectionId, MergeOffset)> {
        (self.global_index().is_none() && self.0 > u64::from(u32::MAX)).then(|| {
            (
                SectionId::from_u32((self.0 >> 32) as u32),
                MergeOffset(self.0 as u32),
            )
        })
    }

    #[inline]
    pub fn word(self) -> u64 {
        self.0
    }
}

const _: [(); 8] = [(); std::mem::size_of::<GcEdge>()];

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
        (0..=u64::MAX as i128)
            .contains(&value)
            .then(|| u32::try_from(value).map(Self).unwrap_or(Self::OVERFLOW))
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[inline]
pub fn gc_edges(words: &[u64]) -> &[GcEdge] {
    bytemuck::cast_slice(words)
}

#[inline]
pub fn edge_words(edges: &[GcEdge]) -> &[u64] {
    bytemuck::cast_slice(edges)
}
