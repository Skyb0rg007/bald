//! Typed state at the ELF resolution-shard boundary.
use bald_input_types::{FileId, GlobalId};
use bald_resolve_types::{Global, NSHARDS, PositionalHistory, Shard};
/// Per-shard phase-2 output, held between `resolve_mid` and
/// `resolve_finish` so gc can peek at section definitions mid-resolution.
pub struct ShardOut<'link> {
    pub map: Shard,
    pub globals: Vec<Global<'link>>,
    pub errors: Vec<String>,
    pub saw_common: bool,
    pub positional_history: Vec<UnrebasedPositionalHistory>,
    /// Shard-local indices of globals left undefined, gathered while this
    /// shard's table is still in its worker's cache.
    pub undefined: Vec<u32>,
    /// Shard-local indices of defined globals with a TLS definition or
    /// reference somewhere, deduplicated: the only names whose TLS types
    /// can disagree.
    pub tls_candidates: Vec<u32>,
}

/// Shard-local `PositionalHistory`, recorded before global-table
/// concatenation so an unrebased index cannot escape as a `GlobalId`.
#[derive(Clone, Copy)]
pub enum UnrebasedPositionalHistory {
    Demand { global: ShardGlobalId, file: FileId },
    WeakDefinition { global: ShardGlobalId, file: FileId },
    CommonDefinition { global: ShardGlobalId },
}

impl UnrebasedPositionalHistory {
    pub fn rebase(self, base: u32) -> PositionalHistory {
        match self {
            Self::Demand { global, file } => PositionalHistory::Demand {
                global: global.rebase(base),
                file,
            },
            Self::WeakDefinition { global, file } => PositionalHistory::WeakDefinition {
                global: global.rebase(base),
                file,
            },
            Self::CommonDefinition { global } => PositionalHistory::CommonDefinition {
                global: global.rebase(base),
            },
        }
    }
}

pub const SHARD_SHIFT: u32 = 28;
pub const LOCAL_MASK: u32 = (1 << SHARD_SHIFT) - 1;
// A global reference packs (shard, index-within-shard) into one u32, so the
// shard count must fit in the bits above SHARD_SHIFT. Raising NSHARDS without
// lowering SHARD_SHIFT silently overwrites the index field — release builds
// have only a debug_assert to catch it, and it manifests as an out-of-bounds
// panic far from the cause. Fail the build instead.
const _: () = assert!(
    NSHARDS <= 1 << (32 - SHARD_SHIFT),
    "NSHARDS exceeds the shard bits above SHARD_SHIFT: lower SHARD_SHIFT"
);

/// Index of a global within one resolution shard, before the shard tables
/// are concatenated into the final global table.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShardGlobalId(u32);

impl ShardGlobalId {
    #[inline(always)]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Construct after the shard's occurrence-count bound has proved that
    /// every distinct-name index fits below `LOCAL_MASK`.
    #[inline(always)]
    pub const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= LOCAL_MASK as usize);
        Self(value as u32)
    }

    #[inline(always)]
    pub const fn get(self) -> u32 {
        self.0
    }

    #[inline(always)]
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    #[inline(always)]
    pub const fn rebase(self, base: u32) -> GlobalId {
        GlobalId::from_u32(base + self.0)
    }
}

const _: [(); 4] = [(); std::mem::size_of::<ShardGlobalId>()];

/// A shard-local global plus its resolution shard, packed into the per-file
/// symbol map between phase 2 and the final prefix-sum rebase.
#[repr(transparent)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct ShardedGlobalId(u32);

impl ShardedGlobalId {
    #[inline(always)]
    pub const fn new(shard: usize, local: ShardGlobalId) -> Self {
        debug_assert!(shard < NSHARDS);
        debug_assert!(local.get() <= LOCAL_MASK);
        Self(((shard as u32) << SHARD_SHIFT) | local.get())
    }

    #[inline(always)]
    pub const fn shard(self) -> usize {
        (self.0 >> SHARD_SHIFT) as usize
    }

    #[inline(always)]
    pub const fn local(self) -> ShardGlobalId {
        ShardGlobalId(self.0 & LOCAL_MASK)
    }

    /// Rebase immediately before the backing slice is representation-cast to
    /// `GlobalId`; this private phase type cannot escape into the resolution.
    #[inline(always)]
    pub fn rebase_in_place(&mut self, shard_base: &[u32; NSHARDS]) {
        self.0 = self.local().rebase(shard_base[self.shard()]).get();
    }
}

const _: [(); 4] = [(); std::mem::size_of::<ShardedGlobalId>()];
