//! Typed state at the ELF resolution and shard boundaries.
pub mod undefined;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_resolve_types::{
    FileOccurrences, Global, NSHARDS, OccName, PositionalHistory, Shard, WrappedOccurrence,
};
use rustc_hash::FxHashMap;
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

/// Look up the complete phase-2 symbol before script overrides.
#[inline]
pub fn lookup_global<'a, 'link>(
    keys: &NameHashKeys,
    shards: &'a [ShardOut<'link>],
    name: &[u8],
) -> Option<&'a Global<'link>> {
    let hash = bald_resolve_types::name_hash(name);
    let confirm = bald_resolve_types::name_confirm(keys, name);
    let shard = &shards[bald_resolve_types::shard_of_hash(hash)];
    shard
        .map
        .find(confirm, |entry| entry.matches(confirm, name.len()))
        .map(|entry| &shard.globals[ShardGlobalId::from_u32(entry.global_index()).index()])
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
                copy_alignment: 0,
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

/// Concatenated shards awaiting synthetic definitions and undefined binding.
pub struct MergedResolution<'link> {
    pub name_hash_keys: &'link NameHashKeys,
    pub globals: Vec<Global<'link>>,
    pub file_globals: Vec<&'link mut [GlobalId]>,
    pub shards: Vec<Shard>,
    pub errors: Vec<String>,
    pub positional_history: Vec<PositionalHistory>,
    pub has_common: bool,
    pub undefined: Vec<GlobalId>,
    pub tls_candidates: Vec<GlobalId>,
}

/// Names classified after explicit and dynamic definitions are installed.
pub struct UndefinedClassification<'link> {
    pub start_stop_defined: Vec<GlobalId>,
    pub strong_dynamic_references: Vec<GlobalId>,
    pub start_stop_renamed: Vec<(&'link [u8], &'link [u8])>,
    pub tls_candidates: Vec<GlobalId>,
}

/// `--just-symbols` names, values and whether each is absolute, and
/// whether they collide with the link's definitions (GNU ld).
pub type JustSymbols<'a> = (&'a [bald_resolve_defsym::JustSymbol], bool);

/// Recover per-shard provenance once, only when a diagnostic needs it.
#[cold]
#[inline(never)]
pub fn unique_sources<'a>(
    files: &[FileRef<'a>],
    discarded: &[Option<Vec<bool>>],
    per_file: &[FileOccurrences<'_>],
    wrapped: &[Vec<WrappedOccurrence<'a>>],
    shard: usize,
) -> FxHashMap<&'a [u8], &'a str> {
    let mut sources = FxHashMap::default();
    for (file, (obj, (occs, offsets))) in files.iter().zip(per_file).enumerate() {
        for occ in &occs[offsets[shard] as usize..offsets[shard + 1] as usize] {
            let sym = &obj.symbols[occ.sym as usize];
            if sym.binding() != bald_elf_types::STB_GNU_UNIQUE
                || sym.is_undef()
                || sym.is_common()
                || obj
                    .sym_real_section(occ.sym as usize)
                    .is_some_and(|section| {
                        discarded[file]
                            .as_ref()
                            .is_some_and(|mask| mask[section.index()])
                    })
            {
                continue;
            }
            let candidate = match occ.name() {
                OccName::Wrapped { index } => wrapped[file][index].name,
                OccName::Original { .. } => obj.sym_name(sym),
            };
            sources.entry(candidate).or_insert(obj.name);
        }
    }
    sources
}

/// LLD accepts glibc's i386 x86 linkonce thunk against any other body.
pub fn glibc_thunk_duplicate(
    files: &[FileRef<'_>],
    previous: bald_resolve_types::Definition,
    current: &FileRef<'_>,
    symbol: usize,
) -> bool {
    let named = |object: &FileRef<'_>, symbol: usize| {
        object.e_machine == bald_elf_types::EM_386
            && object.sym_real_section(symbol).is_some_and(|section| {
                matches!(
                    object.section_name(&object.sections[section.index()]),
                    b".gnu.linkonce.t.__x86.get_pc_thunk.bx"
                )
            })
    };
    named(current, symbol)
        || matches!(previous, bald_resolve_types::Definition::Section(reference)
            if named(&files[reference.file.index()], reference.sym.index()))
}
