//! Sharded global symbol resolution in deterministic input order.
//! Per-file dense maps let relocations reference globals without hashing names.
use bald_elf_types::{STB_GLOBAL, STB_WEAK, STT_NOTYPE};
use bald_input_name::NameHashKeys;
use bald_input_types::{DsoId, FileId, GlobalId, InputSymbolId, SymbolValue};
use rustc_hash::FxHashMap;
pub const NSHARDS: usize = bald_input_types::NAME_SHARDS;
#[repr(C)]
pub struct ShardEntry {
    confirm: u64,
    name_len: u32,
    global_index: u32,
}

impl ShardEntry {
    #[inline(always)]
    pub const fn new(confirm: u64, name_len: u32, global_index: u32) -> Self {
        Self { confirm, name_len, global_index }
    }

    #[inline(always)]
    pub fn matches(&self, confirm: u64, name_len: usize) -> bool {
        same_name(self.confirm, self.name_len as usize, confirm, name_len)
    }

    #[inline(always)]
    pub const fn global_index(&self) -> u32 {
        self.global_index
    }

    #[inline(always)]
    pub const fn table_hash(&self) -> u64 {
        self.confirm
    }

    #[inline(always)]
    pub fn rebase(&mut self, base: u32) {
        self.global_index += base;
    }
}

const _: [(); 16] = [(); std::mem::size_of::<ShardEntry>()];

pub type Shard = hashbrown::HashTable<ShardEntry, bald_input_storage::ArenaAlloc>;

#[inline]
pub fn name_confirm(keys: &NameHashKeys, name: &[u8]) -> u64 {
    bald_input_name::name_confirm(keys, name)
}

/// The equality decision used by every name table after routing: keyed identity hash and length must agree.
#[inline]
pub fn same_name(ec: u64, elen: usize, c: u64, len: usize) -> bool {
    ec == c && elen == len
}

/// Deterministic route sample of a symbol name, for the handful of by-name entries into the sharded table (lookup, --defsym, linker-defined names). The bulk path — every real symbol — gets the same value from parse-time metadata and never calls this.
#[inline]
pub fn name_hash(name: &[u8]) -> u64 {
    bald_input_name::name_bytes_hash(name)
}

#[inline]
pub fn shard_of_hash(h: u64) -> usize {
    (h as usize) & (NSHARDS - 1)
}

#[derive(Clone, Copy, Debug, Hash)]
pub enum Definition {
    /// Defined relative to a section (or SHN_ABS) in an input file.
    Section(InputSymbolId),
    /// Tentative definition; allocated in .bss during layout.
    Common { size: u64, align: u64 },
    /// Provided by the linker itself (e.g. __bss_start); value set after layout.
    LinkerDefined,
    /// An absolute value with ELF metadata, from --defsym or --just-symbols.
    Absolute {
        value: u64,
        size: u64,
        sym_type: u8,
        /// A GNU version-node symbol: exported at the base version.
        version_name: bool,
    },
    /// Weakly referenced but never defined; resolves to address 0.
    WeakUndef,
    /// Strongly referenced but undefined, where we expect every reference to
    /// be consumed by relocation relaxation (__tls_get_addr, or s390x's
    /// __tls_get_offset, when all GD/LD TLS sequences relax). Any surviving
    /// reference is an error at relocation time.
    DeferredUndef,
    /// Defined by a shared object; bound at runtime. The link-time value is
    /// the canonical PLT entry (functions) or the .bss copy (data with
    /// direct references), assigned during layout. A source without a DSO is
    /// a symbol left undefined in a shared library (resolved at load from
    /// wherever): an import with no provider, no version, never copied.
    Dynamic {
        source: DynamicSource,
        sym_type: u8,
        size: u64,
        /// The symbol was only ever weakly referenced: its .dynsym entry is
        /// STB_WEAK, so the loader binds it to 0 rather than erroring when no
        /// definition is found (e.g. crtbeginS's `__gmon_start__`).
        weak: bool,
    },
    /// Allocated COMMON claimed by `/DISCARD/`; live references are errors.
    DiscardedCommon { size: u64 },
}

impl Definition {
    /// The defining input symbol, for a definition in an input section.
    #[inline]
    pub const fn section(&self) -> Option<InputSymbolId> {
        match *self {
            Self::Section(symbol) => Some(symbol),
            Self::Common { .. }
            | Self::LinkerDefined
            | Self::Absolute { .. }
            | Self::WeakUndef
            | Self::DeferredUndef
            | Self::Dynamic { .. }
            | Self::DiscardedCommon { .. } => None,
        }
    }
    /// The ELF type a shared-library definition was imported with.
    #[inline]
    pub const fn dynamic_type(&self) -> Option<u8> {
        match *self {
            Self::Dynamic { sym_type, .. } => Some(sym_type),
            Self::Section(_)
            | Self::Common { .. }
            | Self::LinkerDefined
            | Self::Absolute { .. }
            | Self::WeakUndef
            | Self::DeferredUndef
            | Self::DiscardedCommon { .. } => None,
        }
    }
}

// Resolution stores one definition per global symbol, so keep the typed
// dynamic-provider state from growing this hot table.
const _: [(); 24] = [(); std::mem::size_of::<Definition>()];

/// Compact provider state for a dynamic definition. Zero means an unresolved shared-library import; actual DSO IDs are encoded as `id + 1`, keeping the field four bytes without exposing a fake `DsoId`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DynamicSource(u32);

impl DynamicSource {
    pub const UNRESOLVED: Self = Self(0);

    #[inline]
    pub fn provider(dso: DsoId) -> Self {
        // ELF finish validates the finalized DSO count before resolution, so
        // every zero-based provider ID leaves zero available for UNRESOLVED.
        debug_assert!(dso.get() < u32::MAX);
        Self(dso.get() + 1)
    }

    #[inline]
    pub const fn dso(self) -> Option<DsoId> {
        if self.0 == 0 { None } else { Some(DsoId::from_u32(self.0 - 1)) }
    }
}

const _: [(); 4] = [(); std::mem::size_of::<DynamicSource>()];
#[derive(Clone, Copy)]
pub struct Global<'link> {
    name_start: bald_global_name::NamePtr<'link>,
    name_len: u32,
    /// Origin of a non-weak undefined reference, if one was seen, as
    /// `strong_ref()` encodes it: 0 none, 1 forced, 2 expression, else file + 3.
    strong: u32,
    pub def: Definition,
    /// Absolute address, filled in after layout.
    pub value: SymbolValue,
    pub rank: u8,
    /// Low nibble: ELF type. Bits 4–6: archive visibility; bit 7: settled IR COMMON provider.
    pub undef_type: u8,
    /// Merged ELF visibility; non-default undefined symbols cannot bind dynamically.
    pub visibility: u8,
    /// `TLS_*` reference/definition bits used to refuse mismatched addressing models.
    pub tls: u8,
    /// Definition discarded with COMDAT; weak losses affect only their own references.
    pub lost_copy: LostCopy,
    /// Redundant spelling folded into a canonical version.
    pub version_alias: bool,
    /// AArch64 variant PCS / RISC-V variant calling convention.
    pub variant_cc: bool,
    /// LLD UNIQUE winner or losing-definition history.
    pub unique: UniqueState,
}

/// One-byte UNIQUE history: selected, absent, or the first losing file. Large file ordinals use the diagnostic-only provenance map.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UniqueState(u8);
impl UniqueState {
    pub const NONE: Self = Self(0);
    pub const SELECTED: Self = Self(1);
    pub fn lost(file: usize) -> Self {
        Self(file.saturating_add(2).min(u8::MAX as usize) as u8)
    }
    pub const fn is_lost(self) -> bool {
        self.0 >= 2
    }
    pub const fn lost_file(self) -> Option<usize> {
        if self.0 >= 2 && self.0 != u8::MAX { Some(self.0 as usize - 2) } else { None }
    }
    pub const fn encode(self) -> u8 {
        self.0
    }
    /// Every byte represents absent, selected, an inline ordinal, or overflow.
    pub const fn decode(value: u8) -> Self {
        Self(value)
    }
}

/// Whether COMDAT discarded any definition, including a weak one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LostCopy {
    None,
    Strong,
    Unique,
    Weak,
}

/// An STT_TLS reference or definition was seen.
pub const TLS_REFERENCE: u8 = 1;
/// A non-TLS reference or a definition competing with TLS was seen.
pub const TLS_PLAIN_REFERENCE: u8 = 2;
/// A tentative TLS definition (STT_TLS with SHN_COMMON).
pub const TLS_COMMON: u8 = 4;
/// Sparse original LTO COMMON binding, using the spare unresolved-type bit.
pub const IR_COMMON_PROVIDER: u8 = 0x80;

/// Whether a definition of the given TLS-ness conflicts with the references recorded in `tls`.
#[inline]
pub const fn tls_mismatch(tls: u8, definition_is_tls: bool) -> bool {
    if definition_is_tls { tls & TLS_PLAIN_REFERENCE != 0 } else { tls & TLS_REFERENCE != 0 }
}

// Definition-history and TLS state must not enlarge this hot table.
const _: [(); 56] = [(); std::mem::size_of::<Global<'static>>()];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrongReference {
    File(FileId),
    Forced,
    /// An LLD expression operand is a regular use, independent of object binding.
    Expression,
}

// Replacing the sentinel-bearing Option<u32> must not enlarge the hot Global
// record: the explicit state is representationally free.
const _: [(); std::mem::size_of::<Option<u32>>()] = [(); std::mem::size_of::<Option<StrongReference>>()];

/// Sparse regular-object history that final global resolution deliberately forgets but positional `--as-needed` selection still needs.
#[derive(Clone, Copy, Debug)]
pub enum PositionalHistory {
    /// A strong reference preceded the name's first regular definition.
    Demand { global: GlobalId, file: FileId },
    /// A winning weak definition was later displaced by a stronger one.
    WeakDefinition { global: GlobalId, file: FileId },
    /// A winning COMMON definition was later displaced by a strong one.
    /// COMMON does not retain a source symbol; its file is recovered lazily.
    CommonDefinition {
        global: GlobalId,
        /// A displaced COMMON copy's alignment: log2 + 1, or zero when its
        /// initialized provider determines alignment. Fits existing padding.
        copy_alignment: u8,
    },
}

const _: () = assert!(std::mem::size_of::<PositionalHistory>() == 12);

impl<'link> Global<'link> {
    #[inline]
    pub fn value(&self) -> Option<u64> {
        (!matches!(self.def, Definition::DeferredUndef)).then(|| self.value.resolved_value())
    }

    #[inline]
    pub fn name(&self) -> &'link [u8] {
        // SAFETY: the pair was produced together by `NamePtr::new`.
        unsafe { self.name_start.get(self.name_len) }
    }
    #[inline]
    pub fn set_name(&mut self, name: &'link [u8]) {
        (self.name_start, self.name_len) = bald_global_name::NamePtr::new(name);
    }
    #[inline]
    pub fn strong_ref(&self) -> Option<StrongReference> {
        match self.strong {
            0 => None,
            1 => Some(StrongReference::Forced),
            2 => Some(StrongReference::Expression),
            file => Some(StrongReference::File(FileId::from_u32(file - 3))),
        }
    }
    #[inline]
    pub fn set_strong_ref(&mut self, reference: Option<StrongReference>) {
        self.strong = match reference {
            None => 0,
            Some(StrongReference::Forced) => 1,
            Some(StrongReference::Expression) => 2,
            Some(StrongReference::File(file)) => file.get().checked_add(3).expect("input file index overflow"),
        };
    }

    #[inline]
    pub fn undefined(name: &'link [u8]) -> Self {
        let (name_start, name_len) = bald_global_name::NamePtr::new(name);
        Self {
            name_start,
            name_len,
            strong: 0,
            def: Definition::WeakUndef,
            value: SymbolValue::ZERO,
            rank: RANK_UNDEF,
            undef_type: STT_NOTYPE,
            visibility: 0,
            tls: 0,
            lost_copy: LostCopy::None,
            version_alias: false,
            variant_cc: false,
            unique: UniqueState::NONE,
        }
    }

    #[inline]
    pub fn is_undefined_weak(&self) -> bool {
        match self.def {
            Definition::WeakUndef => true,
            Definition::Dynamic { weak: true, .. } => self.value.resolved_value() == 0,
            Definition::Section(_)
            | Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => false,
        }
    }

    /// A genuinely weak unresolved target, excluding waived strong references.
    #[inline]
    pub fn is_unbound_weak(&self) -> bool {
        self.strong_ref().is_none() && self.is_undefined_weak()
    }

    /// Earliest strong input or forced reference, for positional DSO selection.
    pub fn strong_reference(&self) -> Option<StrongReference> {
        self.strong_ref()
    }

    /// Binding preserved for a definition lost during COMDAT selection.
    pub fn unresolved_binding(&self) -> u8 {
        if self.lost_copy == LostCopy::Unique {
            bald_elf_types::STB_GNU_UNIQUE
        } else if self.strong_ref().is_some() {
            bald_elf_types::STB_GLOBAL
        } else {
            bald_elf_types::STB_WEAK
        }
    }

    /// ELF type carried by an unresolved regular-object declaration.
    pub fn unresolved_type(&self) -> u8 {
        self.undef_type & 15
    }

    /// Preserve declaration type independently of cold archive metadata.
    pub fn set_unresolved_type(&mut self, kind: u8) {
        self.undef_type = (self.undef_type & 0xf0) | (kind & 15);
    }

    /// LLD excludes archives by locality, without changing published visibility.
    pub fn hide_archive(&mut self) {
        if self.undef_type & 0x40 == 0 {
            self.undef_type |= 0x40 | ((self.visibility() & 3) << 4);
        }
        self.visibility = merge_visibility(self.visibility(), 2);
    }

    pub fn archive_visibility(&self) -> Option<u8> {
        (self.undef_type & 0x40 != 0).then_some((self.undef_type >> 4) & 3)
    }

    /// LLD preserves STT_COMMON even after allocating the tentative definition.
    #[inline]
    pub fn common_type(&self, lld: bool) -> u8 {
        if self.tls & TLS_COMMON != 0 {
            bald_elf_types::STT_TLS
        } else if lld && self.unresolved_type() == bald_elf_types::STT_COMMON {
            bald_elf_types::STT_COMMON
        } else {
            bald_elf_types::STT_OBJECT
        }
    }

    pub fn visibility(&self) -> u8 {
        self.visibility
    }

    /// The `st_info` this global writes for its defining symbol's: a
    /// `--defsym` alias of a weak definition, the one strong global a weak
    /// symbol defines, is GLOBAL, as in GNU ld and lld.
    pub fn defined_info(&self, st_info: u8) -> u8 {
        match (self.rank, st_info >> 4) {
            (RANK_WEAK, STB_GLOBAL) => (STB_WEAK << 4) | (st_info & 0xf),
            (RANK_STRONG, STB_WEAK) => (STB_GLOBAL << 4) | (st_info & 0xf),
            _ => st_info,
        }
    }
}

pub const RANK_UNDEF: u8 = 0;
pub const RANK_WEAK: u8 = 1;
pub const RANK_COMMON: u8 = 2;
pub const RANK_STRONG: u8 = 3;

/// ELF combines visibility by constraint rather than by binding strength or numeric encoding: INTERNAL is strongest, then HIDDEN, PROTECTED and DEFAULT.
pub fn merge_visibility(current: u8, incoming: u8) -> u8 {
    let strength = |visibility| match visibility {
        1 => 3, // STV_INTERNAL
        2 => 2, // STV_HIDDEN
        3 => 1, // STV_PROTECTED
        _ => 0, // STV_DEFAULT
    };
    if strength(incoming) > strength(current) { incoming } else { current }
}

pub fn visibility_name(visibility: u8) -> &'static str {
    match visibility {
        1 => "internal",
        2 => "hidden",
        3 => "protected",
        _ => "default-visible",
    }
}

/// Original binding and visibility of a symbol assigned in a rejected body.
#[derive(Clone, Copy, Default)]
pub struct RejectedSymbol {
    pub original: Option<Definition>,
    pub hidden: bool,
    pub original_rank: u8,
    pub original_visibility: u8,
}
const _: [(); 32] = [(); std::mem::size_of::<RejectedSymbol>()];

/// Zero or one boxed table, carried in a Vec to preserve the resolution record width. Ordinary links allocate nothing; populated scripts retain constant-time lookup.
#[derive(Default)]
pub struct RejectedSymbols(Vec<FxHashMap<GlobalId, RejectedSymbol>>);
const _: [(); std::mem::size_of::<FxHashMap<GlobalId, RejectedSymbol>>()] =
    [(); std::mem::size_of::<RejectedSymbols>() + std::mem::size_of::<Option<Box<FxHashMap<GlobalId, u32>>>>()];

impl std::ops::Deref for RejectedSymbols {
    type Target = FxHashMap<GlobalId, RejectedSymbol>;
    fn deref(&self) -> &Self::Target {
        static EMPTY: FxHashMap<GlobalId, RejectedSymbol> = FxHashMap::with_hasher(rustc_hash::FxBuildHasher);
        self.0.first().unwrap_or(&EMPTY)
    }
}

impl RejectedSymbols {
    pub fn is_empty(&self) -> bool {
        self.0.first().is_none_or(|map| map.is_empty())
    }
    pub fn get(&self, id: &GlobalId) -> Option<&RejectedSymbol> {
        self.0.first().and_then(|map| map.get(id))
    }
    pub fn insert(&mut self, id: GlobalId, symbol: RejectedSymbol) {
        if self.0.is_empty() {
            self.0 = vec![FxHashMap::default()];
        }
        self.0[0].insert(id, symbol);
    }
}

/// Cold ownership metadata created only for requested cross-reference checks.
pub enum CrossRefTarget {
    Output(u32),
    Named(Box<[u8]>),
}
#[derive(Default)]
pub struct CrossRefOwners {
    pub symbols: FxHashMap<GlobalId, u32>,
    pub named: FxHashMap<GlobalId, Box<[u8]>>,
    pub common: Option<CrossRefTarget>,
    pub tls_common: Option<CrossRefTarget>,
}

/// Conditional assignments retain demand independently of their final value.
#[derive(Default)]
pub enum ProvideActivation<'link> {
    /// Final LinkerDefined state is sufficient without an overriding assignment.
    #[default]
    Resolved,
    /// No PROVIDE was demanded; skip all expression and lookup work.
    Inactive,
    /// Only names whose final definitions obscure their demand need a side table.
    Overrides(Box<FxHashMap<&'link [u8], bool>>),
}

pub struct Resolution<'link> {
    /// LLD parse-time global insertion ranks, independent of reference rewriting.
    pub lld_symbol_ranks: Vec<usize>,
    pub lazy_definitions: Vec<&'link [u8]>,
    /// The lazy definitions that may spell a default version (`name@@V`):
    /// only these can be another name's versioned alias.
    pub lazy_default_versions: Vec<&'link [u8]>,
    /// Key material shared with parse-time metadata and this link's cache.
    pub name_hash_keys: &'link NameHashKeys,
    pub globals: Vec<Global<'link>>,
    /// For each file, maps (symbol index - first_global) to a global index.
    pub file_globals: Vec<&'link mut [GlobalId]>,
    /// Interning table, sharded by deterministic name route: each shard maps
    /// a name to its index in `globals`. Sharding is what lets resolution run
    /// in parallel; `lookup` recomputes the shard from the name.
    pub shards: Vec<Shard>,
    /// Indices of `__start_`/`__stop_` encapsulation globals that resolved
    /// to LinkerDefined, recorded at assignment so gc-sections reads a
    /// short list for roots and collected-marker diagnostics.
    pub start_stop_defined: Vec<GlobalId>,
    /// mold's `--start-stop` markers whose suffix is not their section's
    /// name: `(suffix, output section name)`. Empty without the option.
    pub start_stop_renamed: Vec<(&'link [u8], &'link [u8])>,
    /// `--defsym` aliases of a name the linker makes (`a=__start_foo`),
    /// with that name: each is worth its target's value once laid out.
    pub linker_aliases: Vec<(&'link [u8], &'link [u8])>,
    /// Every `--defsym` alias, sorted. An alias is a symbol of its own, of
    /// size 0 in .symtab and .dynsym, as GNU ld and lld write it.
    pub defsym_aliases: Vec<GlobalId>,
    /// True when at least one regular definition is tentative COMMON. Dynamic
    /// dependency selection uses this to keep its uncommon positional-common
    /// scan completely off ordinary links.
    pub has_common: bool,
    /// Ascending superset of the globals still undefined after resolution,
    /// gathered per shard, so later passes need not scan every global.
    /// Globals appended from `undefined_tail` on are not in the list.
    pub undefined: Vec<GlobalId>,
    pub undefined_tail: usize,
    /// Empty for ordinary one-definition names. Kept out of `Global` so this
    /// correctness state does not enlarge the hot per-symbol record.
    pub positional_history: Vec<PositionalHistory>,
    /// Strong symbol-table references with no regular definition, including
    /// names with no relocation or DSO definition. Dynamic layout's
    /// relocation scan cannot discover those potential imports on its own.
    pub strong_dynamic_references: Vec<GlobalId>,
    /// Script-assigned globals with SHN_ABS symbol-table provenance, ascending.
    /// GNU absolute data words follow it; moving_absolute_assigned preserves
    /// GOT address movement independently of this symbol-table classification.
    pub absolute_assigned: Vec<GlobalId>,
    /// Script values invariant under address movement, independently of SHN_ABS provenance.
    pub fixed_assigned: Vec<GlobalId>,
    /// GNU SHN_ABS expressions whose GOT addresses still move with the image.
    pub moving_absolute_assigned: Vec<GlobalId>,
    /// The type and section of the globals a script assigns outside
    /// SECTIONS (`--defsym x=f+1` among them) where the reference linker
    /// gives them other than a plain script symbol's, ascending by global.
    pub script_symbols: Vec<ScriptSymbol>,
    /// The global each of `bald_dynamic::export_candidate_names` resolves
    /// to, when GC or ICF has already looked them all up; empty
    /// otherwise. The dynamic export scan reuses it.
    pub dso_name_globals: Vec<Option<GlobalId>>,
    pub rejected_symbols: RejectedSymbols,
    /// Actual PROVIDE activation where another assignment obscures the final definition.
    /// Ordinary conditional declarations need no side table or hot Global growth.
    pub active_script_provides: ProvideActivation<'link>,
    /// Late GNU nodes are restored before a full layout rescan, not retained-shape reuse.
    pub inherited_version_nodes: Option<Box<InheritedVersionNodes>>,
    /// Definitions shadowed by script assignments, for their preceding reads and DEFINED tests.
    pub original_script_defs: FxHashMap<GlobalId, Definition>,
    /// LLD retains discarded DSO sizes for SIZE relocations after weak addresses settle to zero.
    pub discarded_dynamic_sizes: FxHashMap<GlobalId, u64>,
    /// LLD archive exclusion localizes symbols without changing their ELF visibility.
    pub excluded_visibility: Option<Box<Vec<(GlobalId, u8)>>>,
    /// What first marked each live section, where the collection kept it.
    pub gc_parents: Option<Box<GcParents>>,
    pub undefined_assigned: Vec<GlobalId>,
    /// Explicit output section identities for exported script assignments. Absent on ordinary links.
    pub script_sections: Option<Box<FxHashMap<GlobalId, u32>>>,
    /// Exact non-object owners for requested NOCROSSREFS checks; absent otherwise.
    pub cross_ref_sections: Option<Box<CrossRefOwners>>,
}

pub struct InheritedVersionNodes {
    pub base_globals: usize,
    pub originals: Vec<NodeOriginal>,
    pub nodes: Vec<GlobalId>,
}
pub struct NodeOriginal {
    pub global: GlobalId,
    pub definition: Definition,
    pub rank: u8,
    pub value: SymbolValue,
    pub script_symbol: Option<ScriptSymbol>,
}

impl<'link> Resolution<'link> {
    pub fn active_provide(&self, name: &[u8]) -> bool {
        match &self.active_script_provides {
            ProvideActivation::Inactive => return false,
            ProvideActivation::Overrides(names) => {
                if let Some(&active) = names.get(name) {
                    return active;
                }
            }
            ProvideActivation::Resolved => {}
        }
        self.lookup(name).is_some_and(|g| matches!(g.def, Definition::LinkerDefined))
    }

    pub fn lookup(&self, name: &[u8]) -> Option<&Global<'link>> {
        lookup_gidx(&self.shards, self.name_hash_keys, name).map(|i| &self.globals[i.index()])
    }

    /// The output section a `__start_`/`__stop_` suffix bounds: the suffix
    /// itself, unless `--start-stop` defined it for another spelling.
    pub fn start_stop_section<'a>(&self, suffix: &'a [u8]) -> &'a [u8]
    where
        'link: 'a,
    {
        start_stop_section_name(&self.start_stop_renamed, suffix)
    }

    /// Index form of `lookup`, for callers that key side tables by gidx.
    pub fn lookup_idx(&self, name: &[u8]) -> Option<GlobalId> {
        lookup_gidx(&self.shards, self.name_hash_keys, name)
    }

    /// `lookup_idx` for a name whose route `h` and keyed identity `c` were
    /// already computed under `name_hash_keys` (as parse-time `GsymMeta` is).
    #[inline]
    pub fn lookup_hashed(&self, h: u64, c: u64, len: usize) -> Option<GlobalId> {
        self.shards[shard_of_hash(h)]
            .find(c, |entry| entry.matches(c, len))
            .map(|entry| GlobalId::from_u32(entry.global_index()))
    }

    /// How the script assignment that defines `global` is typed and placed.
    #[inline]
    pub fn script_symbol(&self, global: GlobalId) -> Option<&ScriptSymbol> {
        if self.script_symbols.is_empty() {
            return None;
        }
        let at = self.script_symbols.binary_search_by_key(&global, |s| s.global);
        at.ok().map(|at| &self.script_symbols[at])
    }

    /// Whether `global` is a `--defsym` alias.
    #[inline]
    pub fn is_defsym_alias(&self, global: GlobalId) -> bool {
        !self.defsym_aliases.is_empty() && self.defsym_aliases.binary_search(&global).is_ok()
    }

    /// The COMMON a chain of `--defsym` aliases starting at `name` ends at.
    pub fn aliased_common(&self, name: &'link [u8]) -> Option<GlobalId> {
        let index = self.aliased_layout_target(name)?;
        matches!(self.globals[index.index()].def, Definition::Common { .. } | Definition::DiscardedCommon { .. })
            .then_some(index)
    }

    /// An alias target whose address is assigned during layout.
    pub fn aliased_layout_target(&self, mut name: &'link [u8]) -> Option<GlobalId> {
        for _ in 0..self.linker_aliases.len() {
            let &(_, target) = self.linker_aliases.iter().find(|(alias, _)| *alias == name)?;
            let index = self.lookup_idx(target)?;
            match self.globals[index.index()].def {
                Definition::Common { .. } | Definition::DiscardedCommon { .. } | Definition::Dynamic { .. } => {
                    return Some(index);
                }
                Definition::LinkerDefined => name = target,
                Definition::Section(_)
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef => return None,
            }
        }
        None
    }
}

/// `Resolution::script_sections`' entry for a symbol the script evaluation made absolute.
pub const SCRIPT_ABSOLUTE: u32 = u32::MAX;

/// A script assignment's symbol type and section (see `Resolution::script_symbols`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptSymbol {
    /// GNU ARM function assignments retain their source instruction state.
    pub thumb: bool,
    pub global: GlobalId,
    pub sym_type: u8,
    pub section: ScriptSection,
    /// GNU ld's `x = f`: the global named, whose ppc64 local entry it keeps.
    pub alias: Option<GlobalId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptSection {
    /// As the script evaluation places it.
    Evaluated,
    /// `SHN_ABS`.
    Absolute,
    /// The output section of this global's definition (ld.lld's
    /// `f + 1`, which is relative to `f`'s section).
    RelativeTo(GlobalId),
}

/// Look up a name's global index in the sharded table (post-resolution, when the shard maps already hold absolute `globals` indices).
pub fn lookup_gidx(shards: &[Shard], keys: &NameHashKeys, name: &[u8]) -> Option<GlobalId> {
    let h = name_hash(name);
    let c = name_confirm(keys, name);
    shards[shard_of_hash(h)]
        .find(c, |entry| entry.matches(c, name.len()))
        .map(|entry| GlobalId::from_u32(entry.global_index()))
}

/// Intern a linker-injected name (--defsym, -u, alias) into the sharded table, appending a placeholder undefined global if it is new. Used only for the handful of command-line-driven names, after the parallel phase.
pub fn intern_extra<'link>(
    shards: &mut [Shard],
    globals: &mut Vec<Global<'link>>,
    keys: &NameHashKeys,
    name: &'link [u8],
) -> GlobalId {
    let h = name_hash(name);
    let c = name_confirm(keys, name);
    let shard = &mut shards[shard_of_hash(h)];
    if let Some(entry) = shard.find(c, |entry| entry.matches(c, name.len())) {
        return GlobalId::from_u32(entry.global_index());
    }
    let g = globals.len() as u32;
    globals.push(Global::undefined(name));
    shard.insert_unique(c, ShardEntry::new(c, name.len() as u32, g), |entry| entry.table_hash());
    GlobalId::from_u32(g)
}

/// Make `name`, which no global has, another spelling of `target`: `lookup` then answers it with `target`. For `foo@@V`, which defines `foo` for a shared library's reference that no object shares.
pub fn intern_alias(shards: &mut [Shard], keys: &NameHashKeys, name: &[u8], target: GlobalId) {
    let c = name_confirm(keys, name);
    let shard = &mut shards[shard_of_hash(name_hash(name))];
    if shard.find(c, |entry| entry.matches(c, name.len())).is_none() {
        let entry = ShardEntry::new(c, name.len() as u32, target.index() as u32);
        shard.insert_unique(c, entry, |entry| entry.table_hash());
    }
}

/// `__start_SECNAME` / `__stop_SECNAME` encapsulation symbols: if SECNAME is a valid C identifier, the linker defines them as the bounds of the output
/// section of that name. Returns the section name.
pub fn start_stop_target(name: &[u8]) -> Option<&[u8]> {
    let sec = name.strip_prefix(b"__start_").or_else(|| name.strip_prefix(b"__stop_"))?;
    c_identifier(sec)
}

/// `__phys_start_SECNAME` / `__phys_stop_SECNAME`: under
/// `--physical-image-base`, the bounds of that section's load image.
pub fn phys_start_stop_target(name: &[u8]) -> Option<&[u8]> {
    let sec = name.strip_prefix(b"__phys_start_").or_else(|| name.strip_prefix(b"__phys_stop_"))?;
    c_identifier(sec)
}

fn c_identifier(sec: &[u8]) -> Option<&[u8]> {
    let mut bytes = sec.iter();
    let first = bytes.next()?;
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return None;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || *b == b'_').then_some(sec)
}

/// The part of a `__start_`/`__stop_` name after the prefix, whatever it is.
pub fn start_stop_suffix(name: &[u8]) -> Option<&[u8]> {
    name.strip_prefix(b"__start_").or_else(|| name.strip_prefix(b"__stop_")).filter(|suffix| !suffix.is_empty())
}

/// Does mold's `--start-stop` spell `section` as `suffix`? It drops one
/// leading dot and writes every byte that is not ASCII alphanumeric as `_`.
pub fn start_stop_spells(section: &[u8], suffix: &[u8]) -> bool {
    let section = section.strip_prefix(b".").unwrap_or(section);
    section.len() == suffix.len()
        && section
            .iter()
            .zip(suffix)
            .all(|(&byte, &spelled)| spelled == if byte.is_ascii_alphanumeric() { byte } else { b'_' })
}

/// Is `name` the IRELATIVE table's bound in the spelling of the other
/// record form? GNU ld and lld define `__rela_iplt_*` where the records
/// are RELA and `__rel_iplt_*` where they are REL, and leave the other
/// undefined, so a weak reference to it reads 0.
pub fn is_other_iplt_bound(name: &[u8], rela: bool) -> bool {
    if rela {
        matches!(name, b"__rel_iplt_start" | b"__rel_iplt_end")
    } else {
        matches!(name, b"__rela_iplt_start" | b"__rela_iplt_end")
    }
}

/// The default-visibility names the linker defines at the image's standard
/// bounds when anything names them, a shared library's definition
/// included (LLD's `addReservedSymbols`; GNU ld's default script). An
/// executable defines its own and exports it, as both linkers do.
pub const STANDARD_LINKER_SYMBOLS: [&[u8]; 8] =
    [b"__bss_start", b"end", b"_end", b"etext", b"_etext", b"__etext", b"edata", b"_edata"];

/// Exact wrap mappings with a conservative name-length rejection filter.
pub struct WrapRenames<'link> {
    names: FxHashMap<&'link [u8], &'link [u8]>,
    lengths: u64,
    max_len: usize,
}

impl<'link> WrapRenames<'link> {
    /// The renames `names` maps, with the length summary lookups filter by.
    pub fn new(names: FxHashMap<&'link [u8], &'link [u8]>) -> Self {
        let (lengths, max_len) = names
            .keys()
            .fold((0u64, 0usize), |(bits, max), name| (bits | (1 << (name.len() % 64)), max.max(name.len())));
        Self { names, lengths, max_len }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&&'link [u8], &&'link [u8])> {
        self.names.iter()
    }

    #[inline]
    pub fn get(&self, name: &[u8]) -> Option<&&'link [u8]> {
        if name.len() > self.max_len || self.lengths & (1 << (name.len() % 64)) == 0 {
            return None;
        }
        self.names.get(name)
    }

    pub fn remove(&mut self, name: &[u8]) {
        // Stale length bits only admit extra exact lookups.
        self.names.remove(name);
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// ld.lld's --wrap also sends a file's references through its own defined
/// `foo` to `__wrap_foo` (GNU ld renames only undefined references, as
/// phase 1 did), while `__real_foo` still names `foo`. Only a wrapper that
/// something defines takes them over.
pub fn redirect_wrapped_definitions(
    files: &[bald_input_types::FileRef<'_>],
    resolution: &mut Resolution<'_>,
    wrap: &[String],
) {
    use rayon::prelude::{IntoParallelRefMutIterator, ParallelIterator};
    let renames: FxHashMap<GlobalId, GlobalId> = (wrap.iter())
        .filter_map(|name| {
            let real = resolution.lookup_idx(name.as_bytes())?;
            let wrapper = resolution.lookup_idx(format!("__wrap_{name}").as_bytes())?;
            (real != wrapper).then_some((real, wrapper))
        })
        .collect();
    if renames.is_empty() {
        return;
    }
    let mut slots: Vec<_> = (files.iter())
        .zip(resolution.file_globals.iter_mut())
        .map(|(file, slots)| (&file.symbols[file.first_global.min(file.symbols.len())..], &mut **slots))
        .collect();
    slots.par_iter_mut().for_each(|(symbols, slots)| {
        for (symbol, slot) in symbols.iter().zip(slots.iter_mut()) {
            if !symbol.is_undef()
                && let Some(&wrapper) = renames.get(slot)
            {
                *slot = wrapper;
            }
        }
    });
}

/// One global-symbol occurrence from phase 1: symbol index, final (post
/// --wrap) name length, and keyed identity. Its deterministic route is already
/// represented by which shard slice owns the entry, so it is not stored.
#[derive(Clone, Copy)]
pub struct Occ {
    pub sym: u32,
    /// Name byte length; the slice itself is rebuilt from the symbol's
    /// strtab offset in phase 2 (16-byte entries instead of 40 — these
    /// tables are fresh arena pages, and pages are faults).
    name_len: OccNameLength,
    /// Keyed identity for an original name, or the direct side-table index
    /// for a wrapped name. The private discriminant above controls access.
    identity_or_wrapped: u64,
}

/// Compact name state for one resolution occurrence.
///
/// Input parsing rejects string tables large enough to produce `u32::MAX`,
/// so that otherwise-unreachable value denotes a --wrap side-table name.
/// Keeping the encoding private prevents it from escaping as a section or
/// symbol index, and preserves the benchmarked 16-byte occurrence record.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct OccNameLength(u32);

impl OccNameLength {
    const WRAPPED: Self = Self(u32::MAX);

    #[inline(always)]
    const fn original(length: u32) -> Self {
        debug_assert!(length != u32::MAX);
        Self(length)
    }

    #[inline(always)]
    const fn original_len(self) -> Option<usize> {
        if self.0 == Self::WRAPPED.0 { None } else { Some(self.0 as usize) }
    }
}

#[derive(Clone, Copy)]
pub enum OccName {
    Original { len: usize, confirm: u64 },
    Wrapped { index: usize },
}

impl Occ {
    #[inline(always)]
    pub const fn original(sym: u32, name_len: u32, confirm: u64) -> Self {
        Self { sym, name_len: OccNameLength::original(name_len), identity_or_wrapped: confirm }
    }

    #[inline]
    pub const fn wrapped(sym: u32, index: u32) -> Self {
        Self { sym, name_len: OccNameLength::WRAPPED, identity_or_wrapped: index as u64 }
    }

    #[inline]
    pub fn name(self) -> OccName {
        match self.name_len.original_len() {
            Some(len) => OccName::Original { len, confirm: self.identity_or_wrapped },
            None => OccName::Wrapped { index: self.identity_or_wrapped as usize },
        }
    }
}

const _: [(); 16] = [(); std::mem::size_of::<Occ>()];

pub type FileOccurrences<'link> = (&'link [Occ], &'link [u32; NSHARDS + 1]);

/// The exceptional phase-1 metadata for a symbol renamed by `--wrap`.
///
/// Ordinary occurrences rebuild their name from the input string table and
/// use its parse-time identity. Wrapped names live in retained storage, so
/// they carry the replacement slice and its recomputed routing keys here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WrappedOccurrence<'link> {
    pub sym: u32,
    pub name: &'link [u8],
    pub hash: u64,
    pub confirm: u64,
}

const _: [(); size_of::<WrappedOccurrence<'static>>()] = [(); size_of::<(u32, &'static [u8], u64, u64)>()];

/// What first marked each section a garbage collection kept: a chain of
/// them from a section ends at a root, and is one reason it is live.
pub struct GcParents {
    /// Each file's first section's index in `words`, and their count.
    pub base: Vec<u32>,
    /// `UNKNOWN`, `ROOT`, `SECTION` plus a section's index in `words`, or
    /// `FILE` with the index of a file that keeps the section by itself.
    pub words: Vec<u32>,
}
impl GcParents {
    pub const UNKNOWN: u32 = 0;
    pub const ROOT: u32 = 1;
    pub const SECTION: u32 = 2;
    pub const FILE: u32 = 1 << 31;
}

/// Canonical section identity shared by resolution and final bound metadata.
#[inline]
pub fn start_stop_section_name<'a>(renamed: &[(&'a [u8], &'a [u8])], suffix: &'a [u8]) -> &'a [u8] {
    renamed.iter().find(|(spelled, _)| *spelled == suffix).map_or(suffix, |(_, section)| section)
}

#[cfg(test)]
mod tests {
    use super::{Occ, OccName};

    #[test]
    fn occurrence_name_state_round_trips_without_growing_the_record() {
        let occurrence = Occ::original(3, 17, 23);
        assert!(matches!(occurrence.name(), OccName::Original { len: 17, confirm: 23 }));
        assert!(matches!(Occ::wrapped(3, 7).name(), OccName::Wrapped { index: 7 }));
    }
}
