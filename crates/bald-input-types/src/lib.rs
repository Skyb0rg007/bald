use anyhow::{Context, Result, bail};
use bald_elf_abi::{Shdr, Sym};
use bald_elf_types::{Arch, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_NOBITS, SHT_NULL};
use bald_error::implementation::{anyhow_context_message as context_error, integer_context as integer};
use bald_input_name::{NameHashKeys, c_str, c_str_hash2};
use bald_input_relocations::lazy::{LazyRelocations, ScratchRelocations};
use bald_input_storage::LinkStorage;
use bald_reloc_records::Relocations;
use bald_section_class::SectionClass;
// Keep these foundational IDs defined at their call site. Nearly every ELF
// hot path inlines their accessors, and an exported macro gives those methods
// definition-site spans in another crate, perturbing PGO identity across the
// linker despite identical IR. The API matches `bald-id`; the local macro's
// only specialization is the bytemuck contract used by cached ELF records.
macro_rules! index_type {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, bytemuck::Pod, bytemuck::Zeroable)]
        pub struct $name(u32);
        impl $name {
            #[inline]
            pub const fn from_u32(value: u32) -> Self {
                Self(value)
            }
            #[inline]
            pub fn try_from_usize(value: usize) -> Option<Self> {
                Some(Self(u32::try_from(value).ok()?))
            }
            #[inline(always)]
            pub const fn from_usize_unchecked(value: usize) -> Self {
                debug_assert!(value <= u32::MAX as usize);
                Self(value as u32)
            }

            #[inline]
            pub const fn get(self) -> u32 {
                self.0
            }

            #[inline]
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<$name>()];
    };
}

index_type!(FileId, "Index of a regular input file within one link.");
index_type!(DsoId, "Index of a shared-object input within one link.");
index_type!(SectionId, "Index of a section within one input file.");
index_type!(ComdatGroupId, "Index of a decoded COMDAT group within one input file.");
index_type!(SymbolId, "Index of a symbol within one input file.");
index_type!(RelocationId, "Index of a relocation within one input section.");
index_type!(GlobalId, "Index of a symbol in the resolved global table.");
index_type!(SymbolTableId, "Index of an entry in the output ELF .symtab.");
index_type!(DynamicSymbolId, "Index of a symbol in the output dynamic-symbol table.");

/// A symbol's complete 64-bit link-time value. Per-symbol flags carry undefined state.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, bytemuck::Zeroable)]
pub struct SymbolValue(u64);
impl SymbolValue {
    pub const ZERO: Self = Self(0);
    #[inline]
    pub const fn resolved(value: u64) -> Self {
        Self(value)
    }
    #[inline]
    pub const fn get(self, flags: u8) -> Option<u64> {
        if flags & symbol_flags::DEFERRED != 0 { None } else { Some(self.0) }
    }
    #[inline]
    pub const fn resolved_value(self) -> u64 {
        self.0
    }
}

const _: [(); 8] = [(); std::mem::size_of::<SymbolValue>()];

/// A symbol in one regular input file.
///
/// The two typed words cannot be accidentally exchanged or confused with a
/// section coordinate, while retaining the representation of `(u32, u32)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputSymbolId {
    pub file: FileId,
    pub sym: SymbolId,
}

impl InputSymbolId {
    #[inline]
    pub const fn new(file: FileId, sym: SymbolId) -> Self {
        Self { file, sym }
    }

    #[inline]
    pub const fn from_usize_unchecked(file: usize, sym: usize) -> Self {
        Self::new(FileId::from_usize_unchecked(file), SymbolId::from_usize_unchecked(sym))
    }
}

const _: [(); std::mem::size_of::<(u32, u32)>()] = [(); std::mem::size_of::<InputSymbolId>()];

/// A section in one regular input file.
///
/// Keeping the file and section indices in one type prevents the ubiquitous
/// `(u32, u32)` pairs from being confused with symbol pairs, offset ranges,
/// and output-section coordinates. The representation is the same two words
/// those pairs used, and its accessors inline to the same integer operations.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputSectionId {
    file: FileId,
    section: SectionId,
}

impl InputSectionId {
    #[inline]
    pub const fn new(file: FileId, section: SectionId) -> Self {
        Self { file, section }
    }

    #[inline]
    pub const fn from_u32(file: u32, section: u32) -> Self {
        Self::new(FileId::from_u32(file), SectionId::from_u32(section))
    }

    #[inline]
    pub const fn from_usize_unchecked(file: usize, section: usize) -> Self {
        Self::new(FileId::from_usize_unchecked(file), SectionId::from_usize_unchecked(section))
    }

    #[inline]
    pub const fn file(self) -> FileId {
        self.file
    }

    #[inline]
    pub const fn section(self) -> SectionId {
        self.section
    }
}

const _: [(); std::mem::size_of::<(u32, u32)>()] = [(); std::mem::size_of::<InputSectionId>()];

/// A validated ELF `SHT_GROUP` record.
///
/// The flags remain an ELF bitfield; member words become section identities
/// as soon as their bounds have been checked against the owning object.
#[derive(Clone, Copy)]
pub struct GroupContent<'link> {
    pub flags: u32,
    pub members: &'link [SectionId],
}

/// A relocation within one input file. The outer per-file table carries the
/// file identity, keeping this hot scan result at two words.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionRelocationId {
    section: SectionId,
    relocation: RelocationId,
}

impl SectionRelocationId {
    #[inline]
    const fn new(section: SectionId, relocation: RelocationId) -> Self {
        Self { section, relocation }
    }

    #[inline]
    pub const fn from_usize_unchecked(section: usize, relocation: usize) -> Self {
        Self::new(SectionId::from_usize_unchecked(section), RelocationId::from_usize_unchecked(relocation))
    }

    #[inline]
    pub const fn section(self) -> SectionId {
        self.section
    }

    #[inline]
    pub const fn relocation(self) -> RelocationId {
        self.relocation
    }
}

const _: [(); std::mem::size_of::<(u32, u32)>()] = [(); std::mem::size_of::<SectionRelocationId>()];

/// One identical-code-fold decision: `removed` is discarded and all of its
/// references are redirected to `representative`.
///
/// A named record makes the direction impossible to reverse accidentally at
/// the layout boundary; it is still four words.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionFold {
    removed: InputSectionId,
    representative: InputSectionId,
}

impl SectionFold {
    #[inline]
    pub const fn new(removed: InputSectionId, representative: InputSectionId) -> Self {
        Self { removed, representative }
    }

    #[inline]
    pub const fn removed(self) -> InputSectionId {
        self.removed
    }

    #[inline]
    pub const fn representative(self) -> InputSectionId {
        self.representative
    }
}

const _: [(); std::mem::size_of::<((u32, u32), (u32, u32))>()] = [(); std::mem::size_of::<SectionFold>()];

// RISC-V ELF header flags. RVC and TSO describe capabilities and merge by
// union; the remaining public ABI fields must agree across every input.
const EF_RISCV_RVC: u32 = 0x0001;
const EF_RISCV_FLOAT_ABI: u32 = 0x0006;
const EF_RISCV_RVE: u32 = 0x0008;
const EF_RISCV_TSO: u32 = 0x0010;
const EF_RISCV_RV64ILP32: u32 = 0x0020;

/// Merge RISC-V processor flags according to the ELF psABI. Capability bits
/// accumulate, while fields that select an incompatible calling convention
/// must match. Unknown bits are deliberately treated as ABI selectors: until
/// their merge rule is known, accepting a disagreement would be unsafe.
pub fn merge_riscv_eflags(arch: Arch, flags: impl IntoIterator<Item = u32>) -> Result<u32> {
    // Bits no ABI defines are the first input's, as in GNU ld and lld.
    let union_mask = EF_RISCV_RVC | EF_RISCV_TSO;
    let mut flags = flags.into_iter().peekable();
    // RV64ILP32 names 64-bit code with 32-bit pointers; on an ELFCLASS32
    // object it describes a machine the file is not for.
    if matches!(arch, Arch::Riscv32 | Arch::Riscv32Be)
        && flags.peek().is_some_and(|first| first & EF_RISCV_RV64ILP32 != 0)
    {
        bail!("RV32 input claims the RV64ILP32 ABI");
    }
    let Some(first) = flags.next() else {
        return Ok(0);
    };
    let mut merged = first;
    for next in flags {
        if (first ^ next) & EF_RISCV_FLOAT_ABI != 0 {
            bail!("incompatible RISC-V floating-point ABIs in input files");
        }
        if (first ^ next) & EF_RISCV_RVE != 0 {
            bail!("cannot link RISC-V base and embedded ABIs together");
        }
        if (first ^ next) & EF_RISCV_RV64ILP32 != 0 {
            bail!("cannot link RISC-V LP64 and RV64ILP32 ABIs together");
        }
        merged |= next & union_mask;
    }
    Ok(merged)
}

/// The --incremental slot rule (see bald-layout-bin::incremental_slot,
/// which delegates here). Lives in this lowest-layer crate because the
/// cache's size-drift patcher must recompute the exact same quantized
/// slot: a patch is sound only while slot(new) == slot(old).
pub fn incremental_slot_of(size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    // 1-1.5-2 ladder (64, 96, 128, 192, 256, 384, ...): the smallest rung
    // that fits the section plus 50% + 48 bytes of headroom. The ladder —
    // rather than plain rounding — keeps the growth tolerance PROPORTIONAL
    // at every size (~22-33%): a fixed alignment quantum left a 20-byte
    // function 3 bytes of drift room and a 10 KB function 40, both useless.
    let need = size + size / 2 + 48;
    let mut v = 64u64;
    loop {
        if v >= need {
            return v;
        }
        let v2 = v + v / 2;
        if v2 >= need {
            return v2;
        }
        v *= 2;
    }
}

/// The code, and the quarter more kept past it, an arm64 `--incremental`
/// image may lay out and still reach its stubs with a branch (128 MiB).
pub const INCREMENTAL_ARM64_CODE: u64 = 120 << 20;

/// The room levels code slots take, roomiest first.
pub const INCREMENTAL_CODE_LEVELS: u8 = 4;

/// How a Mach-O `--incremental` layout slots atoms: the thousandths its
/// DWARF frames grow by, and its code's room level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IncrementalSlack {
    pub frames: u64,
    pub code: u8,
}

/// A code slot at room `level`: 0 is `incremental_slot_of`'s ladder, and
/// each later level keeps less headroom (a quarter and 12 bytes, an eighth
/// and 3, a sixteenth), on 16 bytes, for images the ladder would not fit.
pub fn incremental_code_slot(size: u64, level: u8) -> u64 {
    match level {
        _ if size == 0 => 0,
        0 => incremental_slot_of(size),
        _ => (size + (size >> (level + 1)) + (48 >> (2 * level))).next_multiple_of(16),
    }
}

/// The roomiest level at which code of `sizes`, with the quarter more a
/// layout keeps past it, stays within a branch's reach on arm64 (other
/// targets reach further than any image's size limit); else the tightest.
/// `BALD_TEST_INCREMENTAL_CODE_LEVEL` picks one, for tests of small images.
pub fn incremental_code_level(sizes: &[u64], arm64: bool) -> u8 {
    let forced = std::env::var("BALD_TEST_INCREMENTAL_CODE_LEVEL").ok().and_then(|level| level.parse::<u8>().ok());
    if let Some(level) = forced {
        return level.min(INCREMENTAL_CODE_LEVELS - 1);
    }
    let budget = if arm64 { INCREMENTAL_ARM64_CODE } else { u64::MAX };
    let fits = |level| {
        let slots: u64 = sizes.iter().map(|&size| incremental_code_slot(size, level)).sum();
        slots.saturating_add(slots / 4) <= budget
    };
    (0..INCREMENTAL_CODE_LEVELS - 1).find(|&level| fits(level)).unwrap_or(INCREMENTAL_CODE_LEVELS - 1)
}

/// Per-global parse product: name length + deterministic routing sample +
/// keyed identity hash. `#[repr(C)]` + Pod so the warm-relink cache can
/// serialize the table as raw bytes and serve it back zero-copy from its mmap.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct GsymMeta {
    pub len: u32,
    /// `GsymMeta::*` facts shared by native inputs and archive summaries.
    pub flags: u32,
    pub h: u64,
    pub c: u64,
}
impl GsymMeta {
    /// The name spells a default version, `foo@@V`.
    pub const DEFAULT_VERSION: u32 = 1;
    /// Replacing a definition without an input section requires a full link.
    pub const REPLACE_FULL_LINK: u32 = 256;
    #[inline]
    pub fn replace_flags(section: u32, info: u8, other: u8) -> u32 {
        if section >= 0xff00 {
            Self::REPLACE_FULL_LINK
        } else if section == 0 {
            u32::from(other & 3) << 9 | u32::from(info >> 4 == 2) << 19
        } else {
            u32::from(other & 3) << 17 | u32::from(info >> 4 == 2) << 19 | 1 << 20
        }
    }
    pub const DEFINITION_VISIBILITY: u32 = 3 << 17;
    /// Visibility: bits 9-10 of a reference, 17-18 of a definition (19: weak binding, 20: definition).
    pub const REFERENCE_VISIBILITY: u32 = 3 << 9;
    /// A hidden, internal or protected global declaration or definition.
    pub const LOCAL_REFERENCE: u32 = 2;
    /// Group selection, rather than weak precedence, chooses this definition.
    pub const GROUPED_DEFINITION: u32 = 4;
    /// A function or processor-specific definition cannot upgrade COMMON.
    pub const NON_DATA_DEFINITION: u32 = 8;
    /// Addressless SPARC reservation; not an archive extraction demand.
    pub const REGISTER_REFERENCE: u32 = 16;
    /// GNU's GCC-plugin archive check accepts any claimed IR definition
    /// when deciding whether a member can replace a COMMON.
    pub const PLUGIN_IR_DEFINITION: u32 = 64;
    /// Pre-codegen references follow GNU scan order, before lenient native fallback.
    pub const PLUGIN_IR_SOURCE: u32 = 1 << 11;
    pub const JUST_SYMBOLS_SECTION: u32 = 32;
    /// First archive-summary row certifies an ordinary, all-strong native member.
    /// Optimization only; consumers must not interpret it as a symbol property.
    pub const PLAIN_NATIVE_MEMBER: u32 = 128;
    /// First summary row also contains native definitions/references beside plugin IR.
    pub const NATIVE_PLUGIN_SUMMARY: u32 = 1 << 12;
    /// First global row marks a materialized native payload's original scan boundary.
    pub const NATIVE_PLUGIN_OBJECT: u32 = 1 << 13;
    /// First IR summary row: COMMON may require a modeled pre-codegen rescan.
    pub const PLUGIN_HAS_COMMON: u32 = 1 << 14;
    /// First archive-summary row: a member name holds `@`, so definitions may be versioned.
    pub const MEMBER_NAMES_HOLD_AT: u32 = 1 << 16;
}
/// Shared width of the name-route partitions used by resolution and COMDAT.
pub const NAME_SHARDS: usize = 16;
pub static COMDAT_OFFSETS_ZERO: [u32; NAME_SHARDS + 1] = [0; NAME_SHARDS + 1];

/// Parse-time section group, shared by COMDAT selection and group liveness.
#[derive(Clone, Copy, Default)]
pub struct ComdatGroup<'link> {
    pub confirm: u64,
    pub members: &'link [SectionId],
    pub sig_len: u32,
    pub shard: u8,
    pub comdat: bool,
}

impl ComdatGroup<'_> {
    #[inline]
    pub const fn shard_index(self) -> usize {
        self.shard as usize
    }
}

const _: [(); 32] = [(); std::mem::size_of::<ComdatGroup<'static>>()];

/// A `comdat_bytes` entry its consumer must recompute from the headers.
pub const COMDAT_BYTES_UNKNOWN: u32 = u32::MAX;

/// Cached section-name length: zero leaves the name to the cold bounded
/// scanner, and a known length is stored as `length + 1`, so the table stays
/// four bytes per section without borrowing a valid length as a marker.
#[repr(transparent)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct SectionNameLength(u32);

impl SectionNameLength {
    pub const LAZY: Self = Self(0);

    /// Constructs a length derived from a string table whose total size was
    /// accepted by the compact-name phase-entry check.
    #[inline(always)]
    pub fn from_validated_length(length: usize) -> Self {
        debug_assert!(length < u32::MAX as usize);
        Self(length as u32 + 1)
    }

    #[inline]
    pub const fn get(self) -> Option<usize> {
        if self.0 == 0 { None } else { Some((self.0 - 1) as usize) }
    }
}

const _: [(); 4] = [(); std::mem::size_of::<SectionNameLength>()];

/// Global-symbol facts needed by the extraction fixpoint, produced by a
/// cheap unaligned scan without fully parsing (or realigning) the member.
#[derive(Clone, Copy)]
pub enum LazySym<'link> {
    StrongUndef(&'link [u8]),
    /// Weak undefineds do not drive extraction, but retaining their row keeps
    /// the summary exactly parallel to the full global-symbol table. The
    /// extraction prehash can then be reused verbatim by full parsing.
    WeakUndef(&'link [u8]),
    /// Non-common definition (weak or strong).
    Def(&'link [u8]),
    /// Real (non-weak, non-common) definition — upgrades commons.
    StrongDef(&'link [u8]),
    Common(&'link [u8]),
}

impl<'link> LazySym<'link> {
    /// The symbol's name, whatever its kind.
    #[inline]
    pub const fn name(&self) -> &'link [u8] {
        match *self {
            Self::StrongUndef(name)
            | Self::WeakUndef(name)
            | Self::Def(name)
            | Self::StrongDef(name)
            | Self::Common(name) => name,
        }
    }
}

/// A parsed object, shared by reference for the rest of the link. Objects
/// live in the arena where they were parsed; the dense per-file tables all
/// hold these two-word borrows, so nothing ever moves a parsed object again.
pub type FileRef<'link> = &'link ObjectFile<'link>;

/// Stable identity of one pending warm-relink cache record.
///
/// The cache assigns this once while parsing a directly named object. Later
/// phases carry the identity instead of re-hashing the object's path under a
/// mutex. `Option<CacheRecordId>` remains four bytes through the non-zero
/// representation, so adding it to [`ObjectFile`] does not turn a cold cache
/// capability into a pointer-sized tax on every parsed input.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CacheRecordId(std::num::NonZeroU32);

impl CacheRecordId {
    #[inline]
    pub fn from_index(index: usize) -> Option<Self> {
        let encoded = u32::try_from(index).ok()?.checked_add(1)?;
        Some(Self(std::num::NonZeroU32::new(encoded)?))
    }

    #[inline]
    pub fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<CacheRecordId>>()];

/// A parsed relocatable object file. All slices point into link-owned storage.
#[derive(Clone)]
pub struct ObjectFile<'link> {
    /// Display name (path, or "archive(member)"). Borrowed for the process
    /// lifetime — command-line paths borrow process-lifetime argv and archive
    /// member names use link-owned storage — so no per-file String.
    pub name: &'link str,
    /// Direct identity of this object's pending cache record. Selected ELF
    /// archive members receive a record after extraction finishes.
    pub cache_record: Option<CacheRecordId>,
    pub data: &'link [u8],
    /// Target machine of this object (EM_X86_64 / EM_AARCH64 / EM_RISCV).
    pub e_machine: u16,
    /// The object arrived as ELFCLASS32 (and was widened): with `e_machine`,
    /// what tells riscv32 from riscv64.
    pub elf32: bool,
    /// The object arrived big-endian (and its tables were byte-swapped):
    /// its section contents are in that order.
    pub big_endian: bool,
    /// Processor-specific ELF header flags (riscv64: float-ABI + RVC bits).
    pub e_flags: u32,
    /// Archive source identity independent of display-name punctuation.
    pub origin: bald_input_origin::Origin,
    /// GNU ABI and warning facts packed into one byte.
    pub name_flags: bald_section_class::features::NameFlags,
    /// Parse-time summary of legacy COMDAT, split-stack, exclusion,
    /// call-graph-profile and GNU stack markers; final-link checks skip
    /// objects without the relevant sections without a second header walk.
    pub section_features: bald_section_class::features::SectionFeatures,
    /// Internally allocated COMMON storage: owning input index plus one.
    pub common_storage: Option<std::num::NonZeroU32>,
    /// Whether this object carries `SHT_LLVM_DEPENDENT_LIBRARIES` — a list
    /// of libraries it asks the link to add. bald does not add them, and
    /// says so; finding out costs one more section type in the header walk.
    pub has_deplibs: bool,
    /// The first section of type 0x70000003, which on AArch64 holds the
    /// build attributes GCC 16 records branch protection in; found in the
    /// same header walk, so the property merge need not repeat it.
    pub attributes_section: Option<std::num::NonZeroU32>,
    pub sections: &'link [Shdr],
    pub shstrtab: &'link [u8],
    pub symbols: &'link [Sym],
    pub strtab: &'link [u8],
    /// SHT_SYMTAB_SHNDX extended section indices, parallel to `symbols`
    /// (empty in the overwhelmingly common sub-64k-section case). Consult
    /// through `sym_shndx`, never directly.
    pub shndx_ext: &'link [u32],
    /// Index of the first global symbol in `symbols` (sh_info of .symtab).
    pub first_global: usize,
    /// For each section index, the relocations targeting it (empty if none).
    /// Precomputed at parse so the hot relocation path is a plain index, and
    /// so a 2-aligned member's rela tables are aligned once rather than
    /// re-cast on every access. Arena-backed: one table per file, never freed.
    pub relas: bald_input_relocations::RelaTables<'link>,
    /// Non-allocated sections' CREL tables, decoded on first use (sorted by
    /// target section; their `relas` slots are empty).
    pub lazy_relas: &'link [LazyRelocations<'link>],
    /// Storage that receives lazily decoded relocation tables.
    pub storage: &'link LinkStorage,
    /// Relocations in allocated or ungrouped-note graph sources. Counted while
    /// the parser installs the per-section relocation slices, so GC can size
    /// its edge builder without walking every section a second time.
    pub alloc_rela_count: usize,
    /// COMDAT groups decoded at parse. COMDAT dedup consumes this instead of
    /// re-reading scattered group sections and re-hashing long mangled
    /// signatures on resolve's critical path; validation (signature index
    /// bounds, group alignment) happens here, identically.
    pub comdat_groups: &'link [ComdatGroup<'link>],
    /// Stable group indices partitioned by `ComdatGroup::shard`, plus shard
    /// boundaries. Built while the decoded descriptors are cache-hot so
    /// resolution does not need a separate two-pass permutation phase.
    pub comdat_order: &'link [ComdatGroupId],
    pub comdat_offsets: &'link [u32; NAME_SHARDS + 1],
    /// Per `comdat_groups` entry, the copied bytes (`sec_class` copied
    /// sections' `sh_size`) of its members, summed while parse had the
    /// headers in cache. `COMDAT_BYTES_UNKNOWN` throughout a file whose
    /// groups share a member or whose sums overflow; empty without groups.
    pub comdat_bytes: &'link [u32],
    /// (name length, deterministic route, keyed hash) per global symbol
    /// (`symbols[first_global..]`), computed once at parse: extraction
    /// seeding, resolution, and COMDAT dedup each need every global's name
    /// and hash. Hashing here also touches the strtab while its pages are
    /// first faulted for parsing. See `sym_name_hashed2_at`.
    pub gsym_meta: &'link [GsymMeta],
    /// Section name length per section index, scanned once at parse:
    /// function-sections links carry hundreds of thousands of long
    /// `.text._Z...` names that classification, gc precompute, and binning
    /// would otherwise each re-scan. `section_name` rebuilds the slice from
    /// `shstrtab + sh_name` and this length; lengths rather than fat pointers
    /// keep the table at 4 bytes per section.
    pub sec_name_lens: &'link [SectionNameLength],
    /// Per-section `SectionClass`, parallel to `sections`.
    pub sec_class: &'link [SectionClass],
    /// Total size of the `SectionClass::copied` sections.
    pub copied_bytes: u64,
    /// Each section's `sh_size`, recorded where parsing walked the headers.
    pub section_sizes: bald_input_facts::section_sizes::SectionSizes<'link>,
    /// The `SHF_MERGE` part of `copied_bytes`, which deduplication shrinks.
    pub merge_bytes: u64,
    /// Some name in the string table may carry a symbol version (`@`); a
    /// conservative superset of the globals, from one scan of the table.
    pub versioned_globals: bool,
    /// IFUNC presence and offsets that may escape a small image's GOT reach.
    pub symbol_features: bald_input_facts::symbol_features::SymbolFeatures,
    /// Some named symbol is defined in an allocated SHF_MERGE section.
    pub has_merge_symbol: bool,
    /// Some section has SHF_LINK_ORDER, including non-allocated metadata.
    pub may_have_link_order: bool,
    /// Some allocated section has an OS- or processor-unknown type
    /// (`sh_type >= 0x8000_0000`), which LLD rejects even when discarded.
    /// Without one, checks may skip discarded headers unread.
    pub unknown_alloc_type: bool,
    /// The SHF_LINK_ORDER sections, in index order: link-order passes visit
    /// only these instead of every (cold) header.
    pub link_order_sections: &'link [u32],
    /// Per global symbol, a defined one's version-script class code from
    /// the storage's name classifier (0 unknown); empty without one.
    pub version_codes: &'link [u32],
    /// Per section, its placement hint from the storage's section hinter
    /// (`bald_section_hints`, 0 none); empty without one.
    pub place_hints: &'link [u32],
    /// Decompressed contents of SHF_COMPRESSED (and legacy .zdebug_*)
    /// sections: shndx → (bytes, alignment). Everything downstream sees the
    /// uncompressed view — relocation offsets refer to it.
    /// Arena-boxed and optional: almost no object has compressed sections,
    /// so the common case costs one pointer and one `None` test.
    pub decompressed: Option<&'link rustc_hash::FxHashMap<u32, (&'link [u8], u64)>>,
}

#[inline]
fn name_at(strtab: &[u8], offset: u32) -> &[u8] {
    strtab.get(offset as usize..).unwrap_or(&[])
}

pub fn aligned_slice<'link, T: bytemuck::Pod>(
    storage: &'link LinkStorage,
    data: &'link [u8],
    offset: u64,
    count: usize,
    what: &str,
) -> Result<&'link [T]> {
    let offset = usize::try_from(offset).map_err(|e| integer(e, "file offset is too large"))?;
    let Some(end) = bald_binary_read::array_end(data, offset, count, std::mem::size_of::<T>()) else {
        bail!(
            "{what} out of bounds (offset {offset}, count {count}, entry size {}, file size {})",
            std::mem::size_of::<T>(),
            data.len()
        );
    };
    let bytes = &data[offset..end];
    match bytemuck::try_cast_slice(bytes) {
        Ok(s) => Ok(s),
        // Misaligned: copy this range into an aligned buffer and cast that.
        Err(_) => Ok(bytemuck::cast_slice(storage.with_arena(|arena| arena.aligned_copy(bytes)))),
    }
}

impl<'link> ObjectFile<'link> {
    /// Effective section index of symbol `i`: st_shndx, or its
    /// SHT_SYMTAB_SHNDX entry when st_shndx is SHN_XINDEX (>64k-section
    /// objects). Parse bounds-checked every XINDEX entry against the
    /// section count, so for defined symbols the result always indexes
    /// `sections`/placements. Reserved indices (ABS/COMMON/UNDEF) pass
    /// through unchanged, widened to u32.
    #[inline]
    pub fn sym_shndx(&self, i: usize) -> u32 {
        let raw = self.symbols[i].st_shndx;
        if raw == SHN_XINDEX { self.shndx_ext[i] } else { raw as u32 }
    }

    /// The section symbol `i` is defined in, or None when it has no real
    /// section (UNDEF, ABS, COMMON, other reserved indices). This is the
    /// XINDEX-aware form of the ubiquitous
    /// `st_shndx != SHN_UNDEF && st_shndx < SHN_LORESERVE` test.
    #[inline]
    pub fn sym_real_section(&self, i: usize) -> Option<SectionId> {
        let raw = self.symbols[i].st_shndx;
        if raw != SHN_UNDEF && raw < SHN_LORESERVE {
            Some(SectionId::from_u32(raw as u32))
        } else if raw == SHN_XINDEX {
            Some(SectionId::from_u32(self.shndx_ext[i]))
        } else {
            None
        }
    }

    /// Section name, served from the parse-time per-section cache when
    /// `shdr` is one of this file's headers (recovered by pointer offset —
    /// every hot caller passes `&self.sections[i]`). A synthetic Shdr from
    /// anywhere else falls back to the strtab scan.
    #[inline]
    pub fn section_name(&self, shdr: &Shdr) -> &'link [u8] {
        let off = (shdr as *const Shdr as usize).wrapping_sub(self.sections.as_ptr() as usize);
        let idx = off / std::mem::size_of::<Shdr>();
        if off.is_multiple_of(std::mem::size_of::<Shdr>()) && idx < self.sec_name_lens.len() {
            let start = shdr.sh_name as usize;
            let len = self.sec_name_lens[idx].get();
            // In bounds by construction for an eagerly measured length. A
            // lazy entry deliberately takes the cold bounded fallback below.
            if let Some(len) = len
                && start.checked_add(len).is_some_and(|end| end <= self.shstrtab.len())
            {
                return &self.shstrtab[start..start + len];
            }
        }
        c_str(self.shstrtab, shdr.sh_name)
    }

    #[inline]
    pub fn sym_name(&self, sym: &Sym) -> &'link [u8] {
        c_str(self.strtab, sym.st_name)
    }

    /// Global symbol `sym_idx`'s name, measured by parse when it could be.
    #[inline]
    pub fn global_name(&self, sym_idx: usize) -> &'link [u8] {
        let sym = &self.symbols[sym_idx];
        match sym_idx.checked_sub(self.first_global).and_then(|global| self.gsym_meta.get(global)) {
            Some(meta) => {
                let start = sym.st_name as usize;
                let name = self.strtab.get(start..start + meta.len as usize).unwrap_or(b"");
                debug_assert_eq!(name, self.sym_name(sym));
                name
            }
            None => self.sym_name(sym),
        }
    }

    /// Symbol `si`'s name for diagnostics. A section symbol has none of its
    /// own; GNU ld names it by its section (`.rodata.str1.8`).
    #[cold]
    pub fn sym_display_name(&self, si: usize) -> std::borrow::Cow<'link, str> {
        let name = self.sym_name(&self.symbols[si]);
        let section = self.sym_real_section(si).and_then(|s| self.sections.get(s.index()));
        String::from_utf8_lossy(match section {
            Some(section) if name.is_empty() => self.section_name(section),
            _ => name,
        })
    }

    /// Unbounded string-table tail for cheap empty/prefix rejection. Callers
    /// must use `sym_name` before retaining the complete symbol name.
    #[inline]
    pub fn sym_name_tail(&self, sym: &Sym) -> &'link [u8] {
        name_at(self.strtab, sym.st_name)
    }

    /// The per-global name metadata, indexed from `first_global`.
    ///
    /// Exposed so a caller that only needs to REJECT a symbol can read the
    /// routing sample without also touching the symbol table: `Sym` and
    /// `GsymMeta` are 24 bytes each, so walking both is two streams per
    /// global where a rejected symbol needs neither its `Sym` nor its name.
    /// Shorter than the global count (or empty) when the parse could not
    /// build it — callers must handle a short slice.
    #[inline]
    pub fn gsym_meta_all(&self) -> &'link [GsymMeta] {
        self.gsym_meta
    }

    /// Name + routing sample + keyed identity hash (see `name_confirm`).
    #[inline(always)]
    pub fn sym_name_hashed2_at(&self, name_hash_keys: &NameHashKeys, sym_idx: usize) -> (&'link [u8], u64, u64) {
        if sym_idx >= self.first_global
            && let Some(&GsymMeta { len, h, c, .. }) = self.gsym_meta.get(sym_idx - self.first_global)
        {
            let start = self.symbols[sym_idx].st_name as usize;
            if start < self.strtab.len() {
                return (&self.strtab[start..start + len as usize], h, c);
            }
            return (b"", h, c);
        }
        c_str_hash2(name_hash_keys, self.strtab, self.symbols[sym_idx].st_name)
    }

    /// Prefetch hint for section `idx`'s header. A 64-byte header off its
    /// line's start ends in the line where the next header starts, so both
    /// are fetched.
    #[inline]
    pub fn prefetch_section_header(&self, idx: usize) {
        for shdr in self.sections.get(idx..).unwrap_or_default().iter().take(2) {
            bald_parallel_write::prefetch_read(shdr);
        }
    }

    /// File contents of section `idx` (empty for SHT_NOBITS; compressed
    /// sections yield their decompressed content).
    #[inline]
    pub fn section_bytes(&self, idx: usize) -> Result<&'link [u8]> {
        // Most objects have no SHF_COMPRESSED sections; skip the map lookup.
        if let Some(m) = self.decompressed
            && let Some(&(bytes, _)) = m.get(&(idx as u32))
        {
            return Ok(bytes);
        }
        let Some(shdr) = self.sections.get(idx) else {
            bail!("{}: section index {idx} out of range", self.name);
        };
        if matches!(shdr.sh_type, SHT_NOBITS | SHT_NULL) {
            return Ok(&[]);
        }
        // No offset/size validation here: the parser's section walk already
        // proved every non-NULL, non-NOBITS section's `sh_offset + sh_size`
        // range lies within the file, and this runs several times per section
        // over a link.
        let start = shdr.sh_offset as usize;
        Ok(&self.data[start..start + shdr.sh_size as usize])
    }

    /// Output-relevant (size, alignment) of section `idx`: the decompressed
    /// geometry for SHF_COMPRESSED sections, the header's otherwise.
    #[inline]
    pub fn section_geometry(&self, idx: usize) -> (u64, u64) {
        if let Some(m) = self.decompressed
            && let Some(&(bytes, align)) = m.get(&(idx as u32))
        {
            return (bytes.len() as u64, align.max(1));
        }
        let shdr = &self.sections[idx];
        (shdr.sh_size, shdr.sh_addralign.max(1))
    }

    /// Validated contents of a `SHT_GROUP` section.
    pub fn group_content(&self, storage: &'link LinkStorage, idx: usize) -> Result<GroupContent<'link>> {
        let shdr = &self.sections[idx];
        let count = (shdr.sh_size / 4) as usize;
        let content = aligned_slice::<u32>(storage, self.data, shdr.sh_offset, count, "section group")
            .map_err(|e| context_error(e, format!("{}: bad section group", self.name)))?;
        let (&flags, members) = content.split_first().with_context(|| format!("{}: empty section group", self.name))?;
        if let Some(member) =
            members.iter().copied().find(|&member| member.wrapping_sub(1) as usize >= self.sections.len() - 1)
        {
            bail!("{}: section group references missing section {member}", self.name);
        }
        Ok(GroupContent { flags, members: bytemuck::cast_slice(members) })
    }

    /// Relocations targeting section `idx`, if any. Precomputed at parse, so
    /// this is a plain slice index (and already aligned for 2-aligned members).
    /// A non-allocated section's CREL table is decoded and kept on first use.
    pub fn relas_for(&self, idx: usize) -> Result<&'link Relocations<'link>> {
        match self.lazy_relas_for(idx) {
            Some(lazy) => {
                lazy.decoded(self.storage).map_err(|e| context_error(e, format!("{}: section {idx}", self.name)))
            }
            None => Ok(self.relas.get(idx)),
        }
    }

    /// Relocations for one pass over section `idx`: a lazily decoded table
    /// uses this thread's scratch buffer instead of being retained.
    pub fn relas_scratch(&self, idx: usize) -> Result<ScratchRelocations<'link>> {
        match self.lazy_relas_for(idx) {
            Some(lazy) => lazy.scratch().map_err(|e| context_error(e, format!("{}: section {idx}", self.name))),
            None => Ok(ScratchRelocations::Kept(self.relas.get(idx))),
        }
    }

    /// Number of relocations targeting section `idx`, without decoding.
    pub fn relocation_count(&self, idx: usize) -> usize {
        match self.lazy_relas_for(idx) {
            Some(lazy) => lazy.count(),
            None => self.relas.get(idx).len(),
        }
    }

    #[inline]
    fn lazy_relas_for(&self, idx: usize) -> Option<&'link LazyRelocations<'link>> {
        if self.lazy_relas.is_empty() || !self.relas.get(idx).is_empty() {
            return None;
        }
        let index = self.lazy_relas.binary_search_by_key(&idx, |table| table.target as usize).ok()?;
        Some(&self.lazy_relas[index])
    }
}

/// An input file: eagerly parsed object, an archive member that stays a
/// cheap symbol summary until the reachability fixpoint extracts it, or a
/// shared object contributing runtime-bound definitions.
pub enum LoadedFile<'link> {
    Eager(FileRef<'link>),
    Lazy(&'link MemberUnit<'link>),
    // Only actual DSOs pay for this allocation. Keeping their metadata out of
    // line avoids widening every ordinary object and archive-member record.
    Dso(Box<bald_dynamic::SharedObject<'link>>),
}
const _: [(); 2 * std::mem::size_of::<usize>()] = [(); std::mem::size_of::<LoadedFile<'static>>()];
#[cfg(target_pointer_width = "64")]
const _: [(); 432] = [(); std::mem::size_of::<ObjectFile<'static>>()];

/// An input unit produced by path expansion. Expansion is the pass that has
/// every input's bytes hot in cache (it just read them), so it also does the
/// per-unit work up front: regular objects are fully parsed, archive members
/// are summarized for the extraction fixpoint, shared objects are parsed —
/// all inside the same parallel loop. Only LTO candidates stay raw, because
/// a linker plugin (not us) must consume their bits.
#[derive(Clone)]
pub enum RawInput<'link> {
    /// A regular relocatable object (or --whole-archive member), fully
    /// parsed. Arena-boxed so the enum stays pointer-sized through the
    /// expansion collects without a malloc/free pair per file.
    Object(FileRef<'link>),
    /// Possible LTO input: raw bitcode, or an ELF object carrying
    /// `.gnu.lto_*` sections. Left unparsed for the plugin claim pass.
    Lto(&'link LtoUnit<'link>),
    /// An archive member with its extraction-fixpoint symbol summary.
    Member(&'link MemberUnit<'link>),
    // Only actual DSOs pay for this allocation. Keeping their metadata out of
    // line avoids widening every ordinary object and archive-member record.
    Dso(Box<bald_dynamic::SharedObject<'link>>),
}

// All raw variants carry one pointer. Catch metadata growth that would make
// archive collection and flattening copy a large payload for every member.
const _: [(); 2 * std::mem::size_of::<usize>()] = [(); std::mem::size_of::<RawInput<'static>>()];

/// Expanded inputs plus the object-like byte volume observed while flattening
/// archive groups. Routing can consume this without walking the flat vector a
/// second time.
pub struct ExpandedInputs<'link> {
    /// Expanded-unit offset for each original command-line input.
    pub input_positions: Vec<u32>,
    pub units: Vec<RawInput<'link>>,
    pub object_bytes: u64,
    /// Input files that turned out to be linker scripts, in link order.
    pub scripts: Vec<bald_input_script::ImplicitScript>,
}

/// Payload of `RawInput::Lto`, arena-boxed so the enum stays two words —
/// these units travel through per-path collects and a flatten, and a fat
/// variant makes every move copy the largest variant's size.
pub struct LtoUnit<'link> {
    pub grouped: std::sync::atomic::AtomicBool,
    pub name: &'link str,
    pub archive_name_len: u32,
    /// Physical member-header position, separate from its diagnostic path.
    pub archive_offset: Option<std::num::NonZeroU64>,
    /// The input's place in the archive scan, as `Origin::rank`.
    pub rank: u32,
    /// Modeled native-member rescans retain their late reference boundary.
    pub read_until: u32,
    pub data: &'link [u8],
    /// GCC or LLVM reachability summary; unreadable tables offer every member to the plugin.
    pub syms: Option<&'link [LazySym<'link>]>,
    pub meta: &'link [GsymMeta],
    /// An archive member outside --whole-archive, which — if no plugin
    /// claims it — joins the extraction fixpoint like any member.
    pub lazy: bool,
    /// The ELF section scan found native payload preserved by GNU `-r`.
    pub has_object_only: bool,
}

/// Payload of `RawInput::Member`, arena-boxed for the same reason.
pub struct MemberUnit<'link> {
    pub grouped: std::sync::atomic::AtomicBool,
    /// The archive scan saw SHT_LLVM_DEPENDENT_LIBRARIES.
    pub has_deplibs: bool,
    pub name: &'link str,
    pub archive_name_len: u32,
    /// The archive's place in the archive scan, as `Origin::rank`.
    pub rank: u32,
    /// The last rank at which the archive is read: a repeat of it on the
    /// command line, which input dedup may drop, raises it.
    pub read_until: std::sync::atomic::AtomicU32,
    pub data: &'link [u8],
    pub syms: &'link [LazySym<'link>],
    pub meta: &'link [GsymMeta],
}

/// Facts computed with symbol values, reused by relocation consumers.
pub mod symbol_flags {
    /// An undefined/imported global without a bound address in this output.
    pub const UNBOUND_IMPORT: u8 = 64;
    /// Resolved address outside the small positive x86 image envelope. The
    /// GOT reach check scans this existing byte, avoiding another symbol walk.
    pub const WIDE_ADDRESS: u8 = 32;
    pub const SMALL_ADDRESS_LIMIT: u64 = (1 << 31) - (16 << 20);
    pub const MERGE: u8 = 1;
    pub const DISCARDED: u8 = 2;
    /// A diagnosed local discarded reference explicitly permitted by --noinhibit-exec.
    pub const RECOVER_DISCARDED: u8 = 16;
    pub const DEFERRED: u8 = 8;
    /// The object's symbol is STT_TLS (a defined local, or a global): lld
    /// takes such a symbol's value in the TLS segment, not its address.
    pub const TLS: u8 = 4;
}

#[cfg(target_pointer_width = "64")]
const _: [(); 80] = [(); std::mem::size_of::<MemberUnit<'static>>()];
#[cfg(target_pointer_width = "64")]
const _: [(); 88] = [(); std::mem::size_of::<LtoUnit<'static>>()];
