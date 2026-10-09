//! Layout data model shared by the binning, dynamic-shape, address, and
//! output crates: output sections, placements, GOT/IPLT tables, DynInfo,
//! the merged-fragment maps, and the final Layout.

use std::collections::hash_map::Entry;

use bald_elf::Arch;
use bald_elf_abi::{Phdr, Rela, Sym};
use bald_input_types::{
    DynamicSymbolId, FileId, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId,
    SymbolId, SymbolValue,
};
use bald_layout_merge_types::{
    FragMap, LinkOrderTarget, MergeWritePlan, OutputSection, OutputSectionId,
};
use bald_layout_script_types::{EhFrames, MemoryRegionUsage, ScriptWrite};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_layout_placement::{Deletions, Placement, Segment};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum GotTarget {
    Global(GlobalId),
    Local(FileId, SymbolId),
}

impl GotTarget {
    #[inline]
    pub const fn global(index: GlobalId) -> Self {
        Self::Global(index)
    }

    #[inline]
    pub const fn local(file: FileId, symbol: SymbolId) -> Self {
        Self::Local(file, symbol)
    }
}

/// One GOT entry. Address and TP-offset entries occupy one 8-byte slot; the
/// `tls_index` entries that un-relaxed general/local-dynamic TLS sequences
/// point at occupy two (module id + offset within the module's TLS block).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum GotEntry {
    /// The symbol's address (plain GOTPCREL indirection / GLOB_DAT).
    Addr(GotTarget),
    /// The symbol's TP-relative offset (initial-exec, GOTTPOFF).
    TpOff(GotTarget),
    /// That offset negated, for i386 code that subtracts it from the
    /// thread pointer (R_386_TLS_IE_32, filled by R_386_TLS_TPOFF32).
    NegTpOff(GotTarget),
    /// tls_index for general-dynamic __tls_get_addr calls (shared libraries).
    TlsIndex(GotTarget),
    /// tls_index for local-dynamic: module id + offset 0 (one per module).
    TlsLdIndex,
    /// TLSDESC descriptor (resolver fn ptr + argument), lazily resolved by
    /// the loader via an R_X86_64_TLSDESC record (shared libraries).
    TlsDesc(GotTarget),
}

impl GotEntry {
    /// How many bytes this entry occupies, at the target's word size: one
    /// word for an address or a TP offset, two for the pairs.
    fn size(self, word: u64) -> u64 {
        match self {
            GotEntry::Addr(_) | GotEntry::TpOff(_) | GotEntry::NegTpOff(_) => word,
            GotEntry::TlsIndex(_) | GotEntry::TlsLdIndex | GotEntry::TlsDesc(_) => word * 2,
        }
    }
}

#[derive(Clone, Default)]
pub struct GotTable {
    /// Byte offset of each entry within .got.
    pub offsets: FxHashMap<GotEntry, u64>,
    /// Entries with their offsets, in allocation order.
    pub entries: Vec<(GotEntry, u64)>,
    /// Total .got size in bytes.
    pub size: u64,
    /// The target's word size: 4 on i386, 8 elsewhere. A GOT of the wrong
    /// stride is a table the code indexes past.
    pub word: u64,
}

#[cold]
#[inline(never)]
fn missing_got_entry() -> anyhow::Error {
    bald_error::message(
        bald_error::ErrorKind::MalformedInput,
        "a GOT relocation in a non-allocated section, which has no GOT entry",
    )
    .into_anyhow()
}

impl GotTable {
    pub fn new(arch: Arch) -> GotTable {
        GotTable {
            word: arch.word_size(),
            ..Default::default()
        }
    }
    pub fn add(&mut self, entry: GotEntry) {
        if let Entry::Vacant(e) = self.offsets.entry(entry) {
            e.insert(self.size);
            self.entries.push((entry, self.size));
            self.size += entry.size(self.word);
        }
    }
    /// Byte offset of an entry recorded during the scan. The scan skips
    /// non-allocated sections on most targets, so a GOT relocation in debug
    /// info finds no entry: that is malformed input.
    pub fn offset_of(&self, entry: GotEntry) -> anyhow::Result<u64> {
        self.offsets
            .get(&entry)
            .copied()
            .ok_or_else(missing_got_entry)
    }
    /// Per-global byte offset of each global's `Addr` slot, indexed by global index (`None` where a
    /// global has no `Addr` slot). Built once from the entry list so the apply pass can skip the
    /// per-relocation hash lookup for the common GOTPCREL-slot case.
    pub fn global_addr_offsets(&self, num_globals: usize) -> Option<Vec<Option<GotOffset>>> {
        let mut v = vec![None; num_globals];
        for (entry, off) in &self.entries {
            if let GotEntry::Addr(GotTarget::Global(g)) = entry {
                v[g.index()] = Some(GotOffset::try_new(*off)?);
            }
        }
        Some(v)
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GotOffset(std::num::NonZeroU32);

const _: [(); 4] = [(); std::mem::size_of::<Option<GotOffset>>()];

impl GotOffset {
    #[inline]
    fn try_new(offset: u64) -> Option<Self> {
        let encoded = u32::try_from(offset)
            .ok()?
            .checked_add(1)
            .and_then(std::num::NonZeroU32::new)?;
        Some(Self(encoded))
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get() - 1
    }
}

bald_id::define_u32_id! {
    /// Slot in the IFUNC canonical-address table (`.iplt`/`.igot`).
    pub struct IpltSlotId;
}
bald_id::define_u32_id! {
    /// Slot in the procedure linkage table.
    pub struct PltSlotId;
}

impl IpltSlotId {
    #[inline]
    pub const fn byte_offset(self, entry_size: u64) -> u64 {
        self.get() as u64 * entry_size
    }
}

impl PltSlotId {
    #[inline]
    pub const fn byte_offset(self, entry_size: u64) -> u64 {
        self.get() as u64 * entry_size
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DynStringOffset(u32);

impl DynStringOffset {
    /// Construct after the dynamic-string subphase has bounded its final table size.
    #[inline(always)]
    pub const fn from_usize_unchecked(offset: usize) -> Self {
        debug_assert!(offset <= u32::MAX as usize);
        Self(offset as u32)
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

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CopyRelocationId(u32);

impl CopyRelocationId {
    /// Construct after import classification has bounded its COPY-relocation collection.
    #[inline(always)]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<DynStringOffset>()];
const _: [(); 4] = [(); std::mem::size_of::<CopyRelocationId>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyAlias {
    pub name: DynStringOffset,
    pub copy: CopyRelocationId,
    /// Its `.dynsym` index: aliases are hashed among the other exports.
    pub index: DynamicSymbolId,
    pub sym_type: u8,
    /// The library defines the name WEAK, and the export keeps that.
    pub weak: bool,
    pub size: u64,
}

const _: [(); 24] = [(); std::mem::size_of::<CopyAlias>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyRelocation {
    pub global: GlobalId,
    /// An earlier copy already holds the same library data (`environ` and
    /// `__environ`): this name shares its slot and writes no COPY record.
    pub duplicate: bool,
    pub address: u64,
}

const _: [(); 16] = [(); std::mem::size_of::<CopyRelocation>()];

#[derive(Clone, Default)]
pub struct IpltTable {
    pub slots: FxHashMap<GotTarget, IpltSlotId>,
    pub keys: Vec<GotTarget>,
}

/// Synthetic sections that always exist as a pair when a link references an IFUNC. The relocation
/// section is absent when its records are routed into a dynamic relocation table instead.
#[derive(Clone, Copy)]
pub struct IfuncSections {
    pub iplt: OutputSectionId,
    pub igot: OutputSectionId,
    pub rela_iplt: Option<OutputSectionId>,
}

impl IpltTable {
    pub fn try_add(&mut self, key: GotTarget) -> bool {
        if let Entry::Vacant(e) = self.slots.entry(key) {
            let Some(index) = IpltSlotId::try_from_usize(self.keys.len()) else {
                return false;
            };
            e.insert(index);
            self.keys.push(key);
        }
        true
    }
}

pub const IPLT_ENTRY_SIZE: u64 = 16;
pub const PLT_ENTRY_SIZE: u64 = 16;

/// The output sections that make a regular PLT usable. Keeping them in one value prevents layout
/// from publishing PLT code without its loader slots or relocation records.
#[derive(Clone, Copy, Debug)]
pub struct PltSections {
    pub code: OutputSectionId,
    pub got: OutputSectionId,
    pub relocations: OutputSectionId,
    /// PLT0's size: an x86-64 IBT PLT grows it to 32 bytes.
    pub header_size: u64,
    /// One entry's size: 16, but 20 on SH-4 and 24 for AArch64 `bti`/PAC.
    pub entry_size: u64,
    /// Entries start with a landing pad (`endbr`, `bti c`); on x86 they
    /// resolve lazily through PLT0.
    pub ibt: bool,
    /// AArch64 entries authenticate their target (`-z pac-plt`).
    pub pac: bool,
}

impl PltSections {
    /// Offset of entry `index` from the start of the PLT section. Only
    /// SPARC's `.plt` is its own `.got.plt`, and its entries past the 1 MiB
    /// reach of a branch to the loader's resolver change shape.
    fn entry_offset(&self, index: u64) -> u64 {
        if self.got == self.code {
            return bald_elf_sparc64_plt::plt_entry_offset(index);
        }
        self.header_size + index * self.entry_size
    }
}

/// How a relocation references an imported symbol.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportKind {
    /// Direct code/data reference in an executable: canonical PLT (functions)
    /// or COPY relocation (data).
    Direct,
    /// GOT-mediated reference (GOTPCREL): GLOB_DAT slot.
    Got,
    /// Thread-local (imported __thread): initial-exec GOT slot filled by a
    /// TPOFF64 dynamic relocation.
    Tls,
    /// Call via PLT32 in a shared library: PLT entry + JUMP_SLOT.
    PltCall,
    /// Absolute 64-bit reference to an import in a shared library: a symbolic
    /// R_X86_64_64 dynamic relocation (no PLT/GOT).
    AbsRef,
    /// A SIZE relocation the loader fills: a symbolic record of its own
    /// type, which needs neither a copy nor a canonical PLT entry.
    Size,
}

/// Precomputed loader hashes for one non-null dynamic symbol.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicSymbolHash {
    pub elf: u32,
    pub gnu: u32,
}

impl DynamicSymbolHash {
    #[inline]
    const fn new(elf: u32, gnu: u32) -> Self {
        Self { elf, gnu }
    }
}

impl From<(u32, u32)> for DynamicSymbolHash {
    #[inline]
    fn from((elf, gnu): (u32, u32)) -> Self {
        Self::new(elf, gnu)
    }
}

const _: [(); 8] = [(); std::mem::size_of::<DynamicSymbolHash>()];

/// Dynamic symbol and loader metadata built before synthetic output sections are assigned. Keeping
/// this phase separate means required section ids do not need placeholder values.
#[derive(Clone)]
pub struct DynamicMetadata {
    /// Target architecture (PLT encoding, dynamic reloc types).
    pub arch: Arch,
    /// Building a shared library (affects preemption: an import's address is
    /// never baked in as a canonical-PLT/COPY value; it is left to a symbolic
    /// dynamic relocation for pointer equality across the process).
    pub shared: bool,
    /// Exports of this shared library that a loaded definition may interpose (empty for executables
    /// and under -Bsymbolic): references to them stay loader-mediated exactly like DSO imports.
    pub preemptible: GlobalSet,
    /// gidx per PLT entry, in slot order (entry i sits after PLT0).
    pub plt_syms: Vec<GlobalId>,
    pub plt_map: FxHashMap<GlobalId, PltSlotId>,
    /// gidx whose PLT entry an executable publishes as the symbol's dynamic value (the
    /// canonical-PLT protocol). Only imports whose *address* is taken qualify: to the loader an
    /// undefined symbol carrying a non-zero value is a definition, so publishing one for an
    /// ordinary call hands every other object in the process this executable's stub.
    pub canonical_plts: GlobalSet,
    /// gidx whose GOT slot holds 0 and gets an R_X86_64_GLOB_DAT.
    pub glob_dat: Vec<GlobalId>,
    /// Symbol and assigned .bss address per R_X86_64_COPY.
    pub copies: Vec<CopyRelocation>,
    /// gidx per exported defined global (shared libraries): DEFINED dynsym
    /// entries at the tail. Empty for executables.
    pub exports: Vec<GlobalId>,
    /// gidx per import needing only a bare UNDEF dynsym entry (target of a
    /// symbolic R_X86_64_64 in a shared library).
    pub abs_imports: Vec<GlobalId>,
    /// gidx per dynsym entry (dynsym index = position + 1).
    pub dynsyms: Vec<GlobalId>,
    /// Sparse (type, size) corrections for undefined dynsyms whose actual retained provider differs
    /// from resolution's first DSO, or whose type comes only from a retained direct DSO reference.
    pub dynsym_undef_overrides: FxHashMap<GlobalId, (u8, u64)>,
    /// Optional (SysV ELF hash, GNU hash) cache per non-null dynsym entry, including copy aliases.
    /// Large export tables build it while appending dynstr; ordinary dynamic links leave it empty.
    pub dynsym_hashes: Vec<DynamicSymbolHash>,
    /// Dynsym index by global index. Ordinary links retain the sparse map; huge export tables use a
    /// dense vector to avoid building a second six-figure hash table.
    pub dynsym_map: DynsymMap,
    pub dynstr: Vec<u8>,
    /// Dynstr offset per entry in `dynsyms`, in the same order.
    pub dynsym_name_offs: Vec<DynStringOffset>,
    /// dynstr offsets of DT_NEEDED sonames.
    pub needed_off: Vec<DynStringOffset>,
    /// Extra dynsym entries for DSO-side aliases of copy-relocated symbols
    /// (same address in the DSO ⇒ same copy in .bss).
    pub copy_aliases: Vec<CopyAlias>,
    /// dynstr offset of DT_SONAME (shared libraries with -soname).
    pub soname_off: Option<DynStringOffset>,
    /// dynstr offset of DT_RUNPATH (-rpath), if any.
    pub runpath_off: Option<DynStringOffset>,
    pub legacy_rpath: bool,
    /// dynstr offsets of DT_AUDIT/DT_DEPAUDIT and of each DT_FILTER /
    /// DT_AUXILIARY: names the loader acts on, in the order given.
    pub audit_off: Option<DynStringOffset>,
    pub depaudit_off: Option<DynStringOffset>,
    pub filter_offs: Vec<DynStringOffset>,
    pub auxiliary_offs: Vec<DynStringOffset>,
    /// .dynsym index of the first exported (hashed) symbol; imports precede it.
    pub gnu_hash_symoffset: DynamicSymbolId,
    /// Number of exported symbols in .gnu.hash (copies + aliases).
    pub gnu_hash_nexports: u32,
    /// Symbol versioning. versym has one u16 per .dynsym entry (incl. null); verneeds groups needed
    /// versions by DSO. Empty when no import carries a version.
    pub versym: Vec<u16>,
    pub verneeds: Vec<VerNeed>,
    /// Version definitions from --version-script (export side). Includes the
    /// base (filename) version at index 1 when any named version exists.
    pub verdefs: Vec<VerDef>,
    /// ppc64: a Power10 call goes through the PLT, so `DT_PPC64_OPT` says
    /// the image has more than one TOC and the loader binds no call to a
    /// local entry point (which would skip setting up r2), as GNU ld says.
    pub ppc64_multi_toc: bool,
}

/// Synthetic output sections and loader flags assigned after dynamic metadata
/// is complete. Required section ids are plain values because this type cannot
/// be constructed before those sections exist.
#[derive(Clone)]
pub struct DynamicLayout {
    /// DT_FLAGS value (DF_BIND_NOW | DF_SYMBOLIC | DF_STATIC_TLS); 0 = omit.
    pub dt_flags: u64,
    /// DT_FLAGS_1. DF_1_PIE for a main program, DF_1_NOW alongside
    /// DF_BIND_NOW; zero means the tag is not emitted at all.
    pub dt_flags_1: u64,
    /// DT_GNU_FLAGS_1; zero means no tag.
    pub gnu_flags_1: u64,
    /// How many R_*_RELATIVE entries lead `.rela.dyn` (DT_RELACOUNT).
    pub relacount: u64,
    pub interp_sec: Option<OutputSectionId>,
    /// What PT_INTERP describes: `interp_sec`, or a shared library's own
    /// `.interp` from its inputs (glibc's libc.so.6 runs as a program).
    pub interp_phdr: Option<OutputSectionId>,
    pub dynsym_sec: OutputSectionId,
    pub dynstr_sec: OutputSectionId,
    pub hash_sec: Option<OutputSectionId>,
    pub gnu_hash_sec: Option<OutputSectionId>,
    pub rela_dyn_sec: Option<OutputSectionId>,
    pub relr_dyn_sec: Option<OutputSectionId>,
    /// `.rel[a].plt`, including the ifunc-only case where no regular PLT is
    /// emitted.
    pub rela_plt_sec: Option<OutputSectionId>,
    pub plt: Option<PltSections>,
    pub dynamic_sec: OutputSectionId,
    /// Init/fini sections for DT_INIT/DT_FINI/DT_INIT_ARRAY/DT_FINI_ARRAY.
    pub init_sec: Option<OutputSectionId>,
    pub fini_sec: Option<OutputSectionId>,
    /// -init/-fini symbol overriding the section address (defined symbols
    /// only; the writer resolves the value from the resolution).
    pub init_name: Option<Vec<u8>>,
    pub fini_name: Option<Vec<u8>>,
    pub init_array_sec: Option<OutputSectionId>,
    pub fini_array_sec: Option<OutputSectionId>,
    pub preinit_array_sec: Option<OutputSectionId>,
    pub gnu_version_sec: Option<OutputSectionId>,
    pub gnu_version_r_sec: Option<OutputSectionId>,
    pub gnu_version_d_sec: Option<OutputSectionId>,
    /// Number of Dyn entries in .dynamic (including DT_NULL).
    pub dyn_count: u64,
}

/// Complete dynamic-link layout. Only created once both construction phases have succeeded.
#[derive(Clone)]
pub struct DynInfo {
    pub metadata: DynamicMetadata,
    pub layout: DynamicLayout,
}

/// Membership set over resolution-global indices.
///
/// Ordinary dynamic links retain sparse sets. Large shared libraries can carry hundreds of
/// thousands of exports or preemptible definitions; a hash table for almost every global is slower
/// and much larger than one dense membership byte. Dense clones share that immutable bitmap.
#[derive(Clone)]
pub enum GlobalSet {
    Sparse(FxHashSet<GlobalId>),
    Dense(std::sync::Arc<[u8]>),
}

impl Default for GlobalSet {
    fn default() -> Self {
        Self::Sparse(FxHashSet::default())
    }
}

impl GlobalSet {
    pub fn from_indices(indices: Vec<GlobalId>, globals: usize) -> Self {
        Self::from_slice(&indices, globals)
    }

    pub fn from_slice(indices: &[GlobalId], globals: usize) -> Self {
        if !bald_performance_policy::symbols::PRODUCTION.dense_global_set(indices.len()) {
            return Self::Sparse(indices.iter().copied().collect());
        }
        let mut flags = vec![0; globals];
        for &index in indices {
            flags[index.index()] = 1;
        }
        Self::Dense(flags.into())
    }

    #[inline]
    pub fn contains(&self, index: &GlobalId) -> bool {
        match self {
            Self::Sparse(set) => set.contains(index),
            Self::Dense(flags) => flags[index.index()] != 0,
        }
    }

    pub fn iter(&self) -> Box<dyn Iterator<Item = GlobalId> + '_> {
        match self {
            Self::Sparse(set) => Box::new(set.iter().copied()),
            Self::Dense(flags) => {
                Box::new(flags.iter().enumerate().filter_map(|(index, &member)| {
                    member
                        .ne(&0)
                        .then_some(GlobalId::from_usize_unchecked(index))
                }))
            }
        }
    }
}

#[derive(Clone)]
pub enum DynsymMap {
    Sparse(FxHashMap<GlobalId, DynamicSymbolId>),
    Dense(Vec<DynamicSymbolId>),
}

impl Default for DynsymMap {
    fn default() -> Self {
        Self::Sparse(FxHashMap::default())
    }
}

impl DynsymMap {
    pub fn reserve(&mut self, additional: usize) {
        if let Self::Sparse(map) = self {
            map.reserve(additional);
        }
    }

    pub fn make_dense(&mut self, globals: usize) {
        *self = Self::Dense(vec![DynamicSymbolId::from_u32(0); globals]);
    }

    pub fn insert(&mut self, global: GlobalId, dynamic: DynamicSymbolId) {
        match self {
            Self::Sparse(map) => {
                map.insert(global, dynamic);
            }
            Self::Dense(map) => map[global.index()] = dynamic,
        }
    }

    #[inline]
    pub fn index(&self, global: GlobalId) -> DynamicSymbolId {
        let value = match self {
            Self::Sparse(map) => map[&global],
            Self::Dense(map) => map[global.index()],
        };
        debug_assert_ne!(value.get(), 0, "global is missing from dynsym");
        value
    }
}

/// One .gnu.version_d (Verdef) record we define for our own exports.
#[derive(Clone)]
pub struct VerDef {
    /// Assigned version index (1 = base, 2.. = named nodes).
    pub ndx: u16,
    pub flags: u16,
    /// dynstr offset of the version name.
    pub name_off: DynStringOffset,
    /// ELF hash of the version name (vd_hash).
    pub hash: u32,
    /// Parent version's name dynstr offset, if this node inherits one.
    pub parent_name_off: Option<DynStringOffset>,
}

/// One .gnu.version_r (Verneed) entry: a DSO and the versions we need from it.
#[derive(Clone)]
pub struct VerNeed {
    pub soname_off: DynStringOffset,
    pub auxes: Vec<VersionRequirement>,
}

#[derive(Clone)]
pub struct VersionRequirement {
    pub hash: u32,
    pub index: u16,
    pub name: DynStringOffset,
}

const _: [(); 12] = [(); std::mem::size_of::<VersionRequirement>()];

impl DynInfo {
    /// PLT entry address for a gidx (entry 0 is PLT0).
    pub fn plt_addr(&self, outsecs: &[OutputSection], gidx: GlobalId) -> Option<u64> {
        let sections = self.layout.plt?;
        let entry = *self.metadata.plt_map.get(&gidx)?;
        let sec = &outsecs[sections.code.index()];
        Some(sec.addr + sections.entry_offset(entry.get() as u64))
    }
}

/// PT_TLS segment description.
#[derive(Clone, Copy)]
pub struct TlsInfo {
    pub vaddr: u64,
    /// The template's load address, which a script's `AT` can move.
    pub paddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// Final static-symbol records gathered while layout already has each input
/// symbol and placement hot. The writer assigns string offsets and scatters
/// these records directly into the output mapping.
pub type SymChunk<'link> = &'link [(Sym, &'link [u8])];

#[derive(Default)]
pub struct SymtabPlan<'link> {
    pub local_chunks: Vec<SymChunk<'link>>,
    pub global_syms: Vec<(Sym, &'link [u8])>,
    /// Patch-support origins, populated only while incremental recording is
    /// active: input indices parallel to local chunks and global records.
    pub local_idxs: Vec<&'link [u32]>,
    pub global_origins: Vec<Option<InputSymbolId>>,
}

/// One output relocation section reserved by `--emit-relocs` before its
/// entries are constructed. Both section identities index
/// `Layout::sections.outsecs`; neither is an ELF section-header index.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputRelocationPlan {
    pub section: OutputSectionId,
    pub target: OutputSectionId,
    pub count: usize,
}

const _: [(); std::mem::size_of::<(u32, u32, usize)>()] =
    [(); std::mem::size_of::<OutputRelocationPlan>()];

/// A completed `--emit-relocs` output section and the output section its
/// entries describe. Both identities index `Layout::sections.outsecs`.
pub struct OutputRelocationSection {
    pub section: OutputSectionId,
    pub target: OutputSectionId,
    pub entries: Vec<Rela>,
}

pub struct TargetLayout {
    /// Target architecture (drives relocation application and e_machine).
    pub arch: Arch,
    /// Processor-specific ELF header flags to emit (riscv64 float-ABI/RVC).
    pub e_flags: u32,
    /// The output claims the GNU ABI (some input did).
    pub gnu_osabi: bool,
    /// `-z call-nop=`: how a relaxed x86 GOT call is padded.
    pub x86_call_nop: bald_args_elf::CallNop,
    /// 32-bit ARM's relocation readings and instruction rewrites.
    pub arm: bald_args_elf::ArmOptions,
    /// 32-bit ARM's merged Tag_CPU_arch (0 when none): what its branches
    /// and thunks may use.
    pub arm_cpu_arch: u64,
    /// The merged attributes describe ARMv7-A (see `bald_arm_attributes`).
    pub arm_v7a: bool,
}

pub struct ScriptLayout {
    /// Bytes a linker script contributes directly: its data commands and the
    /// padding its fill pattern covers. Empty for every ordinary link.
    pub script_writes: Vec<ScriptWrite>,
    /// Each MEMORY region a script declared and how much of it the link
    /// spent. For `--print-memory-usage`.
    pub script_regions: Vec<MemoryRegionUsage>,
    /// The program header table a script's PHDRS command declared. When it is present the writer
    /// emits exactly this — the script decided the segments, their types and their order.
    pub script_phdrs: Option<Vec<Phdr>>,
}

/// A surviving GNU link-warning section. Both slices borrow the link-owned
/// input mapping; the symbol excludes the `.gnu.warning.` prefix.
#[derive(Clone, Copy)]
pub struct LinkWarning<'link> {
    pub symbol: &'link [u8],
    pub text: &'link [u8],
}

pub struct SectionLayout<'link> {
    pub outsecs: Vec<OutputSection>,
    /// Output sections in address order (indices into `outsecs`).
    pub order: Vec<OutputSectionId>,
    /// placements[file][shndx]
    pub placements: Vec<&'link mut [Placement]>,
    /// --icf: sections folded into a representative. Their placements
    /// ALIAS the representative's (symbol values resolve there), so the
    /// copy-job builder must skip them — the representative writes the
    /// bytes once.
    pub icf_folded: bald_folded_sections::FoldedSections,
    /// Fragment maps for SHF_MERGE inputs, indexed by the corresponding
    /// MERGE_SEC placement's otherwise-unused `offset` field.
    pub merge: Vec<FragMap<'link>>,
    /// Input keys parallel to `merge`, for whole-map iteration in the writer.
    pub merge_inputs: Vec<InputSectionId>,
    /// For large SHF_MERGE populations, unique fragments in the exact order the content shards
    /// assigned their output offsets. Each group streams one contiguous shard of one output
    /// section; small links leave this empty and use the fragment maps directly.
    pub merge_writes: MergeWritePlan<'link>,
    /// Large fragment populations are dominated by merge-section-symbol
    /// relocations, so their apply loop can test the marker before loading a
    /// symbol value that would immediately be overwritten.
    pub many_merge_frags: bool,
    /// Output sections that carry SHF_LINK_ORDER, with the output section their `sh_link` names.
    pub link_order_targets: Vec<LinkOrderTarget>,
    /// `.gnu.warning.SYM` records discovered while input sections were
    /// already being classified. Diagnostics consume these directly instead
    /// of rescanning every section in every input after layout.
    pub link_warnings: Vec<LinkWarning<'link>>,
    /// (section, start, end): the linker's own contents in an output
    /// section of their name that also holds input sections (`.plt` with an
    /// input `.plt`, a script's `.eh_frame : { *(.foo) *(.eh_frame) }`).
    /// Their writers fill these bytes, which padding around the inputs
    /// must leave alone.
    pub linker_contents: Vec<(OutputSectionId, u64, u64)>,
}

pub struct SyntheticLayout {
    pub got: GotTable,
    pub got_sec: Option<OutputSectionId>,
    pub got_addr: u64,
    /// The address code means by `_GLOBAL_OFFSET_TABLE_`.
    ///
    /// On i386 that is `.got.plt`, not `.got`: the psABI reserves the first three words of the
    /// table the PLT reads for the loader, and every PIC stub addresses its slot as an offset from
    /// there — so `.got` sits immediately below it and its entries are reached at NEGATIVE offsets.
    /// Everywhere else it is `.got` itself.
    pub got_base: u64,
    /// Per-global byte offset of each global's `Addr` GOT slot, indexed by global index. Lets the
    /// apply pass resolve the common GOTPCREL-slot case with a single indexed load instead of
    /// re-hashing a `GotEntry` per relocation.
    pub got_addr_off_global: Vec<Option<GotOffset>>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub iplt: IpltTable,
    pub iplt_addr: u64,
    pub igot_addr: u64,
    /// Raw resolver addresses, parallel to iplt.keys.
    pub iplt_resolvers: Vec<u64>,
    pub ifunc_sections: Option<IfuncSections>,
    pub tls: Option<TlsInfo>,
    /// x86-64 thread pointer for the executable's TLS block: TP points just past the (aligned) end
    /// of the block; variables sit at negative offsets. 0 when there is no TLS.
    pub tp_addr: u64,
    /// riscv64's `__global_pointer$`, when the link defines it: the anchor a
    /// gp-relative access is measured from. `None` on every other target,
    /// and on a riscv link where nothing set the register up.
    pub gp_addr: Option<u64>,
}

pub struct DynamicState {
    pub info: Option<DynInfo>,
    /// PT_GNU_RELRO region (0 size if RELRO is off or inapplicable).
    pub relro_addr: u64,
    /// File offset of `relro_addr`. Not derivable from the address: a script
    /// decides both, and only the section it lands in relates them.
    pub relro_offset: u64,
    pub relro_size: u64,
    /// Building a shared library (no PT_INTERP; DT_SONAME; no DF_1_PIE).
    pub shared: bool,
    /// DF_1_PIE should be set: a position-independent *executable*, not a lib.
    pub is_pie_exe: bool,
    /// `--use-android-relr-tags`.
    pub android_relr_tags: bool,
    /// `-z mark-plt`.
    pub mark_plt: bool,
    /// `--no-gnu-unique` clears this.
    pub gnu_unique: bool,
}

/// Conditional branch whose following unconditional jump became fallthrough.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X86JumpFlip {
    pub offset: u64,
    pub target_info: u64,
    pub target_addend: i64,
}

pub struct RelocationLayout {
    /// `--emit-relocs`: the relocation sections to write.
    pub emit_relocs: Vec<OutputRelocationSection>,
    /// Per file: (section, relocation index) of every abs64 relocation in
    /// scanned (placed, allocated) sections; the dynamic-relocation
    /// emitters walk this instead of every relocation in the link.
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    /// Final per-global relocation classification flags. In particular,
    /// `GF_BASE_REL` incorporates the import/copy/PLT and preemption decisions,
    /// so dynamic counting and emission need one dense load per target.
    pub global_flags: Vec<u8>,
    /// Instruction deletions, applied when copying section bytes and
    /// when mapping symbol values / relocation offsets. Empty otherwise.
    pub deletions: Deletions,
    /// AArch64 range-extension thunks.
    pub veneers: Vec<bald_layout_records::Veneer>,
    /// Redirect map for out-of-range branches: branch-site address → veneer.
    pub veneer_route: bald_veneer_routes::VeneerRoutes,
    /// Instructions moved out of line for the Cortex-A53 errata, by site.
    pub erratum_patches: Vec<bald_aarch64_errata_types::Patch>,
    /// Per file: relocated jumps that branch chaining will resolve.
    pub jump_sites: Vec<Vec<SectionRelocationId>>,
    /// Final destinations of immutable unconditional branch chains.
    pub branch_routes: bald_veneer_routes::VeneerRoutes,
    pub x86_jump_flips: FxHashMap<InputSectionId, X86JumpFlip>,
}

pub struct ImageLayout {
    pub segments: Vec<Segment>,
    /// Image base address (0 for PIE).
    pub base: u64,
    /// Loadable-segment alignment (-z max-page-size; default PAGE).
    pub page: u64,
    pub pie: bool,
    /// End of segment data in the file (section header table goes after).
    pub file_data_end: u64,
    pub phnum: u64,
    /// Unused PT_NULL entries reserved at the end of the program-header table.
    pub spare_program_headers: u64,
    pub entry_addr: u64,
    /// Whether the output requests an executable stack (PT_GNU_STACK PF_X).
    pub stack_exec: bool,
    /// PT_NOTE segments: one per compatible run of allocated note sections.
    pub note_segs: Vec<bald_layout_records::NoteSegment>,
    /// -z nosectionheader: the output carries no section header table.
    pub no_section_headers: bool,
    /// `-z stack-size=N`: PT_GNU_STACK's p_memsz.
    pub stack_size: u64,
    /// p_align for LOAD segments; 1 under `-N`/`-n`.
    pub load_align: u64,
    /// `--filler`: the byte for file gaps between sections.
    pub filler: Option<u8>,
}

pub struct SymbolLayout<'link> {
    /// Fully resolved symbol values for every file: values[file][sym_idx].
    pub values: Vec<&'link [SymbolValue]>,
    /// Static output symbols fused into the final value-assignment scans.
    pub symtab: SymtabPlan<'link>,
    /// merge_sym[file][sym_idx]: the symbol is a section symbol pointing into a
    /// SHF_MERGE output section, so the apply pass must remap S+A through the
    /// fragment table. Precomputed to keep that per-relocation test to one load.
    pub merge_sym: Vec<&'link [bool]>,
}

/// A synthetic metadata section and the payload reserved for it. Keeping the two in one value makes
/// it impossible for phase transitions to retain one without the other.
#[derive(Clone)]
pub struct MetadataSection<T> {
    pub section: OutputSectionId,
    pub value: T,
}

impl<T> MetadataSection<T> {
    #[inline]
    pub const fn new(section: OutputSectionId, value: T) -> Self {
        Self { section, value }
    }
}

/// Metadata fixed during binning and moved unchanged through later layout
/// phases. `None` means both the synthetic section and its payload are absent.
#[derive(Clone)]
pub struct MetadataLayout {
    /// Build-ID note and the descriptor to write into it (kind + length).
    pub build_id: Option<MetadataSection<bald_args_elf::BuildId>>,
    /// `.note.package` and the distribution JSON it carries.
    pub package: Option<MetadataSection<String>>,
    /// `.note.android.memtag` and the descriptor the loader reads.
    pub memtag: Option<MetadataSection<u32>>,
    /// Merged `.note.gnu.property` and its `(pr_type, value)` contents.
    pub gnu_property: Option<MetadataSection<Vec<bald_layout_records::GnuProperty>>>,
    /// Merged RISC-V file attributes and their synthetic output section.
    pub riscv_attributes: Option<MetadataSection<Vec<u8>>>,
    /// The merged `.sframe` table, written once addresses are known.
    pub sframe: Option<MetadataSection<bald_sframe::Plan>>,
    /// The merged output promises IBT (x86) or BTI (AArch64), so every stub
    /// needs a landing pad.
    pub landing_pads: bool,
}

pub struct Layout<'link> {
    pub target: TargetLayout,
    pub script: ScriptLayout,
    pub sections: SectionLayout<'link>,
    pub synthetic: SyntheticLayout,
    pub dynamic: DynamicState,
    pub relocations: RelocationLayout,
    pub image: ImageLayout,
    pub symbols: SymbolLayout<'link>,
    pub metadata: MetadataLayout,
}

/// Length of the build-id descriptor in bytes (160-bit, like GNU ld's sha1).
pub const BUILD_ID_LEN: usize = 20;

#[cfg(test)]
mod placement_target_tests {
    use super::*;
    use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, PlacementTarget};

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn grouping_adds_at_most_two_words_to_the_flat_layout() {
        // The predecessor's 71 flat fields occupied 2,040 bytes. Link-warning collection and branch
        // optimizations added a Vec and two maps, the ICF-folded set became a bitmap, and GNU ld compatibility added
        // dynamic, TLS and target fields. Count those in the flat baseline so this guard
        // still measures grouping padding rather than subsequent phase state.
        const ORIGINAL_FLAT_LAYOUT_SIZE: usize = 2_040;
        const FLAT_LAYOUT_SIZE: usize = ORIGINAL_FLAT_LAYOUT_SIZE
            + std::mem::size_of::<Vec<LinkWarning<'static>>>()
            + std::mem::size_of::<FxHashMap<u64, u64>>() // branch_routes
            + std::mem::size_of::<Vec<Vec<SectionRelocationId>>>() // jump_sites
            + std::mem::size_of::<FxHashMap<InputSectionId, X86JumpFlip>>()
            + std::mem::size_of::<(Vec<bald_aarch64_errata_types::Patch>, usize)>() // stubs, scalars
            + std::mem::size_of::<bald_folded_sections::FoldedSections>()
            + std::mem::size_of::<Option<MetadataSection<bald_sframe::Plan>>>() // sframe
            + 2 * std::mem::size_of::<Option<OutputSectionId>>() // preinit_array_sec, interp_phdr
            + 3 * std::mem::size_of::<u64>() // tls paddr, gnu_flags_1, arm_cpu_arch
            + 2 * std::mem::size_of::<bool>() // mark_plt, arm_v7a
            + std::mem::size_of::<bald_args_elf::CallNop>()
            + std::mem::size_of::<bald_args_elf::ArmOptions>()
            - std::mem::size_of::<rustc_hash::FxHashSet<InputSectionId>>(); // icf_folded
        assert!(
            std::mem::size_of::<Layout<'static>>()
                <= FLAT_LAYOUT_SIZE + 2 * std::mem::size_of::<usize>(),
            "Layout is {} bytes against a flat budget of {}",
            std::mem::size_of::<Layout<'static>>(),
            FLAT_LAYOUT_SIZE
        );
    }

    #[test]
    fn only_real_targets_expose_output_section_ids() {
        let section = OutputSectionId::from_u32(17);
        let target = PlacementTarget::from(section);

        assert_eq!(target.output_section(), Some(section));
        assert_eq!(target.output_index(), 17);
        assert_eq!(DROPPED.output_section(), None);
        assert_eq!(EH_FRAME_SEC.output_section(), None);
        assert_eq!(MERGE_SEC.output_section(), None);
    }

    #[test]
    fn dynamic_stub_slots_keep_distinct_zero_cost_identities() {
        let plt = PltSlotId::from_u32(3);
        let iplt = IpltSlotId::from_u32(5);

        assert_eq!(plt.byte_offset(PLT_ENTRY_SIZE), 48);
        assert_eq!(iplt.byte_offset(IPLT_ENTRY_SIZE), 80);
        assert_eq!(std::mem::size_of::<PltSlotId>(), 4);
        assert_eq!(std::mem::size_of::<IpltSlotId>(), 4);
    }

    #[test]
    fn dynamic_stub_ids_reject_unrepresentable_values() {
        let overflow = u32::MAX as usize + 1;

        assert!(PltSlotId::try_from_usize(overflow).is_none());
        assert!(IpltSlotId::try_from_usize(overflow).is_none());
    }

    #[test]
    fn global_got_offsets_report_niche_encoding_overflow() {
        let mut got = GotTable::new(bald_elf::Arch::X86_64);
        got.entries.push((
            GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(0))),
            u32::MAX as u64,
        ));

        assert!(got.global_addr_offsets(1).is_none());
    }
}
