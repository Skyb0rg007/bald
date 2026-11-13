//! Layout data model shared by the binning, dynamic-shape, address, and
//! output crates: output sections, placements, GOT/IPLT tables, DynInfo,
//! the merged-fragment maps, and the final Layout.
use bald_elf_abi::{Phdr, Rela, Sym};
use bald_elf_types::Arch;
use bald_got_types::{GotOffset, GotTable, GotTarget};
use bald_input_types::{DynamicSymbolId, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId, SymbolValue};
use bald_layout_merge_types::{FragMap, LinkOrderTarget, MergeWritePlan, OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement, Segment};
use bald_layout_script_types::EhFrames;
use bald_layout_script_types::{MemoryRegionUsage, ScriptWrite};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;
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
    /// The largest object at the copied address: the COPY record names it,
    /// so the loader copies the whole slot (its copy is `duplicate`).
    pub copy_record: bool,
    pub size: u64,
}

const _: [(); 24] = [(); std::mem::size_of::<CopyAlias>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyRelocation {
    pub global: GlobalId,
    /// An earlier copy already holds the same library data (`environ` and
    /// `__environ`): this name shares its slot and writes no COPY record.
    pub duplicate: bool,
    pub readonly: bool,
    pub weak: bool,
    pub address: u64,
}
const _: [(); 16] = [(); std::mem::size_of::<CopyRelocation>()];

#[derive(Clone, Default)]
pub struct IpltTable {
    pub slots: FxHashMap<GotTarget, IpltSlotId>,
    pub keys: Vec<GotTarget>,
    pub canonical: FxHashSet<GotTarget>,
    /// Exported local IFUNCs whose data words receive the resolver result.
    pub resolver_words: FxHashSet<GotTarget>,
}

/// IFUNC code/slots and the optional standalone relocation section.
#[derive(Clone, Copy)]
pub struct IfuncSections {
    pub iplt: OutputSectionId,
    pub igot: OutputSectionId,
    pub rela_iplt: Option<OutputSectionId>,
    pub in_rela_dyn: bool, // The allocation decision, preserved through /DISCARD/.
    pub retpoline: bool,   // x86 stubs jump to a thunk after them (`-z retpolineplt`).
    pub ibt: bool,
    /// AArch64 IFUNC stubs authenticate their resolver-filled target.
    pub pac: bool,
}
const _: [(); 20] = [(); std::mem::size_of::<IfuncSections>()];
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
/// A complete PLT: code, loader slots, and relocation records.
#[derive(Clone, Copy, Debug)]
pub struct PltSections {
    /// Separate x86 IBT lazy resolver section; callable entries are in `.plt.sec`.
    pub lazy: Option<OutputSectionId>,
    pub code: OutputSectionId,
    pub got: OutputSectionId,
    pub relocations: OutputSectionId,
    /// Bytes before callable entries; zero for the separate x86 IBT `.plt.sec`.
    pub header_size: u64,
    /// One entry's size: 16, but 20 on SH-4 and 24 for AArch64 `bti`/PAC.
    pub entry_size: u64,
    /// Entries start with a landing pad (`endbr`, `bti c`); on x86 they
    /// resolve lazily through PLT0.
    pub ibt: bool,
    /// PLT0 has a landing pad even when GNU AArch64 shared-library entries do not.
    pub header_ibt: bool,
    /// AArch64 entries authenticate their target (`-z pac-plt`).
    pub pac: bool,
    /// x86 entries are lld's `-z retpolineplt` forms.
    pub retpoline: bool,
    pub thumb: bool,
    pub tlsdesc: bool,
}

const _: [(); 48] = [(); std::mem::size_of::<PltSections>()];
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

/// Dynamic PLT state, including reserved loader words without call entries.
/// The rare state shares the existing optional PLT storage.
#[derive(Clone, Copy, Default)]
pub enum DynamicPlt {
    #[default]
    None,
    Reserved(OutputSectionId),
    Entries(PltSections),
}
impl DynamicPlt {
    pub fn entries(self) -> Option<PltSections> {
        match self {
            Self::Entries(entries) => Some(entries),
            Self::None | Self::Reserved(_) => None,
        }
    }
    pub fn reserved(self) -> Option<OutputSectionId> {
        match self {
            Self::Reserved(section) => Some(section),
            Self::None | Self::Entries(_) => None,
        }
    }
}
const _: [(); std::mem::size_of::<Option<PltSections>>()] = [(); std::mem::size_of::<DynamicPlt>()];

/// How a relocation references an imported symbol.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportKind {
    /// A GNU PIE code reference requires a link-time zero for an undefined weak.
    WeakCodeZero,
    /// Executable direct reference: canonical PLT for functions, COPY for data.
    Direct,
    /// GOT-mediated reference (GOTPCREL): GLOB_DAT slot.
    Got,
    /// Thread-local (imported __thread): initial-exec GOT slot filled by a
    /// TPOFF64 dynamic relocation.
    Tls,
    /// Call via PLT32 in a shared library: PLT entry + JUMP_SLOT.
    PltCall,
    /// Absolute imported pointer: a symbolic loader record without a PLT/GOT.
    AbsRef,
    /// A SIZE relocation the loader fills: a symbolic record of its own
    /// type, which needs neither a copy nor a canonical PLT entry.
    Size,
    /// GNU ld's executable: an absolute word in a read-only section that
    /// stays a symbolic text relocation (an AbsRef too, never a copy), which
    /// GNU ld refuses for a library's protected symbol as it would a copy.
    TextWord,
    /// GNU ld's position-dependent RISC-V or ARM executable under `-z
    /// notext`: Direct, except that a word naming a library's protected
    /// symbol stays a symbolic text relocation (AbsRef alone).
    NotextDirect,
    /// GNU i386 PC32 uses a local PLT address without publishing it in dynsym.
    PltAddress,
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
    pub recovered_direct: Option<Box<bald_reloc_recovery_records::DirectSites>>,
    pub no_combreloc: bool,
    /// Queried GNU names and earliest retained provider positions, sorted by name.
    pub script_dso_definitions: Vec<(Vec<u8>, usize)>,
    pub lld: bool,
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
    /// SPARC application-register ABI entries, including nameless scratch reservations.
    pub sparc_registers: Vec<(DynamicSymbolId, Sym)>,
    pub unaligned_base: Option<(DynamicSymbolId, DynStringOffset)>,
    /// Sparse (type | st_other << 8, size) corrections for undefined dynsyms whose actual retained provider differs
    /// from resolution's first DSO, or whose type comes only from a retained direct DSO reference.
    pub dynsym_undef_overrides: FxHashMap<GlobalId, (u16, u64)>,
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

impl DynamicMetadata {
    pub fn dynsym_len(&self) -> usize {
        (1 + self.dynsyms.len() + self.copy_aliases.len())
            .max(self.sparc_registers.last().map_or(0, |(index, _)| index.index() + 1))
            .max(self.unaligned_base.map_or(0, |(index, _)| index.index() + 1))
    }
}
/// Synthetic output sections and loader flags assigned after dynamic metadata
/// is complete. Required section ids are plain values because this type cannot
/// be constructed before those sections exist.
#[derive(Clone)]
pub struct DynamicLayout {
    pub tlsdesc: Option<Box<bald_tlsdesc_types::Layout>>,
    /// DT_FLAGS value (DF_BIND_NOW | DF_SYMBOLIC | DF_STATIC_TLS); 0 = omit.
    pub dt_flags: u64,
    /// DT_FLAGS_1: DF_1_PIE, DF_1_NOW; zero omits the tag.
    pub dt_flags_1: u64,
    /// DT_GNU_FLAGS_1; zero means no tag.
    pub gnu_flags_1: u64,
    /// How many R_*_RELATIVE entries lead `.rela.dyn` (DT_RELACOUNT).
    pub relacount: u64,
    pub address_dependent: bool,
    pub android_reloc_count: u64,
    pub interp_sec: Option<OutputSectionId>,
    /// What PT_INTERP describes: `interp_sec`, or a shared library's own
    /// `.interp` from its inputs (glibc's libc.so.6 runs as a program).
    pub interp_phdr: Option<OutputSectionId>,
    pub dynsym_sec: OutputSectionId,
    pub dynstr_sec: OutputSectionId,
    pub hash_sec: Option<OutputSectionId>,
    pub gnu_hash_sec: Option<OutputSectionId>,
    pub rela_dyn_sec: Option<OutputSectionId>,
    pub input_relocations: Option<Box<bald_layout_dynamic_inputs::Groups>>,
    pub relr_dyn_sec: Option<OutputSectionId>,
    /// `.rel[a].plt`, including the ifunc-only case without a regular PLT.
    pub rela_plt_sec: Option<OutputSectionId>,
    pub plt: DynamicPlt,
    pub dynamic_sec: OutputSectionId,
    /// Defined DT_INIT/DT_FINI symbols; their values settle after layout.
    pub init_symbol: Option<GlobalId>,
    pub fini_symbol: Option<GlobalId>,
    pub init_array_sec: Option<OutputSectionId>,
    pub fini_array_sec: Option<OutputSectionId>,
    pub preinit_array_sec: Option<OutputSectionId>,
    pub gnu_version_sec: Option<OutputSectionId>,
    pub gnu_version_r_sec: Option<OutputSectionId>,
    pub gnu_version_d_sec: Option<OutputSectionId>,
    /// Number of Dyn entries in .dynamic (including DT_NULL).
    pub dyn_count: u64,
    /// DT_AARCH64_MEMTAG_MODE, HEAP and STACK values.
    pub memtag: Option<[bool; 3]>,
    pub memtag_globals: Option<Box<bald_aarch64_memtag::State>>,
    pub auth_relr: Option<Box<bald_aarch64_auth_relr::State>>,
}

/// Complete dynamic-link layout. Only created once both construction phases have succeeded.
#[derive(Clone)]
pub struct DynInfo {
    pub metadata: DynamicMetadata,
    pub layout: DynamicLayout,
}

/// Membership set over resolution-global indices.
///
/// Sparse sets suit few members; dense sets avoid hashing for many or densely packed globals.
/// Dense clones share their immutable membership bitmap.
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
        Self::from_bounded_slice(&indices, globals)
    }

    /// Prefer an index when its byte span is bounded by the member count.
    /// This also avoids allocating a hash table for moderately sized sets.
    pub fn from_bounded_slice(indices: &[GlobalId], globals: usize) -> Self {
        if indices.len() >= 64 && indices.len() >= globals / 2 {
            Self::dense_from_slice(indices, globals)
        } else {
            Self::from_slice(indices, globals)
        }
    }

    pub fn from_slice(indices: &[GlobalId], globals: usize) -> Self {
        if !bald_performance_policy::symbols::PRODUCTION.dense_global_set(indices.len()) {
            return Self::Sparse(indices.iter().copied().collect());
        }
        Self::dense_from_slice(indices, globals)
    }

    // Keep the dense builder's register and stack needs off the sparse path.
    #[inline(never)]
    fn dense_from_slice(indices: &[GlobalId], globals: usize) -> Self {
        // Build the shared bitmap in its final allocation, without a temporary vector that Arc conversion would allocate and copy again.
        let mut flags: std::sync::Arc<[u8]> = std::iter::repeat_n(0, globals).collect();
        let unique = std::sync::Arc::get_mut(&mut flags).expect("new global membership bitmap");
        let (groups, tail) = indices.as_chunks::<8>();
        for &[a, b, c, d, e, f, g, h] in groups {
            unique[a.index()] = 1;
            unique[b.index()] = 1;
            unique[c.index()] = 1;
            unique[d.index()] = 1;
            unique[e.index()] = 1;
            unique[f.index()] = 1;
            unique[g.index()] = 1;
            unique[h.index()] = 1;
        }
        for &index in tail {
            unique[index.index()] = 1;
        }
        Self::Dense(flags)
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
            Self::Dense(flags) => Box::new(
                flags
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &member)| member.ne(&0).then_some(GlobalId::from_usize_unchecked(index))),
            ),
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

    /// The dense table, indexed by global, for writers that fill it in
    /// parallel.
    pub fn dense_mut(&mut self) -> Option<&mut [DynamicSymbolId]> {
        match self {
            Self::Sparse(_) => None,
            Self::Dense(map) => Some(map),
        }
    }

    pub fn insert(&mut self, global: GlobalId, dynamic: DynamicSymbolId) {
        match self {
            Self::Sparse(map) => {
                map.insert(global, dynamic);
            }
            Self::Dense(map) => map[global.index()] = dynamic,
        }
    }

    /// The global's dynamic symbol, if it has one.
    #[inline]
    pub fn get(&self, global: GlobalId) -> Option<DynamicSymbolId> {
        match self {
            Self::Sparse(map) => map.get(&global).copied(),
            Self::Dense(map) => map.get(global.index()).copied(),
        }
        .filter(|value| value.get() != 0)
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
    /// Parent version names in the order emitted into the Verdaux chain.
    pub parent_name_offsets: Vec<DynStringOffset>,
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
    pub flags: u16,
    pub name: DynStringOffset,
}

const _: [(); 12] = [(); std::mem::size_of::<VersionRequirement>()];

impl DynInfo {
    /// PLT entry address for a gidx (entry 0 is PLT0).
    pub fn plt_addr(&self, outsecs: &[OutputSection], gidx: GlobalId) -> Option<u64> {
        let (section, offset) = self.plt_entry(gidx)?;
        Some((outsecs[section].addr + offset) | u64::from(self.layout.plt.entries()?.thumb))
    }

    /// The section-relative PLT entry for a gidx.
    pub fn plt_entry(&self, gidx: GlobalId) -> Option<(OutputSectionId, u64)> {
        let sections = self.layout.plt.entries()?;
        let entry = *self.metadata.plt_map.get(&gidx)?;
        Some((sections.code, sections.entry_offset(entry.get() as u64)))
    }

    /// The storage that defines an import in this image, section-relative:
    /// the PLT entry its value publishes, else its COPY slot (an offset into
    /// `.bss` or `.data.rel.ro` until symbol assignment rebases it). One
    /// query serves every consumer that substitutes it for the import:
    /// script reads and NOCROSSREFS ownership. LLD counts only storage that
    /// replaced the import (COPY, canonical PLT); GNU ld any executable PLT. A
    /// weak x86 executable import reached only by calls has no address.
    pub fn link_storage(
        &self,
        gidx: GlobalId,
        weak: bool,
        section: impl Fn(&[u8]) -> Option<OutputSectionId>,
    ) -> Option<(OutputSectionId, u64)> {
        let metadata = &self.metadata;
        let canonical = metadata.canonical_plts.contains(&gidx);
        if let Some(entry) = self.plt_entry(gidx) {
            let calls_only = weak && !metadata.shared && matches!(metadata.arch, Arch::X86_64 | Arch::X86);
            return (canonical || !(calls_only || metadata.lld || metadata.shared)).then_some(entry);
        }
        let copy = metadata.copies.iter().find(|copy| copy.global == gidx)?;
        let name: &[u8] = if copy.readonly { b".data.rel.ro" } else { b".bss" };
        let storage = if !copy.readonly { section(b".dynbss").or_else(|| section(name)) } else { section(name) };
        Some((storage?, copy.address))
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
    /// How many leading `global_syms` are `STB_LOCAL` (hidden or localized
    /// by the version script): they count toward `.symtab`'s `sh_info`.
    pub local_globals: usize,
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

const _: [(); std::mem::size_of::<(u32, u32, usize)>()] = [(); std::mem::size_of::<OutputRelocationPlan>()];

/// A completed `--emit-relocs` output section and the output section its
/// entries describe. Both identities index `Layout::sections.outsecs`.
pub struct OutputRelocationSection {
    pub section: OutputSectionId,
    pub target: OutputSectionId,
    pub entries: Vec<Rela>,
}

pub struct TargetLayout {
    /// Target architecture used for input decoding and relocations.
    pub arch: Arch,
    /// ELF machine identity; generic GNU formats emit EM_NONE.
    pub output_machine: u16,
    /// Processor-specific ELF header flags to emit (riscv64 float-ABI/RVC).
    pub e_flags: u32,
    /// The output claims the GNU ABI (some input did).
    pub osabi: u8,
    /// `-z call-nop=`: how a relaxed x86 GOT call is padded.
    pub x86_call_nop: bald_args_elf::CallNop,
    /// x86-64 GOT-load relaxation (`--no-relax` turns it off, as in GNU ld
    /// and lld).
    pub x86_relax: bool,
    pub ppc64_power10_stubs: bool,
    pub lld: bool,
    /// 32-bit ARM's relocation readings and instruction rewrites.
    pub arm: bald_args_elf::ArmOptions,
    /// 32-bit ARM's merged Tag_CPU_arch (0 when none): what its branches
    /// and thunks may use.
    pub arm_cpu_arch: u64,
    /// The merged attributes describe ARMv7-A (see `bald_arm_attributes`).
    pub arm_v7a: bool,
    /// They describe an M-profile core, which has no ARM state.
    pub arm_m_profile: bool,
}

pub struct ScriptLayout {
    pub arm_exidx_spans: Vec<(OutputSectionId, u64, u64)>,
    /// Bytes a linker script contributes directly: its data commands and the
    /// padding its fill pattern covers. Empty for every ordinary link.
    pub script_writes: Vec<ScriptWrite>,
    /// Each MEMORY region a script declared and how much of it the link
    /// spent. For `--print-memory-usage`.
    pub script_regions: Vec<MemoryRegionUsage>,
    /// The program header table a script's PHDRS command declared. When it is present the writer
    /// emits exactly this — the script decided the segments, their types and their order.
    pub script_phdrs: Option<Vec<Phdr>>,
    /// A failed ASSERT, reported once the image's sizes settle.
    pub assertion_failure: Option<Vec<u8>>,
}

/// A surviving GNU link-warning section. Both slices borrow the link-owned
/// input mapping; the symbol excludes the `.gnu.warning.` prefix.
#[derive(Clone, Copy)]
pub struct LinkWarning<'link> {
    pub symbol: &'link [u8],
    pub text: &'link [u8],
}

pub struct SectionLayout<'link> {
    pub common_sec: Option<OutputSectionId>,
    pub outsecs: Vec<OutputSection>,
    /// Output sections in address order (indices into `outsecs`).
    pub order: Vec<OutputSectionId>,
    /// placements[file][shndx]
    pub placements: Vec<&'link mut [Placement]>,
    /// See `bald_layout_bin_types::Bin::placement_candidates`.
    pub placement_candidates: Vec<Option<&'link [u32]>>,
    /// Discarded COMDAT members of debug sections -> the kept copy's
    /// member, which debug references into them resolve against.
    /// Computed on first use: only links that tombstone a debug reference
    /// pay for the scan.
    pub debug_twins: std::sync::OnceLock<bald_comdat_twins::index::TwinIndex<'link>>,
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
    pub got: std::sync::Arc<GotTable>,
    pub got_sec: Option<OutputSectionId>,
    pub got_addr: u64,
    /// The resolved PowerPC64 TOC pointer, shared by inputs and generated code.
    pub ppc64_toc: u64,
    pub ppc64_save_restore: Option<u64>,
    /// The address code means by `_GLOBAL_OFFSET_TABLE_`.
    /// On i386 this is `.got.plt` when present; other targets use `.got`.
    pub got_base: u64,
    /// Per-global byte offset of each global's `Addr` GOT slot, indexed by global index. Lets the
    /// apply pass resolve the common GOTPCREL-slot case with a single indexed load instead of
    /// re-hashing a `GotEntry` per relocation.
    pub got_addr_off_global: Vec<Option<GotOffset>>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    /// PT_INTERP can describe input bytes even without dynamic metadata.
    pub interp_phdr: Option<OutputSectionId>,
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
    /// Final layout keeps optional dynamic metadata off its inline footprint.
    /// Planning continues to own DynInfo directly until this boundary.
    pub info: Option<Box<DynInfo>>,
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

/// Authenticated data sites exist only in links containing PAuth data pointers.
pub type AuthDataSites = Vec<(bald_input_types::FileId, Vec<SectionRelocationId>)>;

// Preserve the existing hot offsets when the call-route enum changes niches.
#[cfg_attr(all(target_os = "linux", target_arch = "x86_64"), repr(C))]
pub struct RelocationLayout {
    /// `--emit-relocs`: the relocation sections to write.
    pub emit_relocs: Vec<OutputRelocationSection>,
    /// Per file: (section, relocation index) of every abs64 relocation in
    /// scanned (placed, allocated) sections; the dynamic-relocation
    /// emitters walk this instead of every relocation in the link.
    pub abs64_sites: std::sync::Arc<Vec<Vec<SectionRelocationId>>>,
    /// Final per-global relocation classification flags. In particular,
    /// `GF_BASE_REL` incorporates the import/copy/PLT and preemption decisions,
    /// so dynamic counting and emission need one dense load per target.
    pub global_flags: Vec<u8>,
    /// AArch64 range-extension thunks.
    pub veneers: Vec<bald_layout_records::Veneer>,
    /// Redirect map for out-of-range branches: branch-site address → veneer.
    pub veneer_route: bald_veneer_routes::calls::CallRoutes,
    /// Instructions moved out of line for the Cortex-A53 errata, by site.
    pub erratum_patches: Vec<bald_aarch64_errata_types::Patch>,
    /// Per file: relocated jumps that branch chaining will resolve.
    pub jump_sites: Vec<Vec<SectionRelocationId>>,
    /// Final destinations of immutable unconditional branch chains.
    pub branch_routes: bald_veneer_routes::VeneerRoutes,
    /// `.relr.dyn`'s encoded entries, once layout has made them fit.
    pub relr: Option<Vec<u64>>,
    /// Instruction deletions, applied when copying section bytes and
    /// when mapping symbol values / relocation offsets. Empty otherwise.
    pub deletions: Deletions,
    pub x86_jump_flips: FxHashMap<InputSectionId, X86JumpFlip>,
    pub auth_data_sites: Option<Box<AuthDataSites>>,
}

pub struct ImageLayout {
    /// Normal paging policy, independent of an explicitly one-byte max page.
    pub paged: bool,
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
    pub noinhibit_exec: bool,
    /// PT_GNU_STACK's p_memsz (`-z stack-size=N`); None: `-z nognustack`.
    pub gnu_stack: Option<u64>,
    pub s390_pgste: bool,
    /// `-z dead-reloc-in-nonalloc=GLOB=VALUE` rules, in order.
    pub dead_reloc: Vec<(String, u64)>,
    /// p_align for LOAD segments; 1 under `-N`/`-n`.
    pub load_align: u64,
    /// A PT_PHDR when a LOAD maps the headers: with PT_INTERP under GNU ld, whenever they are loaded under lld.
    pub phdr: bool,
    /// `--filler`: the byte for file gaps between sections.
    pub filler: Option<u8>,
    /// `--incremental`, and whether executable `.text` sections sit in growth slots.
    pub incremental: bool,
    pub slots: bool,
}

pub struct SymbolLayout<'link> {
    /// Fully resolved symbol values for every file: values[file][sym_idx].
    pub values: Vec<&'link [SymbolValue]>,
    /// Static output symbols fused into the final value-assignment scans.
    pub symtab: SymtabPlan<'link>,
    /// Per-symbol merge/discard facts from `bald_input_types::symbol_flags`.
    /// One byte per symbol, computed during value assignment.
    pub symbol_flags: Vec<&'link [u8]>,
    /// A thunk-planning layout left the locals of inputs that
    /// `bald_layout_local_value::eligible` admits unvalued (and their flags
    /// zero): ask `bald_layout_local_value::value` for them.
    pub lazy_locals: bool,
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
    pub package: Option<MetadataSection<Vec<u8>>>,
    /// `.note.android.memtag` and the descriptor the loader reads.
    pub memtag: Option<MetadataSection<u32>>,
    /// Merged `.note.gnu.property` and its `(pr_type, value)` contents.
    pub gnu_property: Option<MetadataSection<Vec<bald_layout_records::GnuProperty>>>,
    /// Merged RISC-V file attributes and their synthetic output section.
    pub riscv_attributes: Option<MetadataSection<Vec<u8>>>,
    /// ARM code generation uses merged requirements even when LLD emits raw attributes.
    pub arm_attributes: Option<bald_arm_attributes::Summary>,
    /// The merged `.sframe` table, written once addresses are known.
    pub sframe: Option<MetadataSection<bald_sframe::Plan>>,
    /// The merged output promises IBT (x86) or BTI (AArch64), so every stub
    /// needs a landing pad.
    pub landing_pads: bool,
}

impl MetadataLayout {
    pub fn arm_thumb(&self, arch: Arch) -> bool {
        arch.is_arm() && self.arm_attributes.is_some_and(|attributes| attributes.thumb_only)
    }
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

/// `--build-id=sha256`'s descriptor, a real SHA-256 of the output.
pub const SHA256_BUILD_ID_LEN: usize = 32;

/// Address of the ELF header when an actual LOAD covers its file bytes.
pub fn loaded_header_address(headers: Option<&[Phdr]>, segments: &[Segment], word_size: u64) -> Option<u64> {
    let size = if word_size == 8 { 64 } else { 52 };
    if let Some(headers) = headers {
        headers
            .iter()
            .find(|p| p.p_type == bald_elf_types::PT_LOAD && p.p_offset == 0 && p.p_filesz >= size)
            .map(|p| p.p_vaddr)
    } else {
        segments.iter().find(|p| p.offset == 0 && p.filesz >= size).map(|p| p.vaddr)
    }
}
