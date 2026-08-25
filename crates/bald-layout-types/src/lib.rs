//! Layout data model shared by the binning, dynamic-shape, address, and
//! output crates: output sections, placements, GOT/IPLT tables, DynInfo,
//! the merged-fragment maps, and the final Layout.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::*;

pub const BASE_ADDR: u64 = 0x40_0000;
pub const PAGE: u64 = 0x1000;
/// aarch64 variant-1 TLS reserves a two-word thread control block between
/// the thread pointer and the first static TLS block.
pub const TCB_SIZE_AARCH64: u64 = 16;
pub const EHDR_SIZE: u64 = 64;
pub const PHDR_SIZE: u64 = 56;
pub const SHDR_SIZE: u64 = 64;

/// The same three, and the symbol entry, at the width the target writes.
///
/// bald lays out and computes in 64 bits whatever the target is; these are
/// the sizes of what actually reaches the file, which is where the two
/// classes differ. Keeping them as functions of the architecture — rather
/// than a second set of constants — means a 32-bit link cannot silently use
/// a 64-bit size somewhere the compiler would not notice.
pub const fn ehdr_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 52 } else { EHDR_SIZE }
}
pub const fn phdr_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 32 } else { PHDR_SIZE }
}
pub const fn shdr_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 40 } else { SHDR_SIZE }
}
pub const fn sym_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 16 } else { 24 }
}

pub const DROPPED: u32 = u32::MAX;
/// Placement marker for input .eh_frame sections: they are not copied
/// wholesale but rebuilt fragment by fragment (see eh_frame.rs).
pub const EH_FRAME_SEC: u32 = u32::MAX - 1;
/// Placement marker for SHF_MERGE sections: contents deduplicate at
/// fragment granularity; addresses go through Layout::merge maps.
pub const MERGE_SEC: u32 = u32::MAX - 2;

/// A relocation root for one input fragment of an SHF_MERGE section.
///
/// Section GC discovers these while it is already streaming relocations.
/// The source pair is retained until binning so COMDAT/GC/ICF-discarded
/// relocation sites can be filtered against the final placements.
#[derive(Clone, Copy)]
pub struct MergeRoot {
    /// Owning file for both the relocation site and local target symbol.
    pub file: u32,
    pub source_section: u32,
    pub target_section: u32,
    pub offset: u32,
}

#[derive(Clone, Copy)]
pub struct Placement {
    /// Index into `Layout::outsecs`, or `DROPPED`.
    pub out_sec: u32,
    /// Byte offset within the output section.
    pub offset: u64,
}

/// riscv64 linker relaxation removes instruction bytes from sections (an
/// `auipc+jalr` call collapses to `jal`, a `lui+addi` pair to a
/// gp-relative `addi`, and R_RISCV_ALIGN padding shrinks to the minimum).
/// This records, per input section, the byte ranges deleted — sorted, non
/// overlapping — so every symbol value, relocation offset, and copied byte
/// downstream maps through the same view. Empty for every non-relaxed
/// section (and every x86-64/aarch64 link), where all maps are the identity.
/// A section's deletions: sorted `(start offset, byte count)` ranges, plus a
/// prefix sum `cum` where `cum[k]` is the total bytes deleted by `dels[..k]`.
/// The prefix sum lets `remap` binary-search instead of scanning every deletion
/// on every relocation (a large relaxed section has thousands of both).
#[derive(Clone, PartialEq, Eq)]
pub struct SectionDels {
    pub dels: Vec<(u32, u32)>,
    /// Input offsets of the low-part instructions whose high part was
    /// deleted, each with the base register it now reads from: `gp` (x3) for
    /// a small-data access, `tp` (x4) for a thread-local one. Sorted by
    /// offset. Empty unless riscv64 relaxation rewrote such an access.
    pub rebase: Vec<(u32, u8)>,
    cum: Vec<u32>,
}

impl SectionDels {
    pub fn new(dels: Vec<(u32, u32)>) -> Self {
        Self::with_rebase(dels, Vec::new())
    }

    pub fn with_rebase(dels: Vec<(u32, u32)>, rebase: Vec<(u32, u8)>) -> Self {
        let mut cum = Vec::with_capacity(dels.len() + 1);
        let mut acc = 0u32;
        cum.push(0);
        for &(_, c) in &dels {
            acc += c;
            cum.push(acc);
        }
        SectionDels { dels, rebase, cum }
    }

    /// Whether a deletion begins exactly at `off` — i.e. whether the
    /// instruction that was there is gone.
    #[inline]
    pub fn deleted_at(&self, off: u64) -> bool {
        self.dels
            .binary_search_by_key(&(off as u32), |&(o, _)| o)
            .is_ok()
    }

    /// Whether relaxation left this relocation site with nothing an emitted
    /// record could describe: the instruction was deleted, or it now reads
    /// from `gp`/`tp` and no relocation type spells that. GNU ld writes
    /// R_RISCV_NONE over such records; bald leaves them out, so every record
    /// it emits describes the image.
    #[inline]
    pub fn erased(&self, off: u64) -> bool {
        self.deleted_at(off) || self.rebased(off).is_some()
    }

    /// The base register the low part at input offset `off` now reads from,
    /// if relaxation rebased it.
    #[inline]
    pub fn rebased(&self, off: u64) -> Option<u8> {
        if self.rebase.is_empty() {
            return None;
        }
        self.rebase
            .binary_search_by_key(&(off as u32), |&(o, _)| o)
            .ok()
            .map(|i| self.rebase[i].1)
    }

    /// Output offset of the input byte at `off` within this section. Binary
    /// searches the deletions ending at/before `off` and reads the prefix sum.
    /// Use this in a per-relocation loop after resolving the section once, to
    /// avoid repeating the `(file, shndx)` map lookup that `Deletions::remap`
    /// does on every call.
    #[inline]
    pub fn remap(&self, off: u64) -> u64 {
        let k = self
            .dels
            .partition_point(|&(o, c)| o as u64 + c as u64 <= off);
        off - self.cum[k] as u64
    }
}

#[derive(Default, Clone, PartialEq)]
pub struct Deletions {
    /// (file, shndx) → this section's deletions.
    pub map: FxHashMap<(u32, u32), SectionDels>,
}

impl Deletions {
    /// Output offset of an input byte at `off`: subtract every deletion that
    /// ends at or before it. Bytes inside a deleted range never survive to be
    /// referenced (deletions cover only removed instruction tails). Deletions
    /// are sorted and non-overlapping, so `o + c` is monotonic — binary-search
    /// the count of deletions ending at/before `off` and read the prefix sum.
    /// Inline: on every non-relaxed link this is one load and a branch, and
    /// it runs once per section symbol in layout.
    #[inline]
    pub fn remap(&self, file: u32, shndx: u32, off: u64) -> u64 {
        // No relaxation (every x86-64/aarch64 link): identity, no map lookup.
        if self.map.is_empty() {
            return off;
        }
        match self.map.get(&(file, shndx)) {
            Some(sd) => sd.remap(off),
            None => off,
        }
    }
    /// This section's deletions, or `None` when it has none (including every
    /// non-relaxed link). Resolve once, then call `SectionDels::remap` per
    /// relocation to skip the repeated map lookup.
    #[inline]
    pub fn section(&self, file: u32, shndx: u32) -> Option<&SectionDels> {
        self.map.get(&(file, shndx))
    }
    /// Total bytes removed from a section (its output size shrinks by this).
    pub fn total(&self, file: u32, shndx: u32) -> u64 {
        if self.map.is_empty() {
            return 0;
        }
        self.map
            .get(&(file, shndx))
            .map(|sd| *sd.cum.last().unwrap_or(&0) as u64)
            .unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    /// Whether a deletion begins exactly at `off` — used to tell whether a
    /// call's `jalr` was removed (i.e. the call relaxed to `jal`).
    pub fn deleted_at(&self, file: u32, shndx: u32, off: u64) -> bool {
        self.map.get(&(file, shndx)).is_some_and(|sd| {
            sd.dels
                .binary_search_by_key(&(off as u32), |&(o, _)| o)
                .is_ok()
        })
    }
    /// A section's relaxed byte image: `input` with every deleted range
    /// removed. Returns `input` unchanged (borrowed) when nothing is deleted.
    /// Inline so the per-copy-job call collapses to the `is_empty` test on
    /// every non-relaxed (x86-64/aarch64) link.
    #[inline]
    pub fn relaxed<'a>(
        &self,
        file: u32,
        shndx: u32,
        input: &'a [u8],
    ) -> std::borrow::Cow<'a, [u8]> {
        if self.map.is_empty() {
            return std::borrow::Cow::Borrowed(input);
        }
        let Some(sd) = self.map.get(&(file, shndx)) else {
            return std::borrow::Cow::Borrowed(input);
        };
        let mut out = Vec::with_capacity(input.len());
        let mut pos = 0usize;
        for &(o, c) in &sd.dels {
            out.extend_from_slice(&input[pos..o as usize]);
            pos = (o + c) as usize;
        }
        out.extend_from_slice(&input[pos..]);
        std::borrow::Cow::Owned(out)
    }
}

pub struct OutputSection {
    pub name: &'static [u8],
    pub flags: u64,
    pub sh_type: u32,
    pub align: u64,
    pub size: u64,
    /// Fixed record size for SHF_MERGE inputs. Only a relocatable output
    /// carries it forward: a final link has already done the merging, so it
    /// emits zero the way GNU ld does.
    pub entsize: u64,
    /// Assigned virtual address.
    pub addr: u64,
    /// Assigned LOAD address — where the image is loaded, as opposed to
    /// where it runs. The two differ only when a linker script gives the
    /// section an `AT` address: firmware runs `.data` from RAM but is
    /// flashed with it sitting after `.text` in ROM. Equal to `addr`
    /// everywhere else.
    pub lma: u64,
    /// Assigned file offset (for NOBITS: position where it would start).
    pub offset: u64,
    pub rank: u32,
}

impl OutputSection {
    pub fn is_nobits(&self) -> bool {
        self.sh_type == SHT_NOBITS
    }
    pub fn perm(&self) -> u32 {
        let mut p = PF_R;
        if self.flags & SHF_WRITE != 0 {
            p |= PF_W;
        }
        if self.flags & SHF_EXECINSTR != 0 {
            p |= PF_X;
        }
        p
    }
}

pub struct Segment {
    pub flags: u32,
    /// Range of `Layout::order` covered by this segment.
    pub first: usize,
    pub last: usize,
    pub vaddr: u64,
    /// p_paddr: the load address of the segment's first section. Equal to
    /// `vaddr` unless a script's `AT` moved it.
    pub paddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum GotTarget {
    Global(u32),     // index into resolution.globals
    Local(u32, u32), // (file, symbol index)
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
    pub fn size(self, word: u64) -> u64 {
        match self {
            GotEntry::Addr(_) | GotEntry::TpOff(_) => word,
            GotEntry::TlsIndex(_) | GotEntry::TlsLdIndex | GotEntry::TlsDesc(_) => word * 2,
        }
    }
}

#[derive(Default)]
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

impl GotTable {
    pub fn new(arch: bald_elf::Arch) -> GotTable {
        GotTable {
            word: arch.word_size(),
            ..Default::default()
        }
    }
    pub fn add(&mut self, entry: GotEntry) {
        if let std::collections::hash_map::Entry::Vacant(e) = self.offsets.entry(entry) {
            e.insert(self.size);
            self.entries.push((entry, self.size));
            self.size += entry.size(self.word);
        }
    }
    /// Byte offset of an entry recorded during the scan. Panics on a missing
    /// entry: the scan and apply passes must agree exactly.
    pub fn offset_of(&self, entry: GotEntry) -> u64 {
        self.offsets[&entry]
    }
    /// Per-global byte offset of each global's `Addr` slot, indexed by global
    /// index (`u32::MAX` where a global has no `Addr` slot). Built once from
    /// the entry list so the apply pass can skip the per-relocation hash lookup
    /// for the common GOTPCREL-slot case.
    pub fn global_addr_offsets(&self, num_globals: usize) -> Vec<u32> {
        let mut v = vec![u32::MAX; num_globals];
        for (entry, off) in &self.entries {
            if let GotEntry::Addr(GotTarget::Global(g)) = entry {
                v[*g as usize] = *off as u32;
            }
        }
        v
    }
}

/// IFUNC canonical-address table: every referenced STT_GNU_IFUNC symbol gets
/// a 16-byte .iplt stub jumping through a writable .igot slot, patched at
/// startup by libc processing the R_X86_64_IRELATIVE records in .rela.iplt.
#[derive(Default)]
pub struct IpltTable {
    pub slots: FxHashMap<GotTarget, u32>,
    pub keys: Vec<GotTarget>,
}

impl IpltTable {
    pub fn add(&mut self, key: GotTarget) {
        let n = self.keys.len() as u32;
        if let std::collections::hash_map::Entry::Vacant(e) = self.slots.entry(key) {
            e.insert(n);
            self.keys.push(key);
        }
    }
}

pub const IPLT_ENTRY_SIZE: u64 = 16;
pub const PLT_ENTRY_SIZE: u64 = 16;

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
}

/// Everything the dynamic executable machinery needs: import tables, string
/// blobs, and the synthetic section ids. Present iff DSOs are on the link
/// line.
pub struct DynInfo {
    /// Target architecture (PLT encoding, dynamic reloc types).
    pub arch: Arch,
    /// Building a shared library (affects preemption: an import's address is
    /// never baked in as a canonical-PLT/COPY value; it is left to a symbolic
    /// dynamic relocation for pointer equality across the process).
    pub shared: bool,
    /// Exports of this shared library that a loaded definition may interpose
    /// (empty for executables and under -Bsymbolic): references to them stay
    /// loader-mediated exactly like DSO imports.
    pub preemptible: GlobalSet,
    /// DT_FLAGS value (DF_BIND_NOW | DF_SYMBOLIC | DF_STATIC_TLS); 0 = omit.
    pub dt_flags: u64,
    /// DT_FLAGS_1. DF_1_PIE for a main program, DF_1_NOW alongside
    /// DF_BIND_NOW; zero means the tag is not emitted at all.
    pub dt_flags_1: u64,
    /// How many R_*_RELATIVE entries lead `.rela.dyn` (DT_RELACOUNT). The
    /// loader trusts this count to run that many entries through a tight
    /// relative-only loop, so they must be emitted FIRST and the count must
    /// be exact.
    pub relacount: u64,
    /// gidx per PLT entry, in slot order (entry i sits after PLT0).
    pub plt_syms: Vec<u32>,
    pub plt_map: FxHashMap<u32, u32>,
    /// gidx whose PLT entry an executable publishes as the symbol's dynamic
    /// value (the canonical-PLT protocol). Only imports whose *address* is
    /// taken qualify: to the loader an undefined symbol carrying a non-zero
    /// value is a definition, so publishing one for an ordinary call hands
    /// every other object in the process this executable's stub.
    pub canonical_plts: GlobalSet,
    /// gidx whose GOT slot holds 0 and gets an R_X86_64_GLOB_DAT.
    pub glob_dat: Vec<u32>,
    /// (gidx, assigned .bss address) per R_X86_64_COPY.
    pub copies: Vec<(u32, u64)>,
    /// gidx per exported defined global (shared libraries): DEFINED dynsym
    /// entries at the tail. Empty for executables.
    pub exports: Vec<u32>,
    /// gidx per import needing only a bare UNDEF dynsym entry (target of a
    /// symbolic R_X86_64_64 in a shared library).
    pub abs_imports: Vec<u32>,
    /// gidx per dynsym entry (dynsym index = position + 1).
    pub dynsyms: Vec<u32>,
    /// Sparse (type, size) corrections for undefined dynsyms whose actual
    /// retained provider differs from resolution's first DSO, or whose type
    /// comes only from a retained direct DSO reference.
    pub dynsym_undef_overrides: FxHashMap<u32, (u8, u64)>,
    /// Optional (SysV ELF hash, GNU hash) cache per non-null dynsym entry,
    /// including copy aliases. Large export tables build it while appending
    /// dynstr; ordinary dynamic links leave it empty.
    pub dynsym_hashes: Vec<(u32, u32)>,
    /// Dynsym index by global index. Ordinary links retain the sparse map;
    /// huge export tables use a dense vector to avoid building a second
    /// six-figure hash table.
    pub dynsym_map: DynsymMap,
    pub dynstr: Vec<u8>,
    /// Dynstr offset per entry in `dynsyms`, in the same order.
    pub dynsym_name_offs: Vec<u32>,
    /// dynstr offsets of DT_NEEDED sonames.
    pub needed_off: Vec<u32>,
    /// Extra dynsym entries for DSO-side aliases of copy-relocated symbols
    /// (same address in the DSO ⇒ same copy in .bss): (dynstr name offset,
    /// copy index into `copies`, sym_type, size).
    pub copy_aliases: Vec<(u32, u32, u8, u64)>,
    pub interp_sec: Option<u32>,
    /// dynstr offset of DT_SONAME (shared libraries with -soname).
    pub soname_off: Option<u32>,
    /// dynstr offset of DT_RUNPATH (-rpath), if any.
    pub runpath_off: Option<u32>,
    /// dynstr offsets of DT_AUDIT/DT_DEPAUDIT and of each DT_FILTER /
    /// DT_AUXILIARY: names the loader acts on, in the order given.
    pub audit_off: Option<u32>,
    pub depaudit_off: Option<u32>,
    pub filter_offs: Vec<u32>,
    pub auxiliary_offs: Vec<u32>,
    pub dynsym_sec: u32,
    pub dynstr_sec: u32,
    pub hash_sec: Option<u32>,
    pub gnu_hash_sec: Option<u32>,
    /// .dynsym index of the first exported (hashed) symbol; imports precede it.
    pub gnu_hash_symoffset: u32,
    /// Number of exported symbols in .gnu.hash (copies + aliases).
    pub gnu_hash_nexports: u32,
    pub rela_dyn_sec: Option<u32>,
    pub relr_dyn_sec: Option<u32>,
    pub rela_plt_sec: Option<u32>,
    pub plt_sec: Option<u32>,
    pub got_plt_sec: Option<u32>,
    pub dynamic_sec: u32,
    /// Init/fini sections for DT_INIT/DT_FINI/DT_INIT_ARRAY/DT_FINI_ARRAY.
    pub init_sec: Option<u32>,
    pub fini_sec: Option<u32>,
    /// -init/-fini symbol overriding the section address (defined symbols
    /// only; the writer resolves the value from the resolution).
    pub init_name: Option<Vec<u8>>,
    pub fini_name: Option<Vec<u8>>,
    pub init_array_sec: Option<u32>,
    pub fini_array_sec: Option<u32>,
    /// Symbol versioning. versym has one u16 per .dynsym entry (incl. null);
    /// verneeds groups needed versions by DSO. Empty when no import carries a
    /// version.
    pub versym: Vec<u16>,
    pub verneeds: Vec<VerNeed>,
    /// Version definitions from --version-script (export side). Includes the
    /// base (filename) version at index 1 when any named version exists.
    pub verdefs: Vec<VerDef>,
    pub gnu_version_sec: Option<u32>,
    pub gnu_version_r_sec: Option<u32>,
    pub gnu_version_d_sec: Option<u32>,
    /// Number of Dyn entries in .dynamic (including DT_NULL).
    pub dyn_count: u64,
}

/// Membership set over resolution-global indices.
///
/// Ordinary dynamic links retain sparse sets. Large shared libraries can
/// carry hundreds of thousands of exports or preemptible definitions; a hash
/// table for almost every global is slower and much larger than one dense
/// membership byte. Dense clones share that immutable bitmap.
#[derive(Clone)]
pub enum GlobalSet {
    Sparse(FxHashSet<u32>),
    Dense(std::sync::Arc<[u8]>),
}

impl Default for GlobalSet {
    fn default() -> Self {
        Self::Sparse(FxHashSet::default())
    }
}

impl GlobalSet {
    pub fn from_indices(indices: Vec<u32>, globals: usize) -> Self {
        if indices.len() < 4_096 {
            return Self::Sparse(indices.into_iter().collect());
        }
        let mut flags = vec![0; globals];
        for &index in &indices {
            flags[index as usize] = 1;
        }
        Self::Dense(flags.into())
    }

    pub fn from_slice(indices: &[u32], globals: usize) -> Self {
        if indices.len() < 4_096 {
            return Self::Sparse(indices.iter().copied().collect());
        }
        let mut flags = vec![0; globals];
        for &index in indices {
            flags[index as usize] = 1;
        }
        Self::Dense(flags.into())
    }

    #[inline]
    pub fn contains(&self, index: &u32) -> bool {
        match self {
            Self::Sparse(set) => set.contains(index),
            Self::Dense(flags) => flags[*index as usize] != 0,
        }
    }

    pub fn iter(&self) -> Box<dyn Iterator<Item = u32> + '_> {
        match self {
            Self::Sparse(set) => Box::new(set.iter().copied()),
            Self::Dense(flags) => Box::new(
                flags
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &member)| member.ne(&0).then_some(index as u32)),
            ),
        }
    }
}

pub enum DynsymMap {
    Sparse(FxHashMap<u32, u32>),
    Dense(Vec<u32>),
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
        *self = Self::Dense(vec![0; globals]);
    }

    pub fn insert(&mut self, gidx: u32, dynidx: u32) {
        match self {
            Self::Sparse(map) => {
                map.insert(gidx, dynidx);
            }
            Self::Dense(map) => map[gidx as usize] = dynidx,
        }
    }

    #[inline]
    pub fn index(&self, gidx: u32) -> u32 {
        let value = match self {
            Self::Sparse(map) => map[&gidx],
            Self::Dense(map) => map[gidx as usize],
        };
        debug_assert_ne!(value, 0, "global is missing from dynsym");
        value
    }
}

/// One .gnu.version_d (Verdef) record we define for our own exports.
pub struct VerDef {
    /// Assigned version index (1 = base, 2.. = named nodes).
    pub ndx: u16,
    pub flags: u16,
    /// dynstr offset of the version name.
    pub name_off: u32,
    /// ELF hash of the version name (vd_hash).
    pub hash: u32,
    /// Parent version's name dynstr offset, if this node inherits one.
    pub parent_name_off: Option<u32>,
}

/// One .gnu.version_r (Verneed) entry: a DSO and the versions we need from it.
pub struct VerNeed {
    pub soname_off: u32,
    /// (version hash, assigned index, version-name dynstr offset) per version.
    pub auxes: Vec<(u32, u16, u32)>,
}

impl DynInfo {
    /// PLT entry address for a gidx (entry 0 is PLT0).
    pub fn plt_addr(&self, outsecs: &[OutputSection], gidx: u32) -> u64 {
        let sec = &outsecs[self.plt_sec.unwrap() as usize];
        sec.addr + self.arch.plt0_size() + self.plt_map[&gidx] as u64 * PLT_ENTRY_SIZE
    }
    /// .got.plt slot address for PLT entry i (3 reserved slots first).
    #[allow(dead_code)]
    pub fn got_plt_slot(&self, outsecs: &[OutputSection], i: u64) -> u64 {
        outsecs[self.got_plt_sec.unwrap() as usize].addr + (3 + i) * 8
    }
}

/// PT_TLS segment description.
#[derive(Clone, Copy)]
pub struct TlsInfo {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// Final static-symbol records gathered while layout already has each input
/// symbol and placement hot. The writer assigns string offsets and scatters
/// these records directly into the output mapping.
pub type SymChunk = &'static [(Sym, &'static [u8])];

#[derive(Default)]
pub struct SymtabPlan {
    pub local_chunks: Vec<SymChunk>,
    pub global_syms: Vec<(Sym, &'static [u8])>,
    /// Patch-support origins, populated only while incremental recording is
    /// active: input indices parallel to local chunks and global records.
    pub local_idxs: Vec<&'static [u32]>,
    pub global_origins: Vec<Option<(u32, u32)>>,
}

pub struct Layout {
    /// Target architecture (drives relocation application and e_machine).
    pub arch: Arch,
    /// Bytes a linker script contributes directly: its data commands and the
    /// padding its fill pattern covers. Empty for every ordinary link.
    pub script_writes: Vec<ScriptWrite>,
    /// Each MEMORY region a script declared and how much of it the link
    /// spent: (name, origin, length, used). For `--print-memory-usage`.
    pub script_regions: Vec<(String, u64, u64, u64)>,
    /// `--emit-relocs`: the relocation sections to write, as (output
    /// section index, target section index, entries).
    pub emit_relocs: Vec<(u32, u32, Vec<Rela>)>,
    /// The program header table a script's PHDRS command declared. When it
    /// is present the writer emits exactly this — the script decided the
    /// segments, their types and their order.
    pub script_phdrs: Option<Vec<Phdr>>,
    /// Processor-specific ELF header flags to emit (riscv64 float-ABI/RVC).
    pub e_flags: u32,
    /// The output claims the GNU ABI (some input did).
    pub gnu_osabi: bool,
    pub outsecs: Vec<OutputSection>,
    /// Output sections in address order (indices into `outsecs`).
    pub order: Vec<u32>,
    /// placements[file][shndx]
    pub placements: Vec<&'static mut [Placement]>,
    /// --icf: sections folded into a representative. Their placements
    /// ALIAS the representative's (symbol values resolve there), so the
    /// copy-job builder must skip them — the representative writes the
    /// bytes once.
    pub icf_folded: rustc_hash::FxHashSet<(u32, u32)>,
    pub segments: Vec<Segment>,
    pub got: GotTable,
    pub got_sec: Option<u32>,
    pub got_addr: u64,
    /// The address code means by `_GLOBAL_OFFSET_TABLE_`.
    ///
    /// On i386 that is `.got.plt`, not `.got`: the psABI reserves the first
    /// three words of the table the PLT reads for the loader, and every PIC
    /// stub addresses its slot as an offset from there — so `.got` sits
    /// immediately below it and its entries are reached at NEGATIVE offsets.
    /// Everywhere else it is `.got` itself.
    pub got_base: u64,
    /// Per-global byte offset of each global's `Addr` GOT slot (or `u32::MAX`
    /// when it has none), indexed by global index. Lets the apply pass resolve
    /// the common GOTPCREL-slot case with a single indexed load instead of
    /// re-hashing a `GotEntry` per relocation.
    pub got_addr_off_global: Vec<u32>,
    pub eh: EhFrames,
    pub eh_sec: Option<u32>,
    pub eh_hdr_sec: Option<u32>,
    /// Fragment maps for SHF_MERGE inputs, indexed by the corresponding
    /// MERGE_SEC placement's otherwise-unused `offset` field.
    pub merge: Vec<FragMap>,
    /// Input keys parallel to `merge`, for whole-map iteration in the writer.
    pub merge_inputs: Vec<(u32, u32)>,
    /// For large SHF_MERGE populations, unique fragments in the exact order
    /// the content shards assigned their output offsets. Each group streams
    /// one contiguous shard of one output section; small links leave this
    /// empty and use the fragment maps directly.
    pub merge_writes: Vec<MergeWriteGroup>,
    #[allow(dead_code)] // consumers arrive with dynamic-linking support
    pub iplt: IpltTable,
    #[allow(dead_code)]
    pub iplt_addr: u64,
    #[allow(dead_code)]
    pub igot_addr: u64,
    /// Raw resolver addresses, parallel to iplt.keys.
    pub iplt_resolvers: Vec<u64>,
    /// Per file: (section, relocation index) of every abs64 relocation in
    /// scanned (placed, allocated) sections; the dynamic-relocation
    /// emitters walk this instead of every relocation in the link.
    pub abs64_sites: Vec<Vec<(u32, u32)>>,
    /// Final per-global relocation classification flags. In particular,
    /// `GF_BASE_REL` incorporates the import/copy/PLT and preemption decisions,
    /// so dynamic counting and emission need one dense load per target.
    pub global_flags: Vec<u8>,
    pub iplt_sec: Option<u32>,
    pub igot_sec: Option<u32>,
    pub rela_iplt_sec: Option<u32>,
    pub dynamic: Option<DynInfo>,
    pub tls: Option<TlsInfo>,
    /// x86-64 thread pointer for the executable's TLS block: TP points just
    /// past the (aligned) end of the block; variables sit at negative
    /// offsets. 0 when there is no TLS.
    pub tp_addr: u64,
    /// riscv64's `__global_pointer$`, when the link defines it: the anchor a
    /// gp-relative access is measured from. `None` on every other target,
    /// and on a riscv link where nothing set the register up.
    pub gp_addr: Option<u64>,
    /// Image base address (0 for PIE).
    pub base: u64,
    /// Loadable-segment alignment (-z max-page-size; default PAGE).
    pub page: u64,
    pub pie: bool,
    /// End of segment data in the file (section header table goes after).
    pub file_data_end: u64,
    pub phnum: u64,
    /// Fully resolved symbol values for every file: values[file][sym_idx].
    pub values: Vec<&'static [u64]>,
    /// Static output symbols fused into the final value-assignment scans.
    pub symtab: SymtabPlan,
    /// merge_sym[file][sym_idx]: the symbol is a section symbol pointing into a
    /// SHF_MERGE output section, so the apply pass must remap S+A through the
    /// fragment table. Precomputed to keep that per-relocation test to one load.
    pub merge_sym: Vec<&'static [bool]>,
    /// Large fragment populations are dominated by merge-section-symbol
    /// relocations, so their apply loop can test the marker before loading a
    /// symbol value that would immediately be overwritten.
    pub many_merge_frags: bool,
    pub entry_addr: u64,
    /// Whether the output requests an executable stack (PT_GNU_STACK PF_X).
    pub stack_exec: bool,
    /// .note.gnu.build-id section, if --build-id was requested.
    /// Output sections that carry SHF_LINK_ORDER, with the output section
    /// their `sh_link` names: (section, target).
    pub link_order_targets: Vec<(u32, u32)>,
    /// PT_NOTE segments: (file offset, address, size, alignment). One per
    /// run of allocated note sections that sit together and agree on
    /// alignment — a note is only reachable through one of these.
    pub note_segs: Vec<(u64, u64, u64, u64)>,
    /// -z nosectionheader: the output carries no section header table.
    pub no_section_headers: bool,
    /// `-z stack-size=N`: PT_GNU_STACK's p_memsz.
    pub stack_size: u64,
    /// p_align for the LOAD segments: the page size normally, 1 under
    /// `-N`/`-n`, where the point is that nothing is page-separated.
    pub load_align: u64,
    pub build_id_sec: Option<u32>,
    /// .note.package section, if --package-metadata was given, and the JSON
    /// it carries.
    pub package_note_sec: Option<u32>,
    /// `.note.android.memtag`, when `--android-memtag-mode` asked for one.
    pub memtag_note_sec: Option<u32>,
    /// The descriptor that note carries.
    pub memtag_bits: u32,
    /// `--use-android-relr-tags`.
    pub android_relr_tags: bool,
    /// `--no-gnu-unique` clears this.
    pub gnu_unique: bool,
    pub package_metadata: Option<String>,
    /// The build-id descriptor to write into that section (kind + length).
    pub build_id: Option<bald_args::BuildId>,
    /// Merged .note.gnu.property section and its (pr_type, value) contents.
    pub gnu_property_sec: Option<u32>,
    pub gnu_properties: Vec<(u32, u32)>,
    /// Merged RISC-V file attributes and their synthetic output section.
    pub riscv_attributes_sec: Option<u32>,
    pub riscv_attributes: Option<Vec<u8>>,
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
    /// riscv64 relaxation deletions, applied when copying section bytes and
    /// when mapping symbol values / relocation offsets. Empty otherwise.
    pub deletions: Deletions,
    /// aarch64 range-extension thunks: (veneer address, ultimate target). The
    /// writer emits an adrp/add/br stub at each address; empty unless a
    /// CALL26/JUMP26 target lands beyond the ±128 MB branch range.
    pub veneers: Vec<(u64, u64)>,
    /// Redirect map for out-of-range branches: branch-site address → the
    /// veneer address the CALL26/JUMP26 should target instead of the symbol.
    pub veneer_route: FxHashMap<u64, u64>,
}

/// Sentinel for Definition::DeferredUndef symbol values: any relocation that
/// actually consumes this value (i.e. wasn't relaxed away) is an error.
pub const DEFERRED_VALUE: u64 = u64::MAX;

/// Length of the build-id descriptor in bytes (160-bit, like GNU ld's sha1).
pub const BUILD_ID_LEN: usize = 20;

/// Where each fragment of one input SHF_MERGE section landed:
/// (input offset, output offset within outsec, length), sorted by input
/// offset.
/// One fragment of a mergeable input section: where it came from, where the
/// deduplicated copy lives, and whether this input is the one that first
/// defined it (the owner writes the output bytes; duplicates write nothing).
#[derive(Clone, Copy, bytemuck::Zeroable)]
pub struct MergeFrag {
    pub in_off: u32,
    pub out_off: u32,
    pub len: u32,
    pub owned: bool,
}

/// One already-deduplicated SHF_MERGE copy. The source mapping is leaked for
/// the life of the link, and distinct records own disjoint output ranges.
#[derive(Clone, Copy)]
pub struct MergeWrite {
    src: *const u8,
    pub out_off: u32,
    pub len: u32,
}

// Input mappings are immutable and live for the whole process. The writer
// only reads `src`, while dedup guarantees disjoint destination ranges.
unsafe impl Send for MergeWrite {}
unsafe impl Sync for MergeWrite {}

impl MergeWrite {
    pub fn new(src: *const u8, out_off: u32, len: u32) -> Self {
        Self { src, out_off, len }
    }

    #[inline]
    pub fn bytes(&self) -> &'static [u8] {
        // SAFETY: constructed from a range inside a leaked input mapping.
        unsafe { std::slice::from_raw_parts(self.src, self.len as usize) }
    }

    /// Extend this copy across an immediately adjacent source and output run.
    /// SHF_MERGE bytes carry no relocations, so the combined memcpy is exactly
    /// equivalent to the two fragment copies it replaces.
    ///
    /// # Safety
    ///
    /// Both source ranges must belong to the same input mapping. Address
    /// adjacency alone cannot establish that allocation provenance.
    #[inline]
    pub unsafe fn try_coalesce(&mut self, next: Self) -> bool {
        let Some(out_end) = self.out_off.checked_add(self.len) else {
            return false;
        };
        let Some(combined) = self.len.checked_add(next.len) else {
            return false;
        };
        let Some(src_end) = (self.src as usize).checked_add(self.len as usize) else {
            return false;
        };
        if out_end != next.out_off || src_end != next.src as usize {
            return false;
        }
        self.len = combined;
        true
    }
}

pub struct MergeWriteGroup {
    pub outsec: u32,
    pub writes: Vec<MergeWrite>,
}

/// Bucket granularity for `FragMap`'s lookup accelerator (64-byte windows).
///
/// Swept, so it does not have to be guessed again. Narrowing the window
/// shortens `map_offset_prepared`'s forward walk but multiplies the slots
/// `build_bucket` must fill, and those two move in opposite directions —
/// the scan is 1.63% of W10 and the build 1.81%, so neither dominates.
/// Matched plain builds, one worker, total link instructions:
///
/// ```text
///   shift          w5           w6           w8          w10
///     4      47,724,859  377,321,713  446,377,776  571,213,960
///     5      46,769,048  377,208,146  446,254,161  562,001,359
///     6      46,292,092  377,269,763  446,326,200  559,688,300
///     7      46,159,427  377,523,239  446,572,134  562,809,615
///     8      46,324,130  378,071,582  447,145,371  571,913,751
/// ```
///
/// The workloads disagree, which is why one global value cannot be optimal
/// everywhere: W10 has a clear minimum at 6 with both neighbours 0.4-0.6%
/// worse, W5 would prefer 7 by 0.29%, and W6/W8 nominally prefer 5 by 0.016%
/// — flat, because the mold self-link carries no debug-string flood to make
/// the fragment walk matter. Six is kept: it is the true optimum of the
/// largest and most merge-heavy link, and the only workload with a strong
/// preference. Do not re-fit this on a single workload (see rounds 120 and
/// 133); the curve above is the whole picture.
pub const FRAG_BUCKET_SHIFT: u32 = 6;

#[derive(Clone, Copy)]
pub struct PreparedOffsetMap {
    /// Wide `u32` slots or compact `u16` fine slots, retained as bytes so
    /// both representations keep one equally-sized inline slice descriptor.
    slots: &'static [u8],
    /// Zero for wide slots; otherwise the address of the leaked compact u32
    /// block-base table. Keeping this as a sentinel pointer makes the hot
    /// descriptor 24 bytes rather than adding another fat slice.
    coarse: usize,
}

pub struct FragMap {
    pub outsec: u32,
    /// Fragments in input order, arena-backed (one table per mergeable
    /// input section, alive for the rest of the link).
    frags: &'static [MergeFrag],
    /// False when this input is an exact whole-section duplicate sharing the
    /// first occurrence's fragment table. Offset mapping is identical, but
    /// only the representative may emit bytes.
    whole_owner: bool,
    compact_bucket: bool,
    /// Radix accelerator, built LAZILY on the first lookup. Ordinary maps
    /// store one u32 fragment index per bucket. Giant duplicate-heavy maps
    /// use a u16 index relative to one u32 base per 256 buckets, halving the
    /// large hot table without truncating the global fragment index.
    /// Logically, bucket `b` is the index of the last fragment whose `in_off`
    /// is at or below the bucket floor `b << SHIFT` (0 while no fragment
    /// starts that early).
    /// A lookup starts there and walks forward past at most the fragments
    /// inside one 64-byte window — debug-heavy links resolve hundreds of
    /// thousands of merge references, and the binary search this replaces
    /// paid ~17 mispredicting probes each where typical windows hold 2-3
    /// string fragments. Lazy because the other regime is just as real:
    /// links whose merge sections take few or no offset lookups (named
    /// merge symbols resolve through the precomputed value table) would
    /// pay the build for nothing — measured +7M instructions on the mold
    /// link when this was built eagerly.
    bucket: std::sync::OnceLock<PreparedOffsetMap>,
}

impl FragMap {
    pub fn new(outsec: u32, frags: &'static [MergeFrag], compact_bucket: bool) -> Self {
        assert!(!frags.is_empty(), "fragment maps require a fragment");
        FragMap {
            outsec,
            frags,
            whole_owner: true,
            compact_bucket,
            bucket: std::sync::OnceLock::new(),
        }
    }

    pub fn alias(outsec: u32, frags: &'static [MergeFrag], compact_bucket: bool) -> Self {
        assert!(!frags.is_empty(), "fragment maps require a fragment");
        FragMap {
            outsec,
            frags,
            whole_owner: false,
            compact_bucket,
            bucket: std::sync::OnceLock::new(),
        }
    }

    #[inline]
    pub fn owns_fragments(&self) -> bool {
        self.whole_owner
    }

    #[inline]
    pub fn fragments(&self) -> &'static [MergeFrag] {
        self.frags
    }

    /// Map an input-section offset to its absolute output address.
    #[inline]
    pub fn map_addr(&self, outsecs: &[OutputSection], in_off: u64) -> Result<u64> {
        Ok(outsecs[self.outsec as usize].addr + self.map_offset(in_off)?)
    }

    /// Map an input-section offset to its byte offset within the output
    /// section (i.e. `map_addr` without the section base). Callers that resolve
    /// many references into one merge section — the apply pass, once per
    /// relocation — look the base up once and add it, keeping this out of the
    /// hot path.
    #[inline]
    pub fn map_offset(&self, in_off: u64) -> Result<u64> {
        let bucket = self.prepare_offset_map();
        // SAFETY: the bucket was prepared by this map.
        unsafe { self.map_offset_prepared(bucket, in_off) }
    }

    /// Prepare the immutable radix used by repeated offset lookups. A caller
    /// that already caches this `FragMap` may retain the returned descriptor
    /// and avoid probing the `OnceLock` again for every lookup.
    #[inline]
    pub fn prepare_offset_map(&self) -> PreparedOffsetMap {
        match self.bucket.get() {
            Some(&b) => b,
            None => self.build_bucket(),
        }
    }

    /// Map with the radix returned by this map's `prepare_offset_map`.
    ///
    /// # Safety
    ///
    /// `bucket` must be the non-empty radix returned by
    /// `self.prepare_offset_map()`.
    #[inline]
    pub unsafe fn map_offset_prepared(
        &self,
        bucket: PreparedOffsetMap,
        in_off: u64,
    ) -> Result<u64> {
        // The index is built once per merge section and read millions of
        // times. Both the build and the error path are outlined so this is
        // small enough to inline into the relocation applier — with the
        // builder's closure sitting in the middle it was not, and the call
        // cost more than the lookup.
        // Clamp offsets past the last bucket onto it: the forward walk
        // still lands on the last fragment at or below the target.
        let compact = bucket.coarse != 0;
        let bucket_len = if compact {
            bucket.slots.len() / size_of::<u16>()
        } else {
            bucket.slots.len() / size_of::<u32>()
        };
        let b = ((in_off >> FRAG_BUCKET_SHIFT) as usize).min(bucket_len.wrapping_sub(1));
        // Every FragMap comes from a validated non-empty SHF_MERGE section;
        // its prepared radix therefore has at least one bucket, and every
        // bucket entry is a fragment index written by `build_bucket`.
        debug_assert!(bucket_len != 0 && !self.frags.is_empty());
        // SAFETY: `b` is clamped to the non-empty slot table. A compact map
        // leaks both allocations when it is built, and its coarse table has
        // one entry for every (possibly partial) group of 256 fine slots.
        let start = unsafe {
            if compact {
                let fine = bucket.slots.as_ptr().cast::<u16>();
                let coarse = bucket.coarse as *const u32;
                *coarse.add(b >> 8) + *fine.add(b) as u32
            } else {
                *bucket.slots.as_ptr().cast::<u32>().add(b)
            }
        };
        // Walked as a slice iterator, not an index: the indexed form reloads
        // the slice length and redoes the bounds check every step, which cost
        // more than the comparison it guards. The average walk is 3 steps and
        // this is the hottest line in the link.
        let start = start as usize;
        let mut i = start;
        // Safe suffix forms leave a panic landing pad in this very hot loop.
        // Use the same range once the radix invariant proves its start.
        // SAFETY: `start` came from the radix and therefore indexes `frags`,
        // so the suffix beginning one past it is in bounds (possibly empty).
        let rest = unsafe { self.frags.get_unchecked(start + 1..) };
        for f in rest {
            if (f.in_off as u64) > in_off {
                break;
            }
            i += 1;
        }
        // SAFETY: the radix supplied an in-range starting index and the loop
        // advances `i` only while visiting another element of `self.frags`.
        let f = unsafe { *self.frags.get_unchecked(i) };
        // A target BEFORE the first fragment wraps the subtraction and
        // fails the length test, same as the old i == 0 rejection.
        let delta = in_off.wrapping_sub(f.in_off as u64);
        if delta < f.len as u64 {
            return Ok(f.out_off as u64 + delta);
        }
        Err(no_frag(in_off))
    }

    #[cold]
    #[inline(never)]
    fn build_bucket(&self) -> PreparedOffsetMap {
        *self.bucket.get_or_init(|| {
            let Some(last) = self.frags.last() else {
                return PreparedOffsetMap {
                    slots: &[],
                    coarse: 0,
                };
            };
            let nb = (last.in_off as usize >> FRAG_BUCKET_SHIFT) + 1;
            if self.compact_bucket {
                const BLOCK_BUCKETS: usize = 256;
                let nc = nb.div_ceil(BLOCK_BUCKETS);
                let mut fine: Vec<u16> = Vec::with_capacity(nb);
                let mut coarse: Vec<u32> = Vec::with_capacity(nc);
                let fine_slots = &mut fine.spare_capacity_mut()[..nb];
                let coarse_slots = &mut coarse.spare_capacity_mut()[..nc];
                let mut fi = 0usize;
                let mut base = 0usize;
                for bi in 0..nb {
                    let lim = (bi as u64) << FRAG_BUCKET_SHIFT;
                    // SAFETY: identical monotone walk to the wide builder.
                    let rest = unsafe { self.frags.get_unchecked(fi + 1..) };
                    for f in rest {
                        if (f.in_off as u64) > lim {
                            break;
                        }
                        fi += 1;
                    }
                    if bi.is_multiple_of(BLOCK_BUCKETS) {
                        base = fi;
                        coarse_slots[bi / BLOCK_BUCKETS].write(fi as u32);
                    }
                    let delta = fi - base;
                    // Each bucket spans 64 input bytes and a block spans 256
                    // buckets. Valid merge fragments start at distinct byte
                    // offsets, so even one-byte fragments contribute at most
                    // 16,384 indices within a block.
                    debug_assert!(delta <= u16::MAX as usize);
                    fine_slots[bi].write(delta as u16);
                }
                // SAFETY: every fine and coarse slot was initialized above.
                unsafe {
                    fine.set_len(nb);
                    coarse.set_len(nc);
                }
                let fine = Vec::leak(fine);
                let coarse = Vec::leak(coarse);
                return PreparedOffsetMap {
                    slots: bytemuck::cast_slice(fine),
                    coarse: coarse.as_ptr() as usize,
                };
            }
            // Every slot is assigned below. Write through spare capacity so
            // the allocator does not zero the index immediately before this
            // pass overwrites it.
            let mut bucket: Vec<u32> = Vec::with_capacity(nb);
            let slots = &mut bucket.spare_capacity_mut()[..nb];
            // Same shape as the lookup walk, and the same reason for writing
            // it as a slice walk rather than an index: fi only ever advances,
            // so the whole build is one pass over the fragments.
            let mut fi = 0usize;
            for (bi, slot) in slots.iter_mut().enumerate() {
                let lim = (bi as u64) << FRAG_BUCKET_SHIFT;
                // SAFETY: `fi` starts at the first fragment and advances only
                // while visiting the slice, so one-past it is at most len.
                let rest = unsafe { self.frags.get_unchecked(fi + 1..) };
                for f in rest {
                    if (f.in_off as u64) > lim {
                        break;
                    }
                    fi += 1;
                }
                slot.write(fi as u32);
            }
            // SAFETY: the loop writes each of the `nb` spare slots exactly once.
            unsafe { bucket.set_len(nb) };
            PreparedOffsetMap {
                slots: bytemuck::cast_slice(Vec::leak(bucket)),
                coarse: 0,
            }
        })
    }
}

#[cold]
#[inline(never)]
fn no_frag(in_off: u64) -> anyhow::Error {
    anyhow::anyhow!("reference to offset {in_off} does not fall inside any merge fragment")
}

pub fn align_up(v: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    (v + align - 1) & !(align - 1)
}

/// Output-shaping options passed to layout (mostly derived from CLI flags).
pub struct Options<'a> {
    /// Target architecture, inferred from the input objects.
    pub arch: Arch,
    /// Processor-specific ELF header flags, taken from the input objects.
    pub e_flags: u32,
    /// The output claims the GNU ABI (some input did).
    pub gnu_osabi: bool,
    pub entry: &'a str,
    pub interp: &'a str,
    pub pie: bool,
    pub execstack: Option<bool>,
    pub build_id: Option<bald_args::BuildId>,
    /// --package-metadata=JSON: the .note.package payload.
    pub package_metadata: Option<String>,
    /// --retain-symbols-file: the only names `.symtab` keeps.
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    /// -z nosectionheader: emit no section header table.
    pub no_section_headers: bool,
    /// `-N`/`-n`: one compact LOAD segment instead of page-separated ones.
    pub magic: bald_args::Magic,
    /// `--no-rosegment`: read-only data shares the executable segment
    /// instead of taking one of its own.
    pub rosegment: bool,
    /// `--spare-program-headers=N`: unused PT_NULL entries left at the end
    /// of the program header table.
    pub spare_program_headers: u64,
    /// `--reverse-sections`/`--shuffle-sections`: disturb the order of input
    /// sections within their output section.
    pub section_order: bald_args::SectionOrder,
    /// `--unique=PATTERN`: input sections matching this get an output
    /// section each, rather than being merged by name.
    pub unique: Option<bald_version_script::Pattern>,
    /// `--symbol-ordering-file`: sections defining these symbols go first in
    /// their output section, in this order.
    pub symbol_order: Vec<Vec<u8>>,
    pub warn_symbol_ordering: bool,
    /// `--call-graph-profile-sort` and `--call-graph-ordering-file`.
    /// `--android-memtag-*`: the note's descriptor, or None for no note.
    pub memtag_mode: Option<bald_args::MemtagMode>,
    pub memtag_heap: bool,
    pub memtag_stack: bool,
    /// `--use-android-relr-tags`: Android's spelling of the RELR tags.
    pub android_relr_tags: bool,
    /// `--no-gnu-unique`: write STB_GNU_UNIQUE as STB_GLOBAL.
    pub gnu_unique: bool,
    /// `--execute-only`: the text segment is not readable.
    pub execute_only: bool,
    pub call_graph_profile_sort: bool,
    pub call_graph_order: Vec<(String, String, u64)>,
    /// `--print-symbol-order`: where to write the order that came out.
    pub print_symbol_order: Option<std::path::PathBuf>,
    /// `--orphan-handling`: what a section the script never named does.
    pub orphan_handling: bald_args::OrphanHandling,
    /// DT_FLAGS_1/DT_FLAGS bits and the stack size requested by `-z`.
    pub dt_flags_1: u64,
    pub dt_flags: u64,
    pub stack_size: Option<u64>,
    pub relro: bool,
    pub now: bool,
    pub pack_relative_relocs: bool,
    pub hash_style: bald_args::HashStyle,
    /// Out-of-band size hint (bytes) for `.relr.dyn`, threaded through layout
    /// without perturbing the hot-path signatures. 0 on pass 1 (the section is
    /// sized to nothing); pass 2 sets it to the exact encoded size. See
    /// `bald_layout::compute`. Atomic so `Options` stays `Sync` (it is shared
    /// across threads during concurrent pre-layout).
    pub relr_hint: std::sync::atomic::AtomicU64,
    /// Compress output `.debug_*` sections (SHF_COMPRESSED zlib/zstd).
    pub compress_debug: bald_args::DebugCompress,
    /// `--compress-sections=<glob>=<scheme>`: the general form, for any
    /// non-allocated output section. Later rules win over earlier ones, and
    /// over `--compress-debug-sections`.
    pub compress_sections: Vec<(bald_version_script::Pattern, bald_args::DebugCompress)>,
    pub shared: bool,
    /// Original flattened-input ordinal for each entry in `files` and
    /// `dsos`. The materializer splits those kinds for downstream locality;
    /// dynamic dependency selection merges their positions logically again.
    pub file_input_indices: &'a [usize],
    pub dso_input_indices: &'a [usize],
    /// A linker plugin replaces IR inputs with generated objects at the end
    /// of the materialized list, so their original positions are unavailable.
    /// Such links retain the conservative all-regular-input behavior.
    pub positional_input_order: bool,
    pub unresolved: bald_args::Unresolved,
    pub no_undefined: bool,
    /// `--allow-shlib-undefined`: retained DSOs may leave strong imports for
    /// the runtime dependency graph to satisfy.
    pub allow_shlib_undefined: bool,
    pub soname: Option<&'a str>,
    /// Export all defined globals from an executable's dynsym (-E).
    pub export_dynamic: bool,
    /// Colon-separated DT_RUNPATH loader search paths (-rpath).
    pub rpath: Option<&'a str>,
    /// `--audit`/`--depaudit` (colon-joined, as the tags carry them) and the
    /// `--filter`/`--auxiliary` names.
    pub audit: Option<String>,
    pub depaudit: Option<String>,
    pub filter: &'a [String],
    pub auxiliary: &'a [String],
    /// --version-script: export filtering + symbol version assignment.
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    /// --dynamic-list / --export-dynamic-symbol and their variants: the
    /// symbols an executable adds to .dynsym, and the ones a shared library
    /// keeps interposable under symbolic binding.
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    /// A --dynamic-list* option was given: a shared library binds every
    /// unlisted export directly, as under -Bsymbolic.
    pub dynamic_list_symbolic: bool,
    /// Data symbols count as listed (--dynamic-list-data, or the implicit
    /// rule -Bsymbolic-functions carries when no explicit list replaces it).
    pub dynamic_data: bool,
    pub no_undefined_version: bool,
    /// --spare-dynamic-tags=N: DT_NULL slots reserved past the terminator.
    pub spare_dynamic_tags: u64,
    /// --section-start / -Ttext: explicit addresses, by output section name.
    pub section_start: &'a [(String, u64)],
    pub eh_frame_hdr: bool,
    /// Output file's base name — the base (filename) version's name when a
    /// version script defines versions and no -soname was given.
    pub output_basename: &'a str,
    /// Drop .debug_* input sections (-S/--strip-debug, implied by -s).
    pub strip_debug: bool,
    /// Omit the static symbol and string tables entirely (-s).
    pub strip_all: bool,
    /// `--gc-sections`: allocated SHF_MERGE sections are collected at
    /// fragment granularity after ordinary input-section liveness settles.
    pub gc_sections: bool,
    /// --incremental: pad every .text-class section's slot with growth
    /// slack so a future size-drifting edit can be patched in place.
    /// Costs output size; the padding rule is deterministic, so repeated
    /// incremental links stay byte-identical.
    pub incremental: bool,
    /// -Bsymbolic / -Bsymbolic-functions intra-library binding.
    pub bsymbolic: bald_args::Bsymbolic,
    /// Symbols an --exclude-libs archive contributed as IR. The ordinary
    /// check matches the defining file's `archive.a(member.o)` name, which
    /// the plugin's regenerated objects no longer carry, so these names carry
    /// the exclusion across LTO.
    pub excluded_lto_symbols: &'a rustc_hash::FxHashSet<Vec<u8>>,
    /// --exclude-libs: archives whose symbols stay out of the dynamic
    /// export set ("ALL" matches every archive).
    pub exclude_libs: &'a [String],
    /// -init/-fini: symbol whose address DT_INIT/DT_FINI carries (when
    /// defined); the .init/.fini section address is the fallback.
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
    /// -z max-page-size: loadable-segment alignment (default PAGE).
    pub page_size: u64,
    /// -r: binning keeps sections verbatim (no SHF_MERGE dedup, no .eh_frame
    /// rebuild, no common allocation) so relocations stay meaningful.
    pub relocatable: bool,
    /// -Ttext-segment=<addr>: the load address of the first (text) segment for
    /// a non-PIE link, overriding the default 0x400000. Ignored for PIC output.
    pub image_base: Option<u64>,
    /// `-T`: the SECTIONS command of a linker script. Where it speaks it is
    /// authoritative — which output section an input section joins, in what
    /// order, at what address, and what symbols the script defines — and
    /// where it is silent bald's own rules still apply (orphan sections keep
    /// their usual output name and are placed among the script's sections by
    /// the ordinary ranking).
    pub script: Option<&'a bald_script::Sections>,
    /// `FORCE_COMMON_ALLOCATION` in a script: allocate common symbols even
    /// in a relocatable link, where they would otherwise stay tentative.
    pub force_common: bool,
    /// Bare `--unique`: every orphan input section gets its own output
    /// section.
    pub unique_orphans: bool,
    /// riscv64 linker relaxation, and its gp-relative half (`--no-relax`,
    /// `--no-relax-gp`). Both on by default; neither means anything on a
    /// target that does not relax.
    pub relax: bool,
    pub relax_gp: bool,
    /// `--check-sections`: refuse an image whose allocated sections overlap.
    pub check_sections: bool,
    /// `--emit-relocs`: keep the input relocations in the output.
    pub emit_relocs: bool,
}

/// A run of bytes a linker script contributes to an output section: the
/// value of a `BYTE`/`LONG`/`QUAD` command, or the fill pattern padding is
/// made of. Everything else in an output section comes from an input file.
#[derive(Clone, Debug)]
pub struct ScriptWrite {
    pub out_sec: u32,
    /// Offset within the output section.
    pub offset: u64,
    /// Total bytes to write; `pattern[..plen]` repeats to cover it.
    pub len: u64,
    pub pattern: [u8; 8],
    pub plen: u8,
}

/// One step of a script output section's body, in the order the script
/// wrote it. Binning decides the order and the membership; the offsets come
/// out of replaying this against the address the section is given, because
/// `. = ALIGN(n)` inside a body aligns an ADDRESS, and the address is not
/// known until layout hands one out.
#[derive(Clone, Debug)]
pub enum ScriptItem {
    /// An input section: `advance` is its size plus any --incremental slack.
    Input {
        file: u32,
        shndx: u32,
        align: u64,
        advance: u64,
    },
    /// `. = ALIGN(n)`.
    Align(u64),
    /// `. = <expr>`: the location counter moved to an address the script
    /// computed — the kernel's `.text` aligns a thunk to a 2 MB alias this
    /// way. The expression is evaluated by layout, which is the only place
    /// that knows what the symbols in it are worth, so the item carries only
    /// the assignment's id.
    SetDot { id: u32 },
    /// `. += n`.
    Advance(u64),
    /// `BYTE`/`SHORT`/`LONG`/`QUAD`, by its id in the script.
    Data { id: u32, size: u8 },
    /// A symbol assignment, by its id in the script.
    Symbol { id: u32 },
    /// `FILL(...)`: what padding is made of from here on.
    Fill { pattern: [u8; 8], plen: u8 },
    /// The common symbols allocated in this section (`*(COMMON)`).
    Commons { align: u64, size: u64 },
}

/// The body of one script output section, ready to replay.
#[derive(Clone, Debug)]
pub struct ScriptSecPlan {
    pub out_sec: u32,
    /// `SUBALIGN(n)`: the alignment forced on every input section in it.
    pub subalign: Option<u64>,
    pub items: Vec<ScriptItem>,
}

/// What replaying a section's body produced.
#[derive(Default)]
pub struct ReplayOut {
    /// A `. = <expr>` that tried to move the counter backwards, as
    /// (assignment id, from, to). ld refuses this and so does layout; the
    /// replay only reports it.
    pub moved_back: Option<(u32, u64, u64)>,
    /// (assignment id, output section, offset).
    pub dots: Vec<(u32, u32, u64)>,
    /// (data command id, output section, offset, size).
    pub data: Vec<(u32, u32, u64, u8)>,
    /// Padding the section's fill pattern covers.
    pub fills: Vec<ScriptWrite>,
    /// Where the common symbols' block starts in the section.
    pub commons_base: Option<u64>,
    /// The section's size.
    pub size: u64,
}

/// Output sections plus the name → index map used to bin into them.
#[derive(Default)]
pub struct OutSecs {
    pub secs: Vec<OutputSection>,
    pub by_name: FxHashMap<&'static [u8], u32>,
}

impl OutSecs {
    /// A section that must stay its own output section (COMDAT group members
    /// under -r): never merged by name, SHF_GROUP retained.
    pub fn add_unique(&mut self, name: &'static [u8], flags: u64, sh_type: u32) -> u32 {
        self.secs.push(OutputSection {
            name,
            flags: flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS | SHF_GROUP),
            sh_type,
            align: 1,
            size: 0,
            entsize: 0,
            addr: 0,
            lma: 0,
            offset: 0,
            rank: 0,
        });
        (self.secs.len() - 1) as u32
    }

    pub fn get_sec(&mut self, name: &'static [u8], flags: u64, sh_type: u32) -> u32 {
        // The three arrays are typed by their name, not by what fell into
        // them: a legacy `.ctors` folded into `.init_array` is PROGBITS, and
        // leaving the output section that way would misdescribe a table the
        // runtime walks. bfd does the same.
        let sh_type = match name {
            b".init_array" => SHT_INIT_ARRAY,
            b".fini_array" => SHT_FINI_ARRAY,
            b".preinit_array" => SHT_PREINIT_ARRAY,
            _ => sh_type,
        };
        *self.by_name.entry(name).or_insert_with(|| {
            self.secs.push(OutputSection {
                name,
                flags: flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS),
                sh_type,
                align: 1,
                size: 0,
                entsize: 0,
                addr: 0,
                lma: 0,
                offset: 0,
                rank: 0,
            });
            (self.secs.len() - 1) as u32
        })
    }
}

impl std::ops::Deref for OutSecs {
    type Target = Vec<OutputSection>;
    fn deref(&self) -> &Self::Target {
        &self.secs
    }
}

impl std::ops::DerefMut for OutSecs {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.secs
    }
}

/// One parsed .eh_frame record (CIE or FDE) placed in the rebuilt section.
pub struct Frag {
    pub file: u32,
    pub shndx: u32,
    /// Offset of this record within the input section.
    pub in_off: u32,
    /// Record length including the 4-byte length field.
    pub len: u32,
    /// Assigned offset within the output .eh_frame section.
    pub out_off: u64,
    pub kind: FragKind,
}

pub enum FragKind {
    Cie,
    Fde {
        /// Index into `EhFrames::frags` of the (deduplicated) owning CIE.
        cie: u32,
        /// pc_begin pointer encoding, from the CIE's 'R' augmentation.
        pc_enc: u8,
    },
}

#[derive(Default)]
pub struct EhFrames {
    pub frags: Vec<Frag>,
    /// Total output .eh_frame size (including the 4-byte terminator).
    pub size: u64,
    pub fde_count: usize,
}

#[cfg(test)]
mod tests {
    use super::{FragMap, MergeFrag};

    #[test]
    fn compact_fragment_radix_matches_wide_across_blocks() {
        // One-byte fragments are the maximum possible fine-index density.
        // Crossing 65,536 fragments also proves that a compact block's u16
        // delta is combined with, rather than truncating, its u32 base.
        let frags: Vec<MergeFrag> = (0..70_000u32)
            .map(|i| MergeFrag {
                in_off: i,
                out_off: i.wrapping_mul(3),
                len: 1,
                owned: true,
            })
            .collect();
        let wide = FragMap::new(0, Box::leak(frags.clone().into_boxed_slice()), false);
        let compact = FragMap::new(0, Box::leak(frags.into_boxed_slice()), true);

        for offset in 0..70_000u64 {
            assert_eq!(
                compact.map_offset(offset).unwrap(),
                wide.map_offset(offset).unwrap(),
                "offset {offset}",
            );
        }
        assert!(compact.map_offset(70_000).is_err());
        assert!(wide.map_offset(70_000).is_err());
    }
}
