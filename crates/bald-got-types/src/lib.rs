//! GOT keys and tables, with rare PPC64 addends kept off ordinary slot storage.
#[cfg(test)]
mod dense_tests;
mod local;
pub mod tls;
use bald_elf_types::Arch;
use bald_input_types::{FileId, GlobalId, SectionRelocationId, SymbolId};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;
use std::hash::{Hash, Hasher};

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
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotEntry {
    /// The symbol's address (plain GOTPCREL indirection / GLOB_DAT).
    Addr(GotTarget),
    /// A PPC64 GOT16 reference with a nonzero addend. Store its input site,
    /// keeping ordinary GOT keys at 16 bytes on every architecture.
    AddrAt(FileId, SectionRelocationId),
    /// The symbol's TP-relative offset (initial-exec, GOTTPOFF).
    TpOff(GotTarget),
    /// GNU PPC64 initial-exec offset keyed by symbol and addend.
    TpOffAt(FileId, SectionRelocationId),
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
    /// The module-relative TLS offset (PPC64 GOT_DTPREL).
    DtpOff(GotTarget),
    /// The same offset for a GNU PPC64 reference with a nonzero addend.
    DtpOffAt(FileId, SectionRelocationId),
    /// PAuth address slot; never aliases the ordinary address entry.
    AuthAddr(GotTarget),
    /// Descriptor whose resolver is authenticated with its slot address.
    AuthTlsDesc(GotTarget),
}

// Hash ordinary global slots with one word. Derived enum hashing adds a
// discriminant write at every nested enum and grows with rare slot kinds.
impl Hash for GotEntry {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (kind, target) = match *self {
            Self::Addr(target) => (0, target),
            Self::TpOff(target) => (2, target),
            Self::NegTpOff(target) => (3, target),
            Self::TlsIndex(target) => (4, target),
            Self::TlsDesc(target) => (6, target),
            Self::DtpOff(target) => (7, target),
            Self::AuthAddr(target) => (10, target),
            Self::AuthTlsDesc(target) => (11, target),
            Self::AddrAt(file, site) | Self::DtpOffAt(file, site) | Self::TpOffAt(file, site) => {
                let kind = if matches!(self, Self::AddrAt(..)) {
                    1u64
                } else if matches!(self, Self::DtpOffAt(..)) {
                    8
                } else {
                    9
                };
                state.write_u64((kind << 32) | u64::from(file.get()));
                state.write_u64((u64::from(site.section().get()) << 32) | u64::from(site.relocation().get()));
                return;
            }
            Self::TlsLdIndex => {
                state.write_u64(5u64 << 32);
                return;
            }
        };
        match target {
            GotTarget::Global(global) => state.write_u64((kind << 32) | u64::from(global.get())),
            GotTarget::Local(file, symbol) => {
                state.write_u64(((kind | 0x80) << 32) | u64::from(file.get()));
                state.write_u32(symbol.get());
            }
        }
    }
}

impl GotEntry {
    /// How many bytes this entry occupies, at the target's word size: one
    /// word for an address or a TP offset, two for the pairs.
    pub fn size(self, word: u64) -> u64 {
        match self {
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..)
            | GotEntry::AuthAddr(_) => word,
            GotEntry::TlsIndex(_) | GotEntry::TlsLdIndex | GotEntry::TlsDesc(_) | GotEntry::AuthTlsDesc(_) => word * 2,
        }
    }
}

#[derive(Clone, Default)]
pub struct GotTable {
    /// Byte offset from .got; lazy GNU TLSDESC offsets reach .got.plt after layout.
    offsets: FxHashMap<GotEntry, u64>,
    // Address and TLS dense namespaces share one nullable index.
    global_addr: Option<Box<local::Addresses>>,
    /// Entries with their offsets, in allocation order.
    pub entries: Vec<(GotEntry, u64)>,
    pub size: u64,
    /// The target's word size: 4 on i386, 8 elsewhere. A GOT of the wrong
    /// stride is a table the code indexes past.
    pub word: u64,
    /// GNU ppc32 GOT anchor; zero on other targets.
    pub ppc32_base: u64,
    /// A full relocation scan proved there are no relaxable address loads.
    /// Default false keeps cached or manually constructed tables conservative.
    pub no_relaxable_addresses: bool,
    /// Unique ordinary descriptors; lazy resolver sizing never scans address slots.
    pub tlsdesc_count: u32,
    /// Allocated only for GNU PPC64 references with nonzero addends.
    pub addends: Option<Box<GotAddends>>,
    /// Cold index avoids scanning ordinary slots for authenticated pointers.
    #[expect(
        clippy::box_collection,
        reason = "ordinary GOT tables retain only a nullable pointer; authenticated links allocate the cold index"
    )]
    authenticated: Option<Box<Vec<(GotEntry, u64)>>>,
}
const _: [(); 16] = [(); std::mem::size_of::<GotEntry>()];
const _: [(); 112] = [(); std::mem::size_of::<GotTable>()];
// GOT offsets and header shifts are multiples of the target word (4 or 8).
// MAX is unaligned for both, so it cannot name a valid slot, including at
// the aligned u64 boundary.
pub const NO_ADDRESS: u64 = u64::MAX;
/// [`GotTable::dense_global_parts`]: slots by global, entries, size.
pub type DenseParts<'a> = (&'a mut [u64], &'a mut Vec<(GotEntry, u64)>, &'a mut u64);
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum AddendKind {
    Address,
    ModuleOffset,
    ThreadOffset,
}

#[derive(Clone, Default)]
pub struct GotAddends {
    offsets: FxHashMap<(AddendKind, GotTarget, i64), u64>,
    targets: FxHashMap<GotEntry, (GotTarget, i64)>,
}

#[cold]
#[inline(never)]
fn missing_got_entry() -> anyhow::Error {
    bald_error::message(
        bald_error_core::ErrorKind::InvalidInput,
        "a GOT relocation in a non-allocated section, which has no GOT entry",
    )
    .into_anyhow()
}

impl GotTable {
    pub fn new(arch: Arch) -> GotTable {
        GotTable { word: arch.word_size(), ..Default::default() }
    }
    /// Move GNU ppc32's four-word header between the negative and positive
    /// signed-16-bit windows. Never split a multiword TLS entry.
    pub fn arrange_ppc32(&mut self) {
        let cut = self
            .entries
            .iter()
            .find(|(entry, offset)| offset - 4 + entry.size(4) > 0x7ffc)
            .map_or(self.size - 4, |(_, offset)| offset - 4);
        let remap = |offset: &mut u64| {
            *offset -= 4;
            if *offset >= cut {
                *offset += 16;
            }
        };
        for (_, offset) in &mut self.entries {
            remap(offset);
        }
        for offset in self.offsets.values_mut() {
            remap(offset);
        }
        if let Some(slots) = &mut self.global_addr {
            for offset in slots.values_mut().iter_mut().filter(|offset| **offset != NO_ADDRESS) {
                remap(offset);
            }
        }
        self.ppc32_base = cut + 4;
        self.size += 12;
    }
    /// m68k's narrow references must reach their slot even beside wide code.
    /// Three stable buckets preserve encounter order within each field width.
    #[cold]
    #[expect(clippy::wildcard_enum_match_arm, reason = "only the two indexed GOT namespaces bypass hashing")]
    pub fn arrange_m68k(&mut self, width: impl Fn(GotEntry) -> u8) {
        debug_assert!(self.word == 4 && self.addends.is_none() && self.authenticated.is_none());
        let Some(&(_, mut next)) = self.entries.first() else { return };
        let widths: Vec<_> = self.entries.iter().map(|(entry, _)| width(*entry)).collect();
        let mut ordered = Vec::with_capacity(self.entries.len());
        for bucket in [1, 2, 4] {
            for (&(entry, _), &width) in self.entries.iter().zip(&widths) {
                if width != bucket {
                    continue;
                }
                let indexed = match entry {
                    GotEntry::Addr(target) => self.global_addr.as_mut().and_then(|slots| slots.get_mut(target)),
                    GotEntry::TpOff(GotTarget::Global(global)) => {
                        self.global_addr.as_mut().and_then(|slots| slots.thread_offset_mut(global))
                    }
                    _ => None,
                };
                if let Some(slot) = indexed {
                    *slot = next;
                } else {
                    *self.offsets.get_mut(&entry).expect("allocated GOT entry") = next;
                }
                ordered.push((entry, next));
                next += entry.size(self.word);
            }
        }
        debug_assert_eq!(next, self.size);
        self.entries = ordered;
    }
    /// Repack cold backend slots, keeping every auxiliary offset view coherent.
    #[cold]
    pub fn remap_offsets(&mut self, mut remap: impl FnMut(GotEntry, u64) -> u64) {
        let mut changes = FxHashMap::default();
        for (entry, offset) in &mut self.entries {
            let old = *offset;
            *offset = remap(*entry, old);
            changes.insert(old, *offset);
        }
        for offset in self.offsets.values_mut() {
            *offset = changes[offset];
        }
        if let Some(slots) = &mut self.global_addr {
            for offset in slots.values_mut().iter_mut().filter(|offset| **offset != NO_ADDRESS) {
                *offset = changes[offset];
            }
        }
        if let Some(addends) = &mut self.addends {
            for offset in addends.offsets.values_mut() {
                *offset = changes[offset];
            }
        }
        if let Some(entries) = &mut self.authenticated {
            for (_, offset) in entries.iter_mut() {
                *offset = changes[offset];
            }
        }
    }
    /// Reserve for a known per-file demand set before the serial merge. Using
    /// the largest set bounds spare capacity when many files share their GOT.
    pub fn reserve(&mut self, sample: &[GotEntry], num_globals: usize) {
        self.reserve_with_hint(sample, num_globals, (sample.len(), sample.len()), sample.len());
    }
    /// As [`Self::reserve`], sized for `total` slots across every file's table:
    /// the merge otherwise regrows the map. The total also decides the dense
    /// table: Rust code reaches every other crate's function through the GOT,
    /// so a debug build's many small tables add up to most of its globals.
    pub fn reserve_total(&mut self, sample: &[GotEntry], num_globals: usize, total: usize) {
        let total = total.max(sample.len());
        self.reserve_with_hint(sample, num_globals, (total, total), total);
    }
    /// Layout already proved the deferred stream has at least this many unique keys.
    pub fn reserve_deferred_global_addresses(&mut self, sample: &[GotEntry], num_globals: usize) {
        self.reserve_with_hint(sample, num_globals, (num_globals.div_ceil(4).max(64), sample.len()), sample.len());
    }
    /// `hint` sizes the dense table's entries; `sparse` the hashed or local
    /// slots. A dense table needs `demand` entries for every four globals.
    fn reserve_with_hint(
        &mut self,
        sample: &[GotEntry],
        num_globals: usize,
        (hint, sparse): (usize, usize),
        demand: usize,
    ) {
        if self.entries.is_empty()
            && sample.len() >= 64
            && num_globals <= demand.saturating_mul(4)
            && sample.iter().all(|key| matches!(key, GotEntry::Addr(GotTarget::Global(_))))
        {
            // Four 8-byte cells use the same per-demand bound as two
            // 16-byte Option<u64> cells; sparse global spaces keep hashing.
            self.global_addr = Some(Box::new(local::Addresses::Global(vec![NO_ADDRESS; num_globals])));
            self.entries.reserve(hint.min(num_globals));
        } else if self.entries.is_empty()
            && sample.len() >= 64
            && let Some(slots) = local::Slots::new(sample)
        {
            self.global_addr = Some(Box::new(local::Addresses::Local(slots)));
            self.entries.reserve(sparse);
        } else if self.entries.is_empty()
            && sample.len() >= 64
            && num_globals <= sample.len().saturating_mul(4)
            && sample.iter().all(|key| matches!(key, GotEntry::TpOff(GotTarget::Global(_))))
        {
            self.global_addr = Some(Box::new(local::Addresses::ThreadOffsets(vec![NO_ADDRESS; num_globals])));
            self.entries.reserve(sample.len().min(num_globals));
        } else {
            self.entries.reserve(sparse);
            self.offsets.reserve(sparse);
        }
    }
    /// Sparse and rare slot kinds retain hashing; dense ordinary globals use
    /// their existing index without hashing the same address at every stage.
    #[inline(always)]
    pub fn get(&self, entry: &GotEntry) -> Option<&u64> {
        if let GotEntry::Addr(target) = entry
            && let Some(slot) = self.global_addr.as_ref().and_then(|slots| slots.get(*target))
        {
            return (*slot != NO_ADDRESS).then_some(slot);
        }
        if let GotEntry::TpOff(GotTarget::Global(global)) = entry
            && let Some(slot) = self.global_addr.as_ref().and_then(|slots| slots.thread_offset(*global))
        {
            return (*slot != NO_ADDRESS).then_some(slot);
        }
        self.offsets.get(entry)
    }
    /// Extend a cold target-specific header after PLT selection, before any
    /// address-bearing relocation records have been constructed.
    pub fn prepend(&mut self, size: u64) {
        for (_, offset) in &mut self.entries {
            *offset += size;
        }
        for offset in self.offsets.values_mut() {
            *offset += size;
        }
        if let Some(slots) = &mut self.global_addr {
            for offset in slots.values_mut().iter_mut().filter(|offset| **offset != NO_ADDRESS) {
                *offset += size;
            }
        }
        if let Some(authenticated) = &mut self.authenticated {
            for (_, offset) in authenticated.iter_mut() {
                *offset += size;
            }
        }
        self.size += size;
    }
    #[inline]
    pub fn add(&mut self, entry: GotEntry) {
        let indexed = match entry {
            GotEntry::Addr(target) => self.global_addr.as_mut().and_then(|slots| slots.get_mut(target)),
            GotEntry::TpOff(GotTarget::Global(global)) => {
                self.global_addr.as_mut().and_then(|slots| slots.thread_offset_mut(global))
            }
            GotEntry::AddrAt(..)
            | GotEntry::TpOff(GotTarget::Local(..))
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..)
            | GotEntry::AuthAddr(_)
            | GotEntry::AuthTlsDesc(_) => None,
        };
        let inserted = if let Some(slot) = indexed {
            if *slot != NO_ADDRESS {
                false
            } else {
                *slot = self.size;
                true
            }
        } else if let Entry::Vacant(slot) = self.offsets.entry(entry) {
            slot.insert(self.size);
            if matches!(entry, GotEntry::TlsDesc(_)) {
                self.tlsdesc_count += 1;
            }
            true
        } else {
            false
        };
        if inserted {
            self.entries.push((entry, self.size));
            if matches!(entry, GotEntry::AuthAddr(_) | GotEntry::AuthTlsDesc(_)) {
                self.authenticated.get_or_insert_with(Default::default).push((entry, self.size));
            }
            self.size += entry.size(self.word);
        }
    }
    /// Merge an ordinary global stream without repeating general slot classification.
    /// A failed preflight leaves the table unchanged for the scalar fallback.
    pub fn extend_global_addresses(&mut self, entries: &[GotEntry], allowed: impl Fn(GlobalId) -> bool) -> bool {
        let Some(local::Addresses::Global(slots)) = self.global_addr.as_deref_mut() else { return false };
        if !entries.iter().all(|entry| {
            matches!(entry, GotEntry::Addr(GotTarget::Global(global)) if global.index() < slots.len() && allowed(*global))
        }) {
            return false;
        }
        self.entries.reserve(entries.len());
        for &entry in entries {
            let GotEntry::Addr(GotTarget::Global(global)) = entry else { unreachable!() };
            let slot = &mut slots[global.index()];
            if *slot == NO_ADDRESS {
                *slot = self.size;
                self.entries.push((entry, self.size));
                self.size += self.word;
            }
        }
        true
    }
    /// The dense per-global address slots ([`NO_ADDRESS`] when unset), the
    /// entries and the size, for a caller that allocates slots in bulk.
    pub fn dense_global_parts(&mut self) -> Option<DenseParts<'_>> {
        let Some(local::Addresses::Global(slots)) = self.global_addr.as_deref_mut() else { return None };
        Some((slots, &mut self.entries, &mut self.size))
    }
    /// A typed stream can fuse deduplication and slot allocation in the existing namespace.
    pub fn extend_global_targets(
        &mut self,
        globals: impl ExactSizeIterator<Item = GlobalId>,
        include: impl Fn(GlobalId) -> bool,
    ) -> bool {
        let Some(local::Addresses::Global(slots)) = self.global_addr.as_deref_mut() else { return false };
        for global in globals {
            if include(global) {
                let slot = &mut slots[global.index()];
                if *slot == NO_ADDRESS {
                    *slot = self.size;
                    self.entries.push((GotEntry::Addr(GotTarget::Global(global)), self.size));
                    self.size += self.word;
                }
            }
        }
        true
    }
    /// Full scan plus an exclusively indexed address table proves there are
    /// no TLS, authenticated, or addended entries.
    /// Default and manually assembled tables retain the conservative path.
    #[inline]
    pub fn only_indexed_addresses(&self) -> bool {
        self.no_relaxable_addresses
            && matches!(self.global_addr.as_deref(), Some(local::Addresses::Global(_) | local::Addresses::Local(_)))
            && self.offsets.is_empty()
    }
    /// A homogeneous contiguous TP-offset span whose slots the loader fills.
    /// The caller must still validate the returned range against its buffer.
    pub fn thread_offset_span(&self, loader_bound: impl Fn(GotTarget) -> bool) -> Option<(u64, usize)> {
        let first = self.entries.first()?.1;
        self.entries
            .iter()
            .enumerate()
            .all(|(index, &(entry, offset))| {
                matches!(entry, GotEntry::TpOff(target) if loader_bound(target))
                    && offset == first.wrapping_add(index as u64 * self.word)
            })
            .then_some((first, self.entries.len()))
    }
    pub fn authenticated(&self) -> &[(GotEntry, u64)] {
        self.authenticated.as_deref().map_or(&[], Vec::as_slice)
    }
    /// Intern an addended PPC64 address without changing ordinary entry layout.
    pub fn add_address_at(&mut self, entry: GotEntry, target: GotTarget, addend: i64) {
        self.add_addended(entry, target, addend, AddendKind::Address);
    }
    pub fn add_dtpoff_at(&mut self, entry: GotEntry, target: GotTarget, addend: i64) {
        self.add_addended(entry, target, addend, AddendKind::ModuleOffset);
    }
    pub fn add_tpoff_at(&mut self, entry: GotEntry, target: GotTarget, addend: i64) {
        self.add_addended(entry, target, addend, AddendKind::ThreadOffset);
    }
    #[inline]
    pub fn tpoff_entry(&self, entry: GotEntry) -> Option<(GotTarget, i64)> {
        match entry {
            GotEntry::TpOff(target) => Some((target, 0)),
            GotEntry::TpOffAt(..) => self.addends.as_ref()?.targets.get(&entry).copied(),
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..)
            | GotEntry::AuthAddr(_)
            | GotEntry::AuthTlsDesc(_) => None,
        }
    }
    pub fn tpoff_offset(&self, target: GotTarget, addend: i64) -> anyhow::Result<u64> {
        if addend == 0 {
            return self.offset_of(GotEntry::TpOff(target));
        }
        self.addends
            .as_ref()
            .and_then(|entries| entries.offsets.get(&(AddendKind::ThreadOffset, target, addend)))
            .copied()
            .ok_or_else(missing_got_entry)
    }
    fn add_addended(&mut self, entry: GotEntry, target: GotTarget, addend: i64, kind: AddendKind) {
        let addends = self.addends.get_or_insert_with(Default::default);
        if addends.offsets.contains_key(&(kind, target, addend)) {
            return;
        }
        addends.offsets.insert((kind, target, addend), self.size);
        addends.targets.insert(entry, (target, addend));
        self.add(entry);
    }
    #[inline]
    pub fn address_entry(&self, entry: GotEntry) -> Option<(GotTarget, i64)> {
        match entry {
            GotEntry::Addr(target) => Some((target, 0)),
            GotEntry::AddrAt(..) => self.addends.as_ref()?.targets.get(&entry).copied(),
            GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..)
            | GotEntry::AuthAddr(_)
            | GotEntry::AuthTlsDesc(_) => None,
        }
    }
    pub fn dtpoff_entry(&self, entry: GotEntry) -> Option<(GotTarget, i64)> {
        match entry {
            GotEntry::DtpOff(target) => Some((target, 0)),
            GotEntry::DtpOffAt(..) => self.addends.as_ref()?.targets.get(&entry).copied(),
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::AuthAddr(_)
            | GotEntry::AuthTlsDesc(_) => None,
        }
    }
    pub fn dtpoff_offset(&self, target: GotTarget, addend: i64) -> anyhow::Result<u64> {
        if addend == 0 {
            return self.offset_of(GotEntry::DtpOff(target));
        }
        self.addends
            .as_ref()
            .and_then(|entries| entries.offsets.get(&(AddendKind::ModuleOffset, target, addend)))
            .copied()
            .ok_or_else(missing_got_entry)
    }
    pub fn import_slot_count(&self, imports: &[GlobalId]) -> usize {
        if self.addends.is_none() && self.authenticated.is_none() {
            return imports.len();
        }
        let imports: FxHashSet<_> = imports.iter().copied().collect();
        self.entries.iter().filter(|(entry, _)| {
            matches!(self.address_entry(*entry), Some((GotTarget::Global(global), _)) if imports.contains(&global))
        }).count()
    }
    #[inline(always)]
    pub fn address_offset(&self, target: GotTarget, addend: i64) -> anyhow::Result<u64> {
        if addend == 0 {
            return self.offset_of(GotEntry::Addr(target));
        }
        self.addends
            .as_ref()
            .and_then(|entries| entries.offsets.get(&(AddendKind::Address, target, addend)))
            .copied()
            .ok_or_else(missing_got_entry)
    }
    /// Byte offset of an entry recorded during the scan. The scan skips
    /// non-allocated sections on most targets, so a GOT relocation in debug
    /// info finds no entry: that is malformed input.
    #[inline(always)]
    pub fn offset_of(&self, entry: GotEntry) -> anyhow::Result<u64> {
        self.get(&entry).copied().ok_or_else(missing_got_entry)
    }
    /// A complete dense namespace already resolves compact ordinary global offsets.
    pub fn has_dense_global_addresses(&self, num_globals: usize) -> bool {
        self.size < u32::MAX as u64
            && matches!(self.global_addr.as_deref(), Some(local::Addresses::Global(offsets)) if offsets.len() == num_globals)
    }
    /// Use the flattened accelerator when present, or the table's existing index.
    #[inline(always)]
    pub fn global_addr_offset(&self, global: GlobalId, flat: &[Option<GotOffset>]) -> Option<u64> {
        match flat.get(global.index()) {
            Some(offset) => offset.map(|offset| offset.get() as u64),
            None => self.get(&GotEntry::Addr(GotTarget::Global(global))).copied(),
        }
    }
    /// Per-global byte offset of each global's `Addr` slot, indexed by global index (`None` where a
    /// global has no `Addr` slot). Built once from the entry list so the apply pass can skip the
    /// per-relocation hash lookup for the common GOTPCREL-slot case.
    pub fn global_addr_offsets(&self, num_globals: usize) -> Option<Vec<Option<GotOffset>>> {
        if self.only_indexed_addresses()
            && let Some(local::Addresses::Global(offsets)) = self.global_addr.as_deref()
            && offsets.len() == num_globals
        {
            let mut result = Vec::with_capacity(num_globals);
            for &offset in offsets {
                result.push(if offset == NO_ADDRESS { None } else { Some(GotOffset::try_new(offset)?) });
            }
            return Some(result);
        }
        let mut v = vec![None; num_globals];
        if self.only_indexed_addresses() && matches!(self.global_addr.as_deref(), Some(local::Addresses::Local(_))) {
            return Some(v);
        }
        for (entry, off) in &self.entries {
            if let GotEntry::Addr(GotTarget::Global(g)) = entry {
                v[g.index()] = Some(GotOffset::try_new(*off)?);
            }
        }
        Some(v)
    }
}

/// Hash collisions only underestimate this bounded prefix's distinct global keys.
/// A repeat-heavy stream cannot request a namespace-sized table through raw length.
pub fn bounded_global_prefix(entries: &[GotEntry], globals: usize) -> bool {
    if entries.len() < 64 {
        return false;
    }
    let mut seen = [0u64; 8];
    for entry in entries.iter().take(512) {
        let GotEntry::Addr(GotTarget::Global(global)) = entry else { return false };
        let bit = global.index() & 511;
        seen[bit / 64] |= 1u64 << (bit % 64);
    }
    let lower_bound: usize = seen.iter().map(|bits| bits.count_ones() as usize).sum();
    lower_bound >= 64 && globals <= lower_bound * 4
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GotOffset(std::num::NonZeroU32);

const _: [(); 4] = [(); std::mem::size_of::<Option<GotOffset>>()];

impl GotOffset {
    #[inline]
    fn try_new(offset: u64) -> Option<Self> {
        let encoded = u32::try_from(offset).ok()?.checked_add(1).and_then(std::num::NonZeroU32::new)?;
        Some(Self(encoded))
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get() - 1
    }
}
