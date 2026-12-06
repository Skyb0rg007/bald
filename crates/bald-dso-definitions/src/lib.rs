//! A shared library's definitions by name: an eager map built only when a
//! pass walks or edits it. Until then a name is
//! answered from the library's `.gnu.hash` (see `bald_dso_gnu_hash`), and only
//! the records looked up are filled in.
//!
//! Records live in one array per library, at the address the eager map holds,
//! so a record reached by lookup is the record a later walk yields and
//! `SharedObject::definition_index` stays pointer arithmetic.
//!
//! An *exact* library (its table covers every definition and no two claim one
//! key; see `Lookup::distinct`) is walked in symbol order from a key list, never
//! through the map, even once an edit has built one: every walk of it sees one
//! order, so passes that pair positions across walks stay aligned. Other
//! libraries walk the map.
use bald_dso_gnu_hash::Lookup;
use bald_elf_abi::{Shdr, Sym};
use bald_elf_types::{STB_WEAK, STT_FUNC, STT_GNU_IFUNC, VER_NDX_GLOBAL, VERSYM_HIDDEN};
use bald_input_storage::LinkStorage;
use rayon::iter::{IndexedParallelIterator, IntoParallelRefIterator, ParallelIterator};
use rayon::slice::ParallelSlice;
use rustc_hash::FxHashMap;
use std::mem::MaybeUninit;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy)]
pub struct DsoSym<'link> {
    pub other: u8,
    pub weak: bool,
    /// STV_PROTECTED: the library binds it locally, so a copy in an executable would split it in two.
    pub protected: bool,
    pub readonly: bool,
    pub sym_type: u8,
    pub first_version: bool,
    /// The defining section's index, for the alignment a copy keeps. Fits in the padding.
    shndx: u16,
    pub size: u64,
    /// Address within the DSO — used to find aliases for COPY relocations.
    pub value: u64,
    /// Exact runtime version name, or None for an unversioned symbol.
    pub version: Option<&'link [u8]>,
}
const _: [(); std::mem::size_of::<(u64, u64, u64, Option<&[u8]>)>()] = [(); std::mem::size_of::<DsoSym<'_>>()];

impl<'link> DsoSym<'link> {
    /// The record of definition `sym`, whose versym index is `vndx`.
    fn new(sym: &Sym, vndx: u16, readonly: bool, version: Option<&'link [u8]>) -> Self {
        DsoSym {
            other: sym.st_other,
            weak: sym.binding() == STB_WEAK,
            protected: sym.st_other & 3 == 3,
            readonly,
            sym_type: sym.sym_type(),
            first_version: vndx <= 2,
            shndx: sym.st_shndx,
            size: sym.st_size,
            value: sym.st_value,
            version,
        }
    }
    #[inline]
    pub fn variant_cc(self) -> bool {
        self.other & 0x80 != 0
    }
    /// An absolute exported version-node marker has no allocated DSO section.
    pub fn is_absolute(self) -> bool {
        self.shndx == bald_elf_types::SHN_ABS
    }
    pub fn is_common(self) -> bool {
        self.shndx == bald_elf_types::SHN_COMMON
    }
    /// COPY aliases must designate the same storage, not merely equal values.
    pub fn same_location(self, other: Self) -> bool {
        self.shndx == other.shndx && self.value == other.value
    }
    #[inline]
    pub fn location(self) -> (u16, u64) {
        (self.shndx, self.value)
    }
    /// Consumers import IFUNCs as FUNC; the loader reads provider semantics.
    #[inline]
    pub fn import_type(self) -> u8 {
        if self.sym_type == STT_GNU_IFUNC { STT_FUNC } else { self.sym_type }
    }
}

/// The hash [`Definitions::contains_key_hashed`] takes (GNU's, as `.gnu.hash`).
pub fn name_hash(name: &[u8]) -> u32 {
    bald_elf_hash::gnu_hash(name)
}

pub type Map<'link> = FxHashMap<&'link [u8], &'link DsoSym<'link>>;

/// Whether `sym` is read-only in its library: in a read-only section or RELRO.
fn readonly(sections: &[Shdr], relro: &[(u64, u64)], sym: &Sym) -> bool {
    sections.get(sym.st_shndx as usize).is_some_and(|s| s.sh_flags & bald_elf_types::SHF_WRITE == 0)
        || relro.iter().any(|&(start, size)| sym.st_value >= start && sym.st_value - start < size)
}

/// Record addresses, held as integers so `Definitions` stays covariant in
/// 'link. Each is written once, before its state becomes 2.
struct Addresses(Box<[std::cell::UnsafeCell<MaybeUninit<usize>>]>);
// SAFETY: an address is written by the one thread that moved its state from
// 0 to 1, and read only after the state is 2 (release/acquire).
unsafe impl Sync for Addresses {}

struct Records<'link>(NonNull<DsoSym<'link>>);
// SAFETY: each record is written once under its slot's state protocol.
unsafe impl Send for Records<'_> {}
unsafe impl Sync for Records<'_> {}

/// An exact library's keys in symbol order: each visible definition's name
/// (non-hidden ones), then its `name@version`, with the symbol that owns it.
struct KeyList<'link> {
    keys: Vec<&'link [u8]>,
    symbols: Vec<u32>,
}

/// A finished run's base keys and symbols, versioned keys, and the bytes
/// those keys are spelled in.
type Run<'link> = (Vec<&'link [u8]>, Vec<u32>, Vec<(usize, usize, u32)>, &'link [u8]);

/// The key list, collected as the parse reads each definition.
pub struct KeyListBuilder<'link> {
    keys: Vec<&'link [u8]>,
    symbols: Vec<u32>,
    /// Each versioned key's start and length in `bytes`, and its symbol.
    versioned: Vec<(usize, usize, u32)>,
    bytes: Vec<u8>,
    /// Later runs, in symbol order, joined only when the list is finished.
    later: Vec<KeyListBuilder<'link>>,
}

impl<'link> KeyListBuilder<'link> {
    pub fn with_capacity(symbols: usize) -> Self {
        KeyListBuilder {
            keys: Vec::with_capacity(2 * symbols),
            symbols: Vec::with_capacity(2 * symbols),
            versioned: Vec::with_capacity(symbols),
            // Room for typical C++ names and version tags; only what is
            // written is touched.
            bytes: Vec::with_capacity(64 * symbols),
            later: Vec::new(),
        }
    }

    /// Definition `index`, named `name`, in symbol order: its base key unless
    /// `hidden`, and its `name@version` key if it has a version.
    #[inline]
    pub fn push(&mut self, name: &'link [u8], index: usize, hidden: bool, version: Option<&[u8]>) {
        if !hidden {
            self.keys.push(name);
            self.symbols.push(index as u32);
        }
        if let Some(version) = version {
            self.versioned.push((self.bytes.len(), name.len() + 1 + version.len(), index as u32));
            self.bytes.extend_from_slice(name);
            self.bytes.push(b'@');
            self.bytes.extend_from_slice(version);
        }
    }

    /// Append a later run of definitions, keeping symbol order. Runs are
    /// only queued here; `finish` copies them into place in parallel.
    pub fn append(&mut self, mut later: Self) {
        let rest = std::mem::take(&mut later.later);
        self.later.push(later);
        self.later.extend(rest);
    }

    /// Every base key in symbol order, then every versioned key in symbol
    /// order: the order one builder pushing every run would produce.
    fn finish(mut self, storage: &'link LinkStorage) -> KeyList<'link> {
        let later = std::mem::take(&mut self.later);
        let runs: Vec<KeyListBuilder<'link>> = std::iter::once(self).chain(later).collect();
        let runs: Vec<Run<'link>> = runs
            .into_iter()
            .map(|run| (run.keys, run.symbols, run.versioned, &storage.retain(run.bytes)[..]))
            .collect();
        let base: usize = runs.iter().map(|run| run.0.len()).sum();
        let total = base + runs.iter().map(|run| run.2.len()).sum::<usize>();
        let mut keys: Vec<&'link [u8]> = Vec::with_capacity(total);
        let mut symbols: Vec<u32> = Vec::with_capacity(total);
        {
            type Slots<'a, 'link> = (&'a mut [MaybeUninit<&'link [u8]>], &'a mut [MaybeUninit<u32>]);
            let (mut key_base, mut key_versioned) = keys.spare_capacity_mut()[..total].split_at_mut(base);
            let (mut symbol_base, mut symbol_versioned) = symbols.spare_capacity_mut()[..total].split_at_mut(base);
            let mut slots: Vec<(Slots<'_, 'link>, Slots<'_, 'link>)> = Vec::with_capacity(runs.len());
            for run in &runs {
                let (k, rest) = std::mem::take(&mut key_base).split_at_mut(run.0.len());
                key_base = rest;
                let (s, rest) = std::mem::take(&mut symbol_base).split_at_mut(run.0.len());
                symbol_base = rest;
                let (vk, rest) = std::mem::take(&mut key_versioned).split_at_mut(run.2.len());
                key_versioned = rest;
                let (vs, rest) = std::mem::take(&mut symbol_versioned).split_at_mut(run.2.len());
                symbol_versioned = rest;
                slots.push(((k, s), (vk, vs)));
            }
            let fill = |(run, ((k, s), (vk, vs))): (&Run<'link>, (Slots<'_, 'link>, Slots<'_, 'link>))| {
                for (slot, &key) in k.iter_mut().zip(&run.0) {
                    slot.write(key);
                }
                for (slot, &symbol) in s.iter_mut().zip(&run.1) {
                    slot.write(symbol);
                }
                for ((key, symbol), &(start, len, index)) in vk.iter_mut().zip(vs.iter_mut()).zip(&run.2) {
                    key.write(&run.3[start..start + len]);
                    symbol.write(index);
                }
            };
            if runs.len() > 1 {
                use rayon::iter::IntoParallelIterator;
                runs.par_iter().zip(slots.into_par_iter()).for_each(fill);
            } else {
                runs.iter().zip(slots).for_each(fill);
            }
        }
        // SAFETY: the slots above partition the first `total` elements of
        // each vector, and every slot was written.
        unsafe {
            keys.set_len(total);
            symbols.set_len(total);
        }
        KeyList { keys, symbols }
    }
}

struct Source<'link> {
    lookup: Lookup<'link>,
    records: Records<'link>,
    /// Fill state per record: 0 empty, 1 being written, 2 ready.
    states: Box<[AtomicU8]>,
    addresses: Addresses,
    sections: &'link [Shdr],
    relro: &'link [(u64, u64)],
    storage: &'link LinkStorage,
    /// Whether any record would enter the map.
    any: bool,
    /// Whether the library is exact (see the crate docs).
    exact: OnceLock<bool>,
    /// Set once every record a walk can yield has been filled.
    filled: OnceLock<()>,
    /// The key list, its lifetime erased as for `Definitions::map`.
    list: OnceLock<KeyList<'static>>,
}

impl<'link> Source<'link> {
    fn exact(&self) -> bool {
        *self.exact.get_or_init(|| self.lookup.distinct())
    }

    fn list(&self) -> &KeyList<'link> {
        let list = self.list.get().expect("set when the library is parsed");
        // SAFETY: as for `Definitions::cell`.
        unsafe { &*std::ptr::from_ref(list).cast::<KeyList<'link>>() }
    }

    /// Fill every record the key list names before a full walk, in parallel:
    /// a walk then reads them instead of filling each one serially.
    fn fill(&self) {
        self.filled.get_or_init(|| {
            let symbols = &self.list().symbols;
            if symbols.len() < 4096 {
                return;
            }
            symbols.par_chunks(1024).for_each(|chunk| {
                for &index in chunk {
                    self.record(index as usize);
                }
            });
        });
    }

    fn record(&self, index: usize) -> &&'link DsoSym<'link> {
        let state = &self.states[index];
        let address = self.addresses.0[index].get();
        if state.load(Ordering::Acquire) != 2 {
            if state.compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire).is_ok() {
                let sym = &self.lookup.symbols()[index];
                let vndx = self.lookup.versym(index) & !VERSYM_HIDDEN;
                let version = (vndx > VER_NDX_GLOBAL).then(|| self.lookup.version_name(vndx)).flatten();
                let record = DsoSym::new(sym, vndx, readonly(self.sections, self.relro, sym), version);
                // SAFETY: index < count; this thread alone writes this record
                // and its address.
                unsafe {
                    let place = self.records.0.add(index);
                    place.write(record);
                    (*address).write(place.as_ptr() as usize);
                }
                state.store(2, Ordering::Release);
            } else {
                while state.load(Ordering::Acquire) != 2 {
                    std::hint::spin_loop();
                }
            }
        }
        // SAFETY: state 2 means the record and its address are written, and
        // neither changes again; an address has the layout of a reference.
        unsafe { &*address.cast::<&'link DsoSym<'link>>() }
    }

    fn build_map(&self) -> Map<'link> {
        let lookup = &self.lookup;
        let count = lookup.symbols().len();
        let mut map = Map::default();
        map.reserve(2 * count);
        let mut versioned: Vec<(&'link [u8], &'link [u8], &'link DsoSym<'link>)> = Vec::new();
        for index in 0..count {
            let Some((name, raw)) = lookup.visible(index) else { continue };
            let entry = *self.record(index);
            if raw & VERSYM_HIDDEN == 0 {
                map.entry(name)
                    .and_modify(|current| {
                        if current.weak && !entry.weak {
                            *current = entry;
                        }
                    })
                    .or_insert(entry);
            }
            if let Some(version) = entry.version {
                versioned.push((name, version, entry));
            }
        }
        // Explicit-version keys, packed into one buffer, first key winning.
        let total: usize = versioned.iter().map(|(name, version, _)| name.len() + 1 + version.len()).sum();
        let mut buffer: Vec<u8> = Vec::with_capacity(total);
        for (name, version, _) in &versioned {
            buffer.extend_from_slice(name);
            buffer.push(b'@');
            buffer.extend_from_slice(version);
        }
        let buffer: &'link [u8] = self.storage.retain(buffer);
        let mut offset = 0;
        for (name, version, entry) in &versioned {
            let end = offset + name.len() + 1 + version.len();
            map.entry(&buffer[offset..end]).or_insert(*entry);
            offset = end;
        }
        map
    }
}

#[derive(Clone)]
pub struct Definitions<'link> {
    /// The eager map, its lifetime erased: `OnceLock` is invariant, and a
    /// `SharedObject` must stay covariant in 'link. [`Definitions::cell`] and
    /// [`Definitions::cell_mut`] restore it.
    map: OnceLock<Map<'static>>,
    source: Option<Arc<Source<'link>>>,
    /// An edit changed the map: an exact library's walks filter through it.
    edited: bool,
    /// Each key's link-keyed confirmation hash, in [`Definitions::keys`]
    /// order; an edit drops it.
    confirms: OnceLock<Confirms>,
}

/// Confirmation hashes and the link keys (address and first words) they use.
#[derive(Clone)]
struct Confirms {
    keys: (usize, [u64; 2]),
    hashes: Box<[u64]>,
}

fn keys_identity(keys: &bald_input_name::NameHashKeys) -> (usize, [u64; 2]) {
    let words = keys.words();
    (std::ptr::from_ref(keys) as usize, [words[0], words[1]])
}

impl Default for Definitions<'_> {
    fn default() -> Self {
        Self::eager(Map::default())
    }
}

impl<'link> From<Map<'link>> for Definitions<'link> {
    fn from(map: Map<'link>) -> Self {
        Self::eager(map)
    }
}

/// A walk of an exact library's keys, or of the map.
pub struct Iter<'a, 'link>(Walk<'a, 'link>);

enum Walk<'a, 'link> {
    Map(std::collections::hash_map::Iter<'a, &'link [u8], &'link DsoSym<'link>>),
    List {
        source: &'a Source<'link>,
        keys: std::iter::Zip<std::slice::Iter<'a, &'link [u8]>, std::slice::Iter<'a, u32>>,
        /// After an edit, the map the walk keeps to.
        edited: Option<&'a Map<'link>>,
    },
}

impl<'a, 'link> Iterator for Iter<'a, 'link> {
    type Item = (&'a &'link [u8], &'a &'link DsoSym<'link>);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Walk::Map(iter) => iter.next(),
            Walk::List { source, keys, edited } => {
                for (key, &symbol) in keys.by_ref() {
                    match edited {
                        Some(map) => {
                            if let Some(record) = map.get(*key) {
                                return Some((key, record));
                            }
                        }
                        None => return Some((key, source.record(symbol as usize))),
                    }
                }
                None
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Walk::Map(iter) => iter.size_hint(),
            Walk::List { keys, edited: None, .. } => keys.size_hint(),
            Walk::List { keys, .. } => (0, keys.size_hint().1),
        }
    }
}

impl<'link> Definitions<'link> {
    pub fn eager(map: Map<'link>) -> Self {
        // SAFETY: only the lifetime changes; see `cell`.
        let map = unsafe { std::mem::transmute::<Map<'link>, Map<'static>>(map) };
        Definitions { map: OnceLock::from(map), source: None, edited: false, confirms: OnceLock::new() }
    }

    /// Definitions answered from `lookup`, with `records` (one per dynsym entry,
    /// uninitialised) holding the records a lookup or walk fills in. `any` says
    /// whether the library has a definition the map would hold.
    pub fn lazy(
        storage: &'link LinkStorage,
        lookup: Lookup<'link>,
        records: &'link mut [MaybeUninit<DsoSym<'link>>],
        sections: &'link [Shdr],
        relro: &'link [(u64, u64)],
        any: bool,
        keys: KeyListBuilder<'link>,
    ) -> Self {
        let count = records.len();
        let list = keys.finish(storage);
        // SAFETY: only the lifetime changes; see `cell`.
        let list = unsafe { std::mem::transmute::<KeyList<'link>, KeyList<'static>>(list) };
        let states = (0..count).map(|_| AtomicU8::new(0)).collect();
        // SAFETY: an uninitialised `MaybeUninit` is a valid value.
        let addresses = Addresses(unsafe {
            Box::<[std::cell::UnsafeCell<MaybeUninit<usize>>]>::new_uninit_slice(count).assume_init()
        });
        let records = Records(NonNull::from(records).cast());
        let source = Source {
            lookup,
            records,
            states,
            addresses,
            sections,
            relro,
            storage,
            any,
            exact: OnceLock::new(),
            filled: OnceLock::new(),
            list: OnceLock::from(list),
        };
        Definitions { map: OnceLock::new(), source: Some(Arc::new(source)), edited: false, confirms: OnceLock::new() }
    }

    /// The map cell at this value's lifetime. Sound because 'link can only
    /// shrink through a shared reference or by moving the value: what a
    /// shorter-lived view reads, it reads at its own lifetime, and only an
    /// owned or `&mut` value (whose 'link cannot shrink) inserts.
    fn cell(&self) -> &OnceLock<Map<'link>> {
        // SAFETY: identical layout; lifetimes are erased at run time.
        unsafe { &*std::ptr::from_ref(&self.map).cast::<OnceLock<Map<'link>>>() }
    }

    fn cell_mut(&mut self) -> &mut OnceLock<Map<'link>> {
        // SAFETY: as for `cell`; `&mut self` pins 'link.
        unsafe { &mut *std::ptr::from_mut(&mut self.map).cast::<OnceLock<Map<'link>>>() }
    }

    /// Each key's `bald_input_name::name_confirm` under `keys`, in
    /// [`Definitions::keys`] order, computed once for the link's passes
    /// that hash every definition. None while another link's keys hold it.
    #[track_caller]
    pub fn confirms(&self, keys: &bald_input_name::NameHashKeys) -> Option<&[u64]> {
        let cached = self.confirms.get_or_init(|| {
            let hash = |name: &&[u8]| bald_input_name::name_confirm(keys, name);
            let hashes = match self.key_slice() {
                Some(names) if names.len() >= 1024 => names.par_iter().with_min_len(256).map(hash).collect(),
                Some(names) => names.iter().map(hash).collect(),
                None => self.keys().map(hash).collect(),
            };
            Confirms { keys: keys_identity(keys), hashes }
        });
        (cached.keys == keys_identity(keys)).then_some(&cached.hashes[..])
    }

    /// Whether an edit (LTO) has changed these definitions since the parse.
    pub fn is_edited(&self) -> bool {
        self.edited
    }

    /// Whether walks run in symbol order (an exact library; see the crate docs).
    pub fn in_symbol_order(&self) -> bool {
        self.exact().is_some()
    }

    fn exact(&self) -> Option<&Source<'link>> {
        self.source.as_deref().filter(|source| source.exact())
    }

    /// The eager map, built on first use. Walks should use [`Definitions::iter`]
    /// and friends, which an exact library answers without it.
    #[track_caller]
    pub fn map(&self) -> &Map<'link> {
        if bald_env::defs_trace() && self.source.is_some() && self.cell().get().is_none() {
            eprintln!("bald: definitions built at {}", std::panic::Location::caller());
        }
        self.cell().get_or_init(|| self.source.as_deref().map(Source::build_map).unwrap_or_default())
    }

    /// The eager map, for an edit; later lookups read it instead of the table.
    #[track_caller]
    pub fn map_mut(&mut self) -> &mut Map<'link> {
        self.map();
        self.edited = true;
        self.confirms = OnceLock::new();
        self.cell_mut().get_mut().expect("built above")
    }

    pub fn get(&self, name: &[u8]) -> Option<&&'link DsoSym<'link>> {
        if let Some(map) = self.cell().get() {
            return map.get(name);
        }
        let source = self.source.as_deref()?;
        if !source.lookup.hashed() {
            return self.map().get(name);
        }
        source.lookup.find(name).map(|index| source.record(index))
    }

    /// The version of the definition `name` resolves to (as `get` would),
    /// without filling its record: None when there is no such definition.
    pub fn version_of(&self, name: &[u8]) -> Option<Option<&'link [u8]>> {
        match self.source.as_deref() {
            Some(source) if self.cell().get().is_none() && source.lookup.hashed() => {
                let index = source.lookup.find(name)?;
                let vndx = source.lookup.versym(index) & !VERSYM_HIDDEN;
                Some((vndx > VER_NDX_GLOBAL).then(|| source.lookup.version_name(vndx)).flatten())
            }
            _ => self.get(name).map(|symbol| symbol.version),
        }
    }

    /// The symbol index the library's `.gnu.hash` resolves `name` to, or
    /// None when there is no covering table.
    pub fn hashed(&self, name: &[u8]) -> Option<Option<usize>> {
        let source = self.source.as_deref().filter(|source| source.lookup.hashed())?;
        Some(source.lookup.find(name))
    }

    /// [`Definitions::contains_key`] with `name`'s [`name_hash`], for a
    /// caller that asks many libraries about one name.
    pub fn contains_key_hashed(&self, name: &[u8], hash: u32) -> bool {
        if let Some(map) = self.cell().get() {
            return map.contains_key(name);
        }
        match self.source.as_deref() {
            Some(source) if source.lookup.hashed() => source.lookup.find_hashed(name, hash).is_some(),
            Some(_) => self.map().contains_key(name),
            None => false,
        }
    }

    pub fn contains_key(&self, name: &[u8]) -> bool {
        if let Some(map) = self.cell().get() {
            return map.contains_key(name);
        }
        match self.source.as_deref() {
            Some(source) if source.lookup.hashed() => source.lookup.find(name).is_some(),
            Some(_) => self.map().contains_key(name),
            None => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        match (self.cell().get(), self.source.as_deref()) {
            (Some(map), _) => map.is_empty(),
            (None, Some(source)) => !source.any,
            (None, None) => true,
        }
    }

    #[track_caller]
    pub fn len(&self) -> usize {
        match self.exact() {
            Some(source) if !self.edited => source.list().keys.len(),
            _ => self.map().len(),
        }
    }

    #[track_caller]
    pub fn get_key_value(&self, name: &[u8]) -> Option<(&&'link [u8], &&'link DsoSym<'link>)> {
        self.map().get_key_value(name)
    }

    /// Every key and record: in symbol order for an exact library, else in
    /// the map's order.
    #[track_caller]
    pub fn iter(&self) -> Iter<'_, 'link> {
        match self.exact() {
            Some(source) => {
                source.fill();
                let list = source.list();
                let edited = self.edited.then(|| self.map());
                Iter(Walk::List { source, keys: list.keys.iter().zip(list.symbols.iter()), edited })
            }
            None => Iter(Walk::Map(self.map().iter())),
        }
    }

    /// An exact, unedited library's keys, in [`Definitions::iter`]'s order.
    pub fn key_slice(&self) -> Option<&[&'link [u8]]> {
        self.exact().filter(|_| !self.edited).map(|source| &source.list().keys[..])
    }

    /// Every key, in [`Definitions::iter`]'s order, without its record.
    #[track_caller]
    pub fn keys(&self) -> impl Iterator<Item = &&'link [u8]> + '_ {
        let listed = self.exact().filter(|_| !self.edited).map(|source| source.list().keys.iter());
        let walked = listed.is_none().then(|| self.iter().map(|(key, _)| key));
        listed.into_iter().flatten().chain(walked.into_iter().flatten())
    }

    #[track_caller]
    pub fn values(&self) -> impl Iterator<Item = &&'link DsoSym<'link>> + '_ {
        self.iter().map(|(_, value)| value)
    }

    /// For an exact, unedited library: keys `range` of its key list (see
    /// [`Definitions::key_count`]), each with the index of the symbol that
    /// owns it, without records. False (nothing visited) otherwise.
    pub fn for_each_key(&self, range: std::ops::Range<usize>, mut visit: impl FnMut(&'link [u8], usize)) -> bool {
        let Some(source) = self.exact().filter(|_| !self.edited) else { return false };
        let list = source.list();
        for (key, &symbol) in list.keys[range.clone()].iter().zip(&list.symbols[range]) {
            visit(key, symbol as usize);
        }
        true
    }

    /// Key `at` of an exact, unedited library's key list, with the index of
    /// the symbol that owns it.
    pub fn key_at(&self, at: usize) -> Option<(&'link [u8], usize)> {
        let list = self.exact().filter(|_| !self.edited)?.list();
        Some((list.keys.get(at)?, *list.symbols.get(at)? as usize))
    }

    /// The number of keys of an exact, unedited library, for
    /// [`Definitions::for_each_key`]; zero otherwise.
    pub fn key_count(&self) -> usize {
        self.exact().filter(|_| !self.edited).map_or(0, |source| source.list().keys.len())
    }

    /// Symbol `index`'s raw `.dynsym` entry, for an exact library: what a walk
    /// can test before it pays for the record.
    pub fn raw_symbol(&self, index: usize) -> Option<&'link Sym> {
        self.exact().and_then(|source| source.lookup.symbols().get(index))
    }

    /// The record of symbol `index` of an exact library, as a walk yields it.
    pub fn record(&self, index: usize) -> Option<&&'link DsoSym<'link>> {
        self.exact().map(|source| source.record(index))
    }

    /// [`Definitions::iter`] in parallel, in the same order where it matters
    /// (indexed for an exact library).
    #[track_caller]
    pub fn par_iter(&self) -> impl ParallelIterator<Item = (&&'link [u8], &&'link DsoSym<'link>)> + '_ {
        match self.exact().filter(|_| !self.edited) {
            Some(source) => {
                source.fill();
                let list = source.list();
                rayon::iter::Either::Left(
                    list.keys
                        .par_iter()
                        .zip(list.symbols.par_iter())
                        .map(|(key, &symbol)| (key, source.record(symbol as usize))),
                )
            }
            None => rayon::iter::Either::Right(rayon::iter::IntoParallelIterator::into_par_iter(
                self.iter().collect::<Vec<_>>(),
            )),
        }
    }
}

impl<'a, 'link> IntoIterator for &'a Definitions<'link> {
    type Item = (&'a &'link [u8], &'a &'link DsoSym<'link>);
    type IntoIter = Iter<'a, 'link>;
    #[track_caller]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'link> std::ops::Index<&[u8]> for Definitions<'link> {
    type Output = &'link DsoSym<'link>;
    fn index(&self, name: &[u8]) -> &Self::Output {
        self.get(name).expect("a defined name")
    }
}
