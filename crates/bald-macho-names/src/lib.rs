//! Per-link Mach-O symbol-name interning.

use hashbrown::HashTable;
use std::borrow::Cow;
use std::ops::Index;

use bald_macho_ids::InputSymbolId;
use bald_name_table::hash_bytes as name_hash;

/// Render a Mach-O symbol for a linker diagnostic.
///
/// Mach-O adds a leading underscore to external C/C++ symbols, so an Itanium
/// name such as `_Z3foov` is stored as `__Z3foov`. The demangler expects the
/// ABI spelling after removing that platform prefix. Names from other
/// languages, malformed names, and non-UTF-8 names retain their raw spelling.
pub fn diagnostic_symbol(name: &[u8], demangle: bool) -> Cow<'_, str> {
    let raw = String::from_utf8_lossy(name);
    if !demangle {
        return raw;
    }
    let abi_name = name.strip_prefix(b"_").unwrap_or(name);
    cpp_demangle::Symbol::new(abi_name)
        .ok()
        .and_then(|symbol| symbol.demangle().ok())
        .map(Cow::Owned)
        .unwrap_or(raw)
}

/// Identity of one symbol name within a Mach-O link.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameId(u32);

impl NameId {
    #[inline]
    const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// External identity is a name; a file-local identity includes its object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolKey {
    Name(NameId),
    Local(InputSymbolId),
}

impl SymbolKey {
    pub fn new(name: NameId, symbol: InputSymbolId, external: bool) -> Self {
        if external {
            Self::Name(name)
        } else {
            Self::Local(symbol)
        }
    }
}

/// Each distinct Mach-O symbol name exactly once for the duration of a link.
///
/// The hash table stores compact IDs rather than another copy of each key.
/// Resolving an ID is a direct vector index and interning does not allocate for an
/// already-seen name. Input symbol names are borrowed from the inputs, which
/// outlive the link: copying them made interning a fifth slower.
#[derive(Default)]
pub struct NameTable<'n> {
    storage: NameStorage<'n>,
    ids: HashTable<NameId>,
}

/// Where a name's bytes live.
#[derive(Clone, Copy)]
enum Stored<'n> {
    Borrowed(&'n [u8]),
    /// A range of `NameStorage::copied`.
    Copied(usize, usize),
}

#[derive(Default)]
struct NameStorage<'n> {
    names: Vec<Stored<'n>>,
    /// Names interned from transient buffers, back to back.
    copied: Vec<u8>,
    hashes: Vec<u64>,
    bytes: usize,
}

impl<'n> NameStorage<'n> {
    #[inline]
    fn get(&self, index: usize) -> &[u8] {
        match self.names[index] {
            Stored::Borrowed(name) => name,
            Stored::Copied(start, end) => &self.copied[start..end],
        }
    }

    #[inline]
    fn push(&mut self, name: Stored<'n>, hash: u64, len: usize) {
        self.names.push(name);
        self.hashes.push(hash);
        self.bytes += len;
    }

    #[inline]
    fn push_borrowed(&mut self, name: &'n [u8], hash: u64) {
        self.push(Stored::Borrowed(name), hash, name.len());
    }

    #[inline]
    fn push_copied(&mut self, name: &[u8], hash: u64) {
        let start = self.copied.len();
        self.copied.extend_from_slice(name);
        self.push(Stored::Copied(start, self.copied.len()), hash, name.len());
    }
}

impl<'n> bald_name_table::NameEntry<NameStorage<'n>> for NameId {
    type Id = Self;
    fn name<'a>(&'a self, storage: &'a NameStorage<'n>) -> &'a [u8] {
        storage.get(self.index())
    }
    fn hash(&self, storage: &NameStorage<'n>) -> u64 {
        storage.hashes[self.index()]
    }
    fn id(&self) -> Self {
        *self
    }
}

/// Flat object-symbol matrix used to resolve input symbol names without hashing.
///
/// `starts` has one entry per object plus a final end offset; all symbol IDs are
/// contiguous.
#[derive(Default)]
pub struct ObjectNames {
    starts: Vec<usize>,
    names: Vec<NameId>,
}

impl ObjectNames {
    pub fn with_capacity(objects: usize, symbols: usize) -> Self {
        Self {
            starts: Vec::with_capacity(objects + 1),
            names: Vec::with_capacity(symbols),
        }
    }

    #[inline]
    pub fn start_object(&mut self) {
        self.starts.push(self.names.len());
    }

    #[inline]
    pub fn push(&mut self, name: NameId) {
        self.names.push(name);
    }

    #[inline]
    /// Canonicalize references after resolving aliases of imports.
    pub fn remap(&mut self, map: impl Fn(NameId) -> NameId) {
        for name in &mut self.names {
            *name = map(*name);
        }
    }
    pub fn finish(&mut self) {
        self.starts.push(self.names.len());
    }

    #[inline]
    pub fn get(&self, symbol: InputSymbolId) -> NameId {
        let object = symbol.object().index();
        let symbol = symbol.symbol().index();
        debug_assert!(symbol < self.starts[object + 1] - self.starts[object]);
        self.names[self.starts[object] + symbol]
    }
    #[inline]
    #[cfg(test)]
    fn object(&self, object: bald_macho_ids::ObjectId) -> &[NameId] {
        let object = object.index();
        &self.names[self.starts[object]..self.starts[object + 1]]
    }
}

impl<'n> NameTable<'n> {
    /// A table with room for `names` distinct names before it grows.
    pub fn with_capacity(names: usize) -> Self {
        Self {
            storage: NameStorage {
                names: Vec::with_capacity(names),
                hashes: Vec::with_capacity(names),
                ..NameStorage::default()
            },
            ids: HashTable::with_capacity(names),
        }
    }

    /// Intern a name from a transient buffer, copying it on a miss.
    #[inline]
    pub fn intern_unchecked(&mut self, name: &[u8]) -> NameId {
        let hash = name_hash(name);
        bald_name_table::intern(
            &mut self.ids,
            &mut self.storage,
            hash,
            name,
            |storage, name, next| {
                storage.push_copied(name, hash);
                Some(NameId::from_usize_unchecked(next))
            },
        )
        .expect("unchecked interning always supplies an ID")
    }

    /// Intern a name that lives as long as the table, borrowing it.
    /// `hash` must be the result of `name_hash(name)`.
    #[inline]
    pub fn intern_hashed_unchecked(&mut self, name: &'n [u8], hash: u64) -> NameId {
        bald_name_table::intern(
            &mut self.ids,
            &mut self.storage,
            hash,
            name,
            |storage, name, next| {
                storage.push_borrowed(name, hash);
                Some(NameId::from_usize_unchecked(next))
            },
        )
        .expect("unchecked interning always supplies an ID")
    }

    /// Intern streaming input whose total name count cannot be checked first.
    #[inline]
    pub fn try_intern(&mut self, name: &[u8]) -> Option<NameId> {
        let hash = name_hash(name);
        bald_name_table::intern(
            &mut self.ids,
            &mut self.storage,
            hash,
            name,
            |storage, name, next| {
                let id = NameId(u32::try_from(next).ok()?);
                storage.push_copied(name, hash);
                Some(id)
            },
        )
    }

    /// The interning hash, retained for later name-table consumers.
    #[inline]
    pub fn hash(&self, id: NameId) -> u64 {
        self.storage.hashes[id.index()]
    }

    #[inline]
    pub fn find(&self, name: &[u8]) -> Option<NameId> {
        bald_name_table::find(&self.ids, &self.storage, name_hash(name), name)
    }

    #[inline]
    pub fn get(&self, id: NameId) -> &[u8] {
        self.storage.get(id.index())
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.storage.names.len()
    }

    /// Total bytes of every distinct name.
    #[inline]
    pub fn name_bytes(&self) -> usize {
        self.storage.bytes
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.storage.names.is_empty()
    }
}

impl Index<NameId> for NameTable<'_> {
    type Output = [u8];

    #[inline]
    fn index(&self, id: NameId) -> &Self::Output {
        self.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_macho_ids::ObjectId;

    #[test]
    fn interns_each_name_once() {
        let mut names = NameTable::default();
        let foo = names.intern_unchecked(b"_foo");
        let bar = names.intern_unchecked(b"_bar");
        assert_eq!(foo, names.intern_unchecked(b"_foo"));
        assert_ne!(foo, bar);
        assert_eq!(names.len(), 2);
        assert_eq!(&names[bar], b"_bar");
        assert_eq!(names.find(b"_foo"), Some(foo));
        assert_eq!(names.find(b"_missing"), None);
    }

    #[test]
    fn names_and_hashes_survive_growth_and_reused_source_buffers() {
        let mut expected = Vec::new();
        let mut table = NameTable::default();
        for i in 0..4096 {
            let mut name = format!("_function_{i}_{}", "x".repeat(i % 127)).into_bytes();
            let id = table.intern_unchecked(&name);
            expected.push((id, name.clone()));
            name.fill(b'?');
        }
        for (id, name) in expected {
            assert_eq!(table.get(id), name);
            assert_eq!(table.find(&name), Some(id));
            assert_eq!(table.hash(id), name_hash(&name));
            assert_eq!(table.intern_unchecked(&name), id);
        }
    }

    #[test]
    fn borrowed_and_copied_names_share_one_table() {
        let input = b"_borrowed_copied".to_vec();
        let mut table = NameTable::with_capacity(2);
        let borrowed = table.intern_hashed_unchecked(&input[..9], name_hash(&input[..9]));
        let copied = table.intern_unchecked(b"_copied");
        assert_eq!(table.intern_unchecked(b"_borrowed"), borrowed);
        assert_eq!(
            table.intern_hashed_unchecked(&input[9..], name_hash(&input[9..])),
            copied
        );
        assert_eq!(&table[borrowed], b"_borrowed");
        assert_eq!(&table[copied], b"_copied");
        assert_eq!(table.name_bytes(), 16);
    }

    #[test]
    fn object_names_are_flat_and_directly_indexable() {
        let mut object_names = ObjectNames::with_capacity(2, 3);
        object_names.start_object();
        object_names.push(NameId::from_usize_unchecked(4));
        object_names.push(NameId::from_usize_unchecked(7));
        object_names.start_object();
        object_names.push(NameId::from_usize_unchecked(9));
        object_names.finish();
        assert_eq!(
            object_names.object(ObjectId::from_usize_unchecked(0)),
            &[
                NameId::from_usize_unchecked(4),
                NameId::from_usize_unchecked(7)
            ]
        );
        assert_eq!(
            object_names.get(InputSymbolId::from_indices_unchecked(1, 0)),
            NameId::from_usize_unchecked(9)
        );
    }

    #[test]
    fn diagnostic_symbols_demangle_macho_cpp_names_only_when_requested() {
        assert_eq!(diagnostic_symbol(b"__Z3foov", true), "foo()");
        assert_eq!(diagnostic_symbol(b"__Z3foov", false), "__Z3foov");
        assert_eq!(diagnostic_symbol(b"_plain_c", true), "_plain_c");
        assert_eq!(diagnostic_symbol(b"_\xff", true), "_\u{fffd}");
    }
}
