//! Per-link Mach-O symbol-name interning.

use hashbrown::HashTable;
use std::borrow::Cow;
use std::ops::Index;

use bald_macho_ids::{InputSymbolId, ObjectId};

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
    pub const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<NameId>()];

/// Owns each distinct Mach-O symbol name exactly once for the duration of a link.
///
/// The hash table stores compact IDs rather than another owned copy of each key.
/// Resolving an ID is a direct vector index and interning does not allocate for an
/// already-seen name.
#[derive(Default)]
pub struct NameTable {
    storage: NameStorage,
    ids: HashTable<NameId>,
}

/// Every name's bytes, back to back in one allocation.
#[derive(Default)]
struct NameStorage {
    bytes: Vec<u8>,
    /// `ends[i]` is where name `i` ends in `bytes`.
    ends: Vec<usize>,
    hashes: Vec<u64>,
}

impl NameStorage {
    #[inline]
    fn get(&self, index: usize) -> &[u8] {
        let start = index
            .checked_sub(1)
            .map_or(0, |previous| self.ends[previous]);
        &self.bytes[start..self.ends[index]]
    }

    #[inline]
    fn push(&mut self, name: &[u8], hash: u64) {
        self.bytes.extend_from_slice(name);
        self.ends.push(self.bytes.len());
        self.hashes.push(hash);
    }
}

impl bald_name_table::NameEntry<NameStorage> for NameId {
    type Id = Self;
    fn name<'a>(&'a self, storage: &'a NameStorage) -> &'a [u8] {
        storage.get(self.index())
    }
    fn hash(&self, storage: &NameStorage) -> u64 {
        storage.hashes[self.index()]
    }
    fn id(&self) -> Self {
        *self
    }
}

/// Flat object-symbol matrix used to resolve input symbol names without hashing.
///
/// `starts` has one entry per object plus a final end offset; all symbol IDs are
/// contiguous. This replaces both repeated symbol-name hashing and one allocation
/// per object's inner vector.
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
    pub fn object(&self, object: ObjectId) -> &[NameId] {
        let object = object.index();
        &self.names[self.starts[object]..self.starts[object + 1]]
    }
}

impl NameTable {
    /// A table with room for `names` distinct names of `bytes` total bytes
    /// before it grows.
    pub fn with_capacity(names: usize, bytes: usize) -> Self {
        Self {
            storage: NameStorage {
                bytes: Vec::with_capacity(bytes),
                ends: Vec::with_capacity(names),
                hashes: Vec::with_capacity(names),
            },
            ids: HashTable::with_capacity(names),
        }
    }

    #[inline]
    pub fn intern_unchecked(&mut self, name: &[u8]) -> NameId {
        let hash = name_hash(name);
        self.intern_hashed_unchecked(name, hash)
    }

    /// `hash` must be the result of `name_hash(name)`.
    #[inline]
    pub fn intern_hashed_unchecked(&mut self, name: &[u8], hash: u64) -> NameId {
        bald_name_table::intern(
            &mut self.ids,
            &mut self.storage,
            hash,
            name,
            |storage, name, next| {
                let id = NameId::from_usize_unchecked(next);
                storage.push(name, hash);
                Some(id)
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
                storage.push(name, hash);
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
        self.storage.ends.len()
    }

    /// Total bytes of every distinct name.
    #[inline]
    pub fn name_bytes(&self) -> usize {
        self.storage.bytes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.storage.ends.is_empty()
    }
}

impl Index<NameId> for NameTable {
    type Output = [u8];

    #[inline]
    fn index(&self, id: NameId) -> &Self::Output {
        self.get(id)
    }
}

use bald_name_table::hash_bytes as name_hash;

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut table = NameTable::default();
        let mut expected = Vec::new();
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
            assert_eq!(table.intern_hashed_unchecked(&name, name_hash(&name)), id);
        }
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
