use bald_archive_extract as archive_extract;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use std::sync::Arc;

pub type ParsedCoff<'a> = Arc<coff::CoffObject<'a>>;

pub const COMPACT_INPUT_ARENA_MIN_FILES: usize = 64;
pub const COMPACT_INPUT_ARENA_BLOCK: usize = 512 * 1024;

/// Translate a COFF object's symbol table into the format-neutral state used
/// by lazy archive extraction. A common symbol is a definition for this
/// purpose: it satisfies an unresolved reference unless a real definition is
/// already present, and must not spuriously pull an archive member.
pub fn coff_local_export_target(value: &[u8]) -> Option<&[u8]> {
    let end = value
        .iter()
        .position(|&byte| byte == b',')
        .unwrap_or(value.len());
    let spec = &value[..end];
    match spec.iter().position(|&byte| byte == b'=') {
        Some(equal) => {
            let target = &spec[equal + 1..];
            // An aliased target containing a dot is a PE forwarder string,
            // not a local definition to extract. An unaliased dotted public
            // name remains an ordinary COFF root.
            (!target.is_empty() && !target.contains(&b'.')).then_some(target)
        }
        None => (!spec.is_empty()).then_some(spec),
    }
}

struct ArchiveName<'a> {
    hash: u64,
    name: std::borrow::Cow<'a, [u8]>,
    id: usize,
}
impl bald_name_table::NameEntry<()> for ArchiveName<'_> {
    type Id = usize;
    fn name<'a>(&'a self, _: &'a ()) -> &'a [u8] {
        &self.name
    }
    fn hash(&self, _: &()) -> u64 {
        self.hash
    }
    fn id(&self) -> usize {
        self.id
    }
}

#[derive(Default)]
pub struct ArchiveNames<'a> {
    ids: hashbrown::HashTable<ArchiveName<'a>>,
}
impl<'a> ArchiveNames<'a> {
    pub fn symbol_count(&self) -> usize {
        self.ids.len()
    }

    pub fn lookup(&self, name: &[u8]) -> Option<usize> {
        bald_name_table::find(&self.ids, &(), bald_name_table::hash_slice(name), name)
    }
    pub fn intern(&mut self, name: &[u8]) -> usize {
        let hash = bald_name_table::hash_slice(name);
        bald_name_table::intern(&mut self.ids, &mut (), hash, name, |_, name, id| {
            Some(ArchiveName {
                hash,
                name: std::borrow::Cow::Owned(name.to_vec()),
                id,
            })
        })
        .expect("archive interning always supplies an ID")
    }
    pub fn intern_borrowed(&mut self, name: &'a [u8]) -> usize {
        self.intern_cow(std::borrow::Cow::Borrowed(name))
    }
    pub fn intern_owned(&mut self, name: Vec<u8>) -> usize {
        self.intern_cow(std::borrow::Cow::Owned(name))
    }
    pub fn intern_cow(&mut self, name: std::borrow::Cow<'a, [u8]>) -> usize {
        let hash = bald_name_table::hash_slice(&name);
        bald_name_table::intern(&mut self.ids, &mut (), hash, name, |_, name, id| {
            Some(ArchiveName { hash, name, id })
        })
        .expect("archive interning always supplies an ID")
    }
}

pub struct CachedArchive<'a> {
    pub members: Vec<(u64, coff_archive::Member<'a>)>,
}

#[derive(Default)]
pub struct ArchiveSymbols {
    pub defined: Vec<usize>,
    pub undefined: Vec<usize>,
    pub weak_indices: Vec<usize>,
}

impl archive_extract::SymbolIds for ArchiveSymbols {
    fn defined(&self) -> &[usize] {
        &self.defined
    }
    fn undefined(&self) -> &[usize] {
        &self.undefined
    }
}

/// Input slots are append-only during default-library discovery. Cache only
/// immutable metadata: every restart still constructs a fresh resolution graph
/// in command-line order, including weak aliases and first-definition choices.
#[derive(Default)]
pub struct ExtractionCache<'a> {
    pub names: ArchiveNames<'a>,
    pub indexed_inputs: usize,
    pub prefetched_archives: rustc_hash::FxHashSet<usize>,
    pub object_slots: Vec<usize>,
    pub bitcode_slots: Vec<usize>,
    pub definers: Vec<Option<(usize, u64)>>,
    pub archives: rustc_hash::FxHashMap<usize, CachedArchive<'a>>,
    pub summaries: rustc_hash::FxHashMap<(usize, u64), std::sync::Arc<ArchiveSymbols>>,
    pub objects: rustc_hash::FxHashMap<(usize, u64), ParsedCoff<'a>>,
    pub missing_definers: rustc_hash::FxHashSet<usize>,
    pub completed: Option<CompletedExtraction<'a>>,
}

pub struct CompletedExtraction<'a> {
    pub entry: String,
    pub eager_count: usize,
    pub objects: Vec<ParsedCoff<'a>>,
    pub imports: Vec<coff_archive::ShortImport>,
}

pub fn cached_archive_symbols<'a>(
    object: &coff::CoffObject<'a>,
    key: (usize, u64),
    names: &mut ArchiveNames<'a>,
    summaries: &mut rustc_hash::FxHashMap<(usize, u64), std::sync::Arc<ArchiveSymbols>>,
) -> std::sync::Arc<ArchiveSymbols> {
    summaries
        .entry(key)
        .or_insert_with(|| std::sync::Arc::new(coff_archive_symbols(object, names)))
        .clone()
}

pub fn coff_archive_symbols<'a>(
    o: &coff::CoffObject<'a>,
    names: &mut ArchiveNames<'a>,
) -> ArchiveSymbols {
    let mut symbols = ArchiveSymbols::default();
    for (index, s) in o.symbols.iter().enumerate() {
        if s.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
            // A weak external is an alias record, not an ordinary definition.
            // Once its member is selected, its auxiliary target becomes a
            // reachability root (LLVM-MinGW UCRT import libraries rely on
            // this to pull the underlying short-import member).
            if let Some(fallback) =
                o.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))
            {
                // Retain indices, not new name IDs: default-library restarts
                // must preserve the original interning and alias-root order.
                symbols.weak_indices.push(index);
                if o.symbols.get(fallback.index()).is_some() {
                    symbols
                        .undefined
                        .push(names.intern_borrowed(o.symbol_name_at(fallback)));
                }
            }
            continue;
        }
        if s.section_number > 0
            || s.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
            || s.common_size().is_some()
        {
            symbols.defined.push(names.intern_borrowed(
                o.symbol_name_at(bald_coff_types::SymbolId::from_usize_unchecked(index)),
            ));
        } else if s.section_number == bald_coff_types::IMAGE_SYM_UNDEFINED {
            symbols.undefined.push(names.intern_borrowed(
                o.symbol_name_at(bald_coff_types::SymbolId::from_usize_unchecked(index)),
            ));
        }
    }
    // `/INCLUDE:name` in `.drectve` is an artificial undefined reference.
    // Its main purpose is to pull registration/metadata objects that no code
    // relocation names. Directives in a newly extracted member participate in
    // the same fixpoint, so forced references can be transitive.
    symbols.undefined.extend(
        o.directive_values(b"include")
            .filter(|name| !name.is_empty())
            .map(|name| names.intern(name)),
    );
    // A local `/EXPORT:public=target` is also a reachability root. This is
    // observable when `target` lives only in a static library: link.exe/LLD
    // extract that member even though no relocation references it. Forwarded
    // exports deliberately do not create a local undefined reference.
    symbols.undefined.extend(
        o.directive_values(b"export")
            .filter_map(coff_local_export_target)
            .map(|name| names.intern(name)),
    );
    symbols
}
#[cfg(test)]
mod tests {
    use super::*;
    use bald_llvm_lto_types::ModuleMetadata;
    use bald_pe_driver_lto::lto::summary;
    #[test]
    fn archive_names_preserve_borrows_and_owned_names_across_growth() {
        let mut names = ArchiveNames::default();
        let borrowed = b"borrowed";
        let id = names.intern_borrowed(borrowed);
        assert_eq!(names.intern(borrowed), id);
        assert_eq!(names.intern_owned(borrowed.to_vec()), id);
        for i in 0..1024 {
            let name = format!("symbol_{i}").into_bytes();
            let id = names.intern_owned(name.clone());
            assert_eq!(names.lookup(&name), Some(id));
            assert_eq!(names.intern(&name), id);
        }
        let entry = names.ids.iter().find(|entry| entry.id == id).unwrap();
        assert!(matches!(entry.name, std::borrow::Cow::Borrowed(_)));
        assert_eq!(entry.name.as_ptr(), borrowed.as_ptr());
        assert_eq!(names.ids.len(), 1025);
    }

    #[test]
    fn symbol_views_preserve_resolution_kinds_and_directives() {
        let metadata = ModuleMetadata {
            adapter_symbols_ordered: false,
            triple: b"x86_64-pc-windows-msvc".to_vec(),
            linker_options: b" /DEFAULTLIB:runtime /INCLUDE:root".to_vec(),
            symbols: vec![
                (b"ordinary_definition".to_vec(), 0x1900),
                (b"common".to_vec(), 0x1a00),
                (b"undefined".to_vec(), 0x400),
                (b"weak_definition".to_vec(), 0x1b00),
                (b"weak_undefined".to_vec(), 0x500),
                (b"internal".to_vec(), 0x900),
            ],
        };
        let (bytes, preserve) = summary(0x8664, &metadata).unwrap();
        let object = coff::CoffObject::parse("summary", &bytes).unwrap();
        let mut names = ArchiveNames::default();
        let symbols = coff_archive_symbols(&object, &mut names);
        for name in [
            b"ordinary_definition".as_slice(),
            b"common",
            b"weak_definition",
        ] {
            assert!(symbols.defined.contains(&names.lookup(name).unwrap()));
            assert!(
                preserve
                    .iter()
                    .any(|&index| metadata.symbols[index].0 == name)
            );
        }
        for name in [b"undefined".as_slice(), b"root"] {
            assert!(symbols.undefined.contains(&names.lookup(name).unwrap()));
        }
        assert!(names.lookup(b"weak_undefined").is_none());
        assert!(names.lookup(b"internal").is_none());
        assert_eq!(
            object.directive_values(b"defaultlib").next().unwrap(),
            b"runtime"
        );
    }
}
