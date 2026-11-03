use anyhow::Result;
use bald_args_common::Input;
use bald_args_macho::MachoArgs;
use bald_macho_input as macho_input;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

/// Reuse a name's hash across the extraction table, sets and worklist while
/// retaining byte equality, including on hash collisions.
#[derive(Clone, Copy, Eq)]
pub struct ArchiveName<'a> {
    pub bytes: &'a [u8],
    hash: u64,
}

impl<'a> ArchiveName<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, hash: bald_name_table::hash_bytes(bytes) }
    }
}

impl PartialEq for ArchiveName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Hash for ArchiveName<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

/// A parsed member's external definitions and references, which lazy archive
/// extraction iterates to a fixpoint.
pub fn macho_archive_symbols<'a>(
    o: &'a macho_input::MachoObject<'_>,
) -> bald_archive_providers::Symbols<ArchiveName<'a>> {
    let mut symbols = bald_archive_providers::Symbols::default();
    for s in &o.symbols {
        if s.is_stab() || !s.is_ext() {
            continue;
        }
        if s.is_defined_sect() || s.is_common() || s.is_absolute() || s.n_type_field() == bald_macho_types::N_INDR {
            let (bytes, hash) = o.sym_name_hashed(s);
            symbols.defined.push(ArchiveName { bytes, hash });
        } else if s.is_undef() {
            let (bytes, hash) = o.sym_name_hashed(s);
            symbols.undefined.push(ArchiveName { bytes, hash });
        }
    }
    if o.has_indirect_symbols {
        for symbol in
            o.symbols.iter().filter(|s| !s.is_stab() && s.is_ext() && s.n_type_field() == bald_macho_types::N_INDR)
        {
            // N_INDR carries an implicit reference even when the assembler
            // omitted a separate undefined nlist for its target.
            symbols.undefined.push(ArchiveName::new(o.indirect_target(symbol)));
        }
    }
    symbols
}

pub enum ArchiveMember<'link> {
    Lazy { name: String, data: &'link [u8], symbols: bald_macho_input::archive::ArchiveSymbols<'link> },
    Parsed(macho_input::MachoObject<'link>),
}

impl<'link> ArchiveMember<'link> {
    pub fn scan(name: String, data: &'link [u8]) -> Result<Self> {
        match bald_macho_input::archive::scan_archive_symbols(&name, data).map_err(bald_error::Error::into_anyhow)? {
            Some(symbols) => Ok(Self::Lazy { name, data, symbols }),
            None => Ok(Self::Parsed(macho_input::parse_bytes(name, data).map_err(bald_error::Error::into_anyhow)?)),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Lazy { name, .. } => name,
            Self::Parsed(object) => &object.name,
        }
    }

    pub fn symbols(&self) -> bald_archive_providers::Symbols<ArchiveName<'_>> {
        match self {
            Self::Lazy { symbols, .. } => bald_archive_providers::Symbols {
                defined: symbols.defined.iter().copied().map(ArchiveName::new).collect(),
                undefined: symbols.undefined.iter().copied().map(ArchiveName::new).collect(),
            },
            Self::Parsed(object) => macho_archive_symbols(object),
        }
    }

    /// Definition bytes for an exporter probe, without reference summaries or hashes.
    pub fn defined_names(&self) -> impl Iterator<Item = &[u8]> + Clone {
        let (names, object) = match self {
            Self::Lazy { symbols, .. } => (symbols.defined.as_slice(), None),
            Self::Parsed(object) => (&[][..], Some(object)),
        };
        names.iter().copied().chain(object.into_iter().flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| {
                    !symbol.is_stab()
                        && symbol.is_ext()
                        && (symbol.is_defined_sect()
                            || symbol.is_common()
                            || symbol.is_absolute()
                            || symbol.n_type_field() == bald_macho_types::N_INDR)
                })
                .map(|symbol| object.sym_name(symbol))
        }))
    }

    pub fn linker_options(&self) -> &[Vec<String>] {
        match self {
            Self::Lazy { .. } => &[],
            Self::Parsed(object) => &object.linker_options,
        }
    }

    pub fn materialize(self) -> Result<macho_input::MachoObject<'link>> {
        match self {
            Self::Lazy { name, data, .. } => {
                macho_input::parse_bytes(name, data).map_err(bald_error::Error::into_anyhow)
            }
            Self::Parsed(object) => Ok(object),
        }
    }
}

pub struct LoadRequest<'view, 'arg> {
    pub output: &'view std::path::Path,
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [PathBuf],
    pub entry: &'view str,
    pub shared: bool,
    pub relocatable: bool,
    pub init: Option<&'view str>,
    pub trace: bool,
    pub why_load: bool,
    pub llvm_options: &'view [String],
    pub options: &'view MachoArgs,
    /// `-u`: names to resolve, from archives if need be.
    pub undefined: &'view [String],
}

#[derive(Clone, Copy)]
pub enum DylibKind {
    Binary,
    Tbd,
}

pub struct LoadedInputs<'link> {
    pub paths: Vec<PathBuf>,
    pub duplicate_archives: Vec<PathBuf>,
    pub hidden_archives: Vec<PathBuf>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylib_paths: Vec<(PathBuf, DylibKind, bool, &'link [u8])>,
    pub target_cputype: i32,
    pub target_subtype: Option<i32>,
    pub explicit_dylibs: usize,
    pub lto_objects: Vec<(PathBuf, &'link [u8])>,
    /// `--lto-emit-llvm`: the optimized bitcode, which is the output.
    pub lto_emitted: Option<&'link [u8]>,
    /// An auto-linked library or framework that was not found, for
    /// `--strict-auto-link` to warn of.
    pub missing_autolinks: Vec<String>,
    /// Warnings for objects left out for being built for another `-arch`.
    pub foreign_objects: Vec<String>,
}
pub enum LoadedInput<'link> {
    Object(macho_input::MachoObject<'link>),
    Dylib(PathBuf, DylibKind, bool, &'link [u8]),
    Archive(Vec<ArchiveMember<'link>>),
    WholeArchive(Vec<macho_input::MachoObject<'link>>),
    ObjcArchive(Vec<macho_input::MachoObject<'link>>, Vec<ArchiveMember<'link>>),
    /// A bitcode input, with its path.
    Bitcode(String, &'link [u8]),
    ArchiveBitcode {
        source_order: Vec<usize>,
        forced: Vec<macho_input::MachoObject<'link>>,
        members: Vec<ArchiveMember<'link>>,
        bitcode: Vec<(String, Option<String>, &'link [u8])>,
        whole: bool,
    },
}

#[derive(Default)]
pub struct LoadedState<'link> {
    pub input_order: Option<Box<rustc_hash::FxHashMap<usize, (usize, usize)>>>,
    pub next_input: usize,
    pub hidden_archives: Vec<PathBuf>,
    pub extra_linker_options: Vec<Vec<String>>,
    pub autolink_seen: rustc_hash::FxHashSet<PathBuf>,
    pub autolink_first: Option<usize>,
    pub autolink_options: rustc_hash::FxHashMap<PathBuf, (bool, String)>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylibs: Vec<(PathBuf, DylibKind, bool, &'link [u8])>,
    pub archive_members: Vec<ArchiveMember<'link>>,
    pub bitcode: Vec<bald_llvm_lto::native::NativeInput<'link>>,
    pub lto_objects: Vec<(PathBuf, &'link [u8])>,
    /// `--lto-emit-llvm`: the optimized bitcode, which is the output.
    pub lto_emitted: Option<&'link [u8]>,
    pub bitcode_members: Vec<(String, bald_llvm_lto::native::NativeInput<'link>)>,
}

#[cfg(test)]
mod archive_hash_tests {
    use super::*;
    use bald_archive_extract as archive_extract;

    #[test]
    fn colliding_names_keep_distinct_members_and_extraction_order() {
        let names = [b"first".as_slice(), b"second", b"unused"];
        // Deliberately force collisions; equality must still compare bytes.
        let cached = names.map(|bytes| ArchiveName { bytes, hash: 7 });
        let run = |keys: [ArchiveName<'_>; 3]| {
            let mut defines = rustc_hash::FxHashMap::default();
            for (i, key) in keys.into_iter().enumerate() {
                defines.entry(key).or_insert(i);
            }
            defines.entry(keys[0]).or_insert(2);
            let mut order = Vec::new();
            let pulled = archive_extract::extract(Default::default(), [keys[0]], &defines, |i, reason| {
                order.push((i, reason.bytes.to_vec()));
                Ok(bald_archive_providers::Symbols { defined: vec![keys[i]], undefined: vec![keys[1 - i]] })
            })
            .unwrap();
            assert_eq!(pulled.len(), 2);
            assert!(!pulled.contains(&2));
            order
        };
        let expected = vec![(0, b"first".to_vec()), (1, b"second".to_vec())];
        assert_eq!(run(cached), expected);
        assert_eq!(run(names.map(ArchiveName::new)), expected);
    }
}
