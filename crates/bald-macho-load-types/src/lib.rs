use anyhow::Result;
use bald_args_common::Input;
use bald_args_macho::MachoArgs;
use bald_macho_input as macho_input;
use std::hash::{Hash, Hasher};

/// Reuse a name's hash across the extraction table, sets and worklist while
/// retaining byte equality, including on hash collisions.
#[derive(Clone, Copy, Eq)]
pub struct ArchiveName<'a> {
    pub bytes: &'a [u8],
    pub hash: u64,
}

impl<'a> ArchiveName<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            hash: bald_name_table::hash_bytes(bytes),
        }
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

/// Pull the archive members a link actually needs, and only those.
///
/// Classic lazy extraction: seed the wanted set with the undefined externals
/// of the explicitly-listed objects, pull any member that defines one of them,
/// and repeat with that member's own undefined externals until nothing new is
/// wanted. Because it iterates to a fixpoint rather than making one ordered
/// pass, members that reference each other in either direction resolve without
/// the caller having to order the archives (GNU's `--start-group`).
///
/// A member is only consulted for symbols still undefined after the real
/// objects, so an archive that happens to also define something a dylib
/// exports does not get dragged in by that alone.
pub fn macho_archive_symbols<'a>(
    o: &'a macho_input::MachoObject<'_>,
) -> bald_archive_providers::Symbols<ArchiveName<'a>> {
    let mut symbols = bald_archive_providers::Symbols::default();
    for s in &o.symbols {
        if s.is_stab() || !s.is_ext() {
            continue;
        }
        if s.is_defined_sect() || s.is_common() {
            let (bytes, hash) = o.sym_name_hashed(s);
            symbols.defined.push(ArchiveName { bytes, hash });
        } else if s.is_undef() {
            let (bytes, hash) = o.sym_name_hashed(s);
            symbols.undefined.push(ArchiveName { bytes, hash });
        }
    }
    symbols
}

pub enum ArchiveMember<'link> {
    Lazy {
        name: String,
        data: &'link [u8],
        symbols: bald_macho_input::archive::ArchiveSymbols<'link>,
    },
    Parsed(macho_input::MachoObject<'link>),
}

impl<'link> ArchiveMember<'link> {
    pub fn scan(name: String, data: &'link [u8]) -> Result<Self> {
        match bald_macho_input::archive::scan_archive_symbols(&name, data)
            .map_err(bald_error::Error::into_anyhow)?
        {
            Some(symbols) => Ok(Self::Lazy {
                name,
                data,
                symbols,
            }),
            None => Ok(Self::Parsed(
                macho_input::parse_bytes(name, data).map_err(bald_error::Error::into_anyhow)?,
            )),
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
                defined: symbols
                    .defined
                    .iter()
                    .copied()
                    .map(ArchiveName::new)
                    .collect(),
                undefined: symbols
                    .undefined
                    .iter()
                    .copied()
                    .map(ArchiveName::new)
                    .collect(),
            },
            Self::Parsed(object) => macho_archive_symbols(object),
        }
    }

    pub fn for_each_definition<'a>(&'a self, mut visit: impl FnMut(ArchiveName<'a>)) {
        match self {
            Self::Lazy { symbols, .. } => symbols
                .defined
                .iter()
                .for_each(|name| visit(ArchiveName::new(name))),
            Self::Parsed(object) => {
                for symbol in &object.symbols {
                    if !symbol.is_stab()
                        && symbol.is_ext()
                        && (symbol.is_defined_sect() || symbol.is_common())
                    {
                        let (bytes, hash) = object.sym_name_hashed(symbol);
                        visit(ArchiveName { bytes, hash });
                    }
                }
            }
        }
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
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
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
    pub paths: Vec<std::path::PathBuf>,
    pub duplicate_archives: Vec<std::path::PathBuf>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylib_paths: Vec<(std::path::PathBuf, DylibKind, bool, &'link [u8])>,
    pub target_cputype: i32,
    pub explicit_dylibs: usize,
    pub lto_objects: Vec<(std::path::PathBuf, &'link [u8])>,
}
pub enum LoadedInput<'link> {
    Object(macho_input::MachoObject<'link>),
    Dylib(std::path::PathBuf, DylibKind, bool, &'link [u8]),
    Archive(Vec<ArchiveMember<'link>>),
    WholeArchive(Vec<macho_input::MachoObject<'link>>),
    ObjcArchive(
        Vec<macho_input::MachoObject<'link>>,
        Vec<macho_input::MachoObject<'link>>,
    ),
    Bitcode(&'link [u8]),
    ArchiveBitcode(
        Vec<macho_input::MachoObject<'link>>,
        Vec<(String, &'link [u8])>,
        bool,
    ),
}

#[derive(Default)]
pub struct LoadedState<'link> {
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylibs: Vec<(std::path::PathBuf, DylibKind, bool, &'link [u8])>,
    pub archive_members: Vec<ArchiveMember<'link>>,
    pub bitcode: Vec<bald_llvm_lto::native::NativeInput<'link>>,
    pub lto_objects: Vec<(std::path::PathBuf, &'link [u8])>,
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
            let pulled =
                archive_extract::extract(Default::default(), [keys[0]], &defines, |i, reason| {
                    order.push((i, reason.bytes.to_vec()));
                    Ok(bald_archive_providers::Symbols {
                        defined: vec![keys[i]],
                        undefined: vec![keys[1 - i]],
                    })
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
