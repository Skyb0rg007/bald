use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
/// Raw LLVM symbol attributes retain weak, common, visibility and COMDAT
/// distinctions until the target's resolver interprets them.
pub struct ModuleMetadata<Name = Vec<u8>> {
    /// The helper reader guarantees LLVM InputFile's exact symbol order.
    pub adapter_symbols_ordered: bool,
    pub triple: Vec<u8>,
    pub linker_options: Vec<u8>,
    pub symbols: Vec<(Name, u32)>,
}

impl<Name> ModuleMetadata<Name> {
    pub fn map_names<T>(self, mut convert: impl FnMut(Name) -> T) -> ModuleMetadata<T> {
        ModuleMetadata {
            adapter_symbols_ordered: self.adapter_symbols_ordered,
            triple: self.triple,
            linker_options: self.linker_options,
            symbols: self
                .symbols
                .into_iter()
                .map(|(name, flags)| (convert(name), flags))
                .collect(),
        }
    }
}

/// Compiler scheduling and persistent per-module object reuse.
#[derive(Clone, Copy)]
pub struct CompileOptions<'a> {
    pub threads: usize,
    pub cache_dir: Option<&'a Path>,
    pub backend: &'a [String],
    /// lld's settings for this link, where the format's driver takes them.
    pub tuning: Option<&'a Tuning>,
}

/// lld's per-link LTO settings (lld-link's `/opt:lldltojobs=`,
/// `/opt:lldltocgo=`, `/opt:lldltopartitions=` and `/lldltocachepolicy:`);
/// `None` keeps the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tuning {
    /// ThinLTO backend jobs; 0 is every hardware thread. The default is the
    /// link's thread count.
    pub jobs: Option<usize>,
    pub codegen_level: Option<u8>,
    pub partitions: Option<usize>,
    pub cache_policy: Option<String>,
    /// LLVM options from the GNU spellings ld.lld's MinGW driver turns into
    /// lld-link's `-mllvm:` and `/opt:lldlto=` (`-plugin-opt=O2`,
    /// `-plugin-opt=mcpu=`), after the link's own.
    pub backend: Vec<String>,
    /// lld-link's `/lldemit:llvm` and `/lldemit:asm`: LTO's optimized
    /// bitcode, or assembly, is the output, with no image.
    pub emit_llvm: bool,
    pub emit_asm: bool,
    /// Directory for split DWARF files emitted by the LTO backend.
    pub dwo_dir: Option<PathBuf>,
}

impl Tuning {
    /// The ThinLTO backend's thread count, given the link's.
    pub fn threads(&self, link_threads: usize) -> usize {
        match self.jobs {
            None => link_threads,
            Some(0) => std::thread::available_parallelism().map_or(1, usize::from),
            Some(jobs) => jobs,
        }
    }
}

pub struct Module<'a> {
    pub identifier: &'a str,
    pub bytes: &'a [u8],
    /// Bits: prevailing, visible, final, linker-redefined, dynamically exported.
    pub resolutions: Resolutions,
}

pub enum Resolutions {
    Named(BTreeMap<String, u8>),
    Ordered(Vec<u8>),
}
impl Resolutions {
    pub fn insert(&mut self, name: &str, bits: u8) {
        match self {
            Self::Named(map) => {
                map.insert(name.to_owned(), bits);
            }
            Self::Ordered(values) => values.push(bits),
        }
    }
}

/// Native definitions that can compete with IR, externally required names,
/// and definitions whose binding can be replaced at runtime.
#[derive(Clone, Copy, Default)]
pub struct NativeSymbols<'a> {
    pub definitions: &'a [String],
    pub visible: &'a [String],
    pub interposable: &'a [String],
}
