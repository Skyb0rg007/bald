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
            symbols: self.symbols.into_iter().map(|(name, flags)| (convert(name), flags)).collect(),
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
    pub save_temps: Option<SaveTemps>,
    /// Mach-O -save-temps retains each native task's original number.
    pub save_macho_objects: bool,
    /// Distributed ThinLTO controls allocate state only when selected.
    pub thin_lto: Option<Box<ThinLto>>,
    pub profiles: Option<Box<Profiles>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThinLto {
    pub index_only: bool,
    pub emit_imports: bool,
    pub linked_objects: Option<PathBuf>,
    pub prefix_replace: Option<String>,
    pub suffix_replace: Option<String>,
    pub native_object: Option<PathBuf>,
}

/// Paths are inputs except a generated CS profile's runtime output name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profiles {
    pub sample: Option<PathBuf>,
    pub cs_profile: Option<PathBuf>,
    pub generate_cs: bool,
    /// Set after the driver records and hashes the actual profile inputs.
    pub fingerprint: Option<[u8; 32]>,
}

/// Saved LTO stages, named from the link's output and original module paths.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SaveTemps {
    pub output: PathBuf,
    pub stages: Vec<bald_lto_control::SaveTempsStage>,
}

impl Tuning {
    /// The ThinLTO backend's thread count, given the link's.
    pub fn threads(&self, link_threads: usize) -> usize {
        bald_execution::limit(match self.jobs {
            None => link_threads,
            Some(0) => std::thread::available_parallelism().map_or(1, usize::from),
            Some(jobs) => jobs,
        })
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
    /// Selected native definitions prevail over weak IR definitions (Mach-O).
    pub native_prevailing: bool,
    /// Interposable names are replaced by the linker (COFF --wrap).
    pub linker_redefined: bool,
}

/// LLD's native temporary-file names for regular LTO tasks and ThinLTO modules.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn temporary_path(output: &Path, module: &Path, task: u32, extension: &str) -> PathBuf {
    let mut name = if module == Path::new("ld-temp.o") || module.as_os_str().is_empty() {
        let mut name = output.as_os_str().to_os_string();
        name.push(".lto");
        if task != 0 {
            name.push(format!(".{task}"));
        }
        name
    } else {
        let mut name = output.file_name().unwrap_or_default().to_os_string();
        name.push(".lto.");
        let archive = module.to_str().is_some_and(|name| archive_member_tail(name).is_some());
        name.push(if archive { module.file_name() } else { module.file_stem() }.unwrap_or_default());
        module.parent().unwrap_or(Path::new("")).join(name).into_os_string()
    };
    name.push(format!(".{extension}"));
    let mut normalized = PathBuf::new();
    for component in Path::new(&name).components() {
        use std::path::Component;
        match component {
            Component::CurDir => {}
            Component::ParentDir if matches!(normalized.components().next_back(), Some(Component::Normal(_))) => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    normalized
}

/// Replace an object suffix inside ELF/Mach-O archive IDs as well as plain IDs.
/// The archive offset remains part of the name so duplicate member names stay
/// distinct in distributed ThinLTO index and backend output paths.
pub fn replace_module_suffix(identifier: &str, old: &str, new: &str) -> Option<String> {
    if let Some((member, tail)) = archive_member_tail(identifier) {
        return Some(format!("{}{new} at {tail}", member.strip_suffix(old)?));
    }
    if let Some((member, offset)) = identifier.rsplit_once(')')
        && member.contains('(')
        && !offset.is_empty()
        && offset.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Some(format!("{}{new}){offset}", member.strip_suffix(old)?));
    }
    Some(format!("{}{new}", identifier.strip_suffix(old)?))
}

fn archive_member_tail(identifier: &str) -> Option<(&str, &str)> {
    if !identifier.ends_with(')') {
        return None;
    }
    let (member, tail) = identifier.rsplit_once(" at ")?;
    let offset = tail.strip_suffix(')')?;
    (member.contains('(') && !offset.is_empty() && offset.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some((member, tail))
}

#[cfg(test)]
mod tests;
