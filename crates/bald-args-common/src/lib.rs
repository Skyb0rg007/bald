use std::path::PathBuf;

/// Selection of the policy for duplicate strong definitions.
#[derive(Default, Debug, PartialEq, Eq)]
pub enum MultipleDefinitions {
    #[default]
    Reject,
    Allow,
    /// ELF LLD tests for the presence of -z muldefs independently of both long options.
    LldMuldefs,
}

impl MultipleDefinitions {
    pub fn set_long_option(&mut self, allow: bool) {
        if *self != Self::LldMuldefs {
            *self = if allow { Self::Allow } else { Self::Reject };
        }
    }

    pub fn allow_from_z(&mut self, lld: bool) {
        *self = if lld { Self::LldMuldefs } else { Self::Allow };
    }

    pub fn allowed(&self) -> bool {
        *self != Self::Reject
    }
}

/// A positional input: an object/archive path, or a library reference.
/// Order is preserved because it determines symbol-resolution precedence.
#[derive(Clone)]
pub enum InputKind<'arg> {
    /// Command-line paths borrow the owned argument buffer; generated paths
    /// own their text.
    File(std::borrow::Cow<'arg, str>),
    /// A generated path whose native bytes cannot be represented as UTF-8.
    NativeFile(PathBuf),
    /// GNU script input provenance stays cold, preserving ordinary record size.
    ScriptFile(Box<ScriptFile>),
    Lib(String),
    /// `-framework Foo`, resolved under the framework search paths.
    Framework(String),
}

impl InputKind<'_> {
    /// The UTF-8 path of a file input, whether named on the command line or
    /// by a script; `None` for a library search, a framework or a non-UTF-8
    /// path.
    pub fn file_path(&self) -> Option<&str> {
        match self {
            Self::File(path) => Some(path.as_ref()),
            Self::ScriptFile(file) => file.path.to_str(),
            Self::NativeFile(_) | Self::Lib(_) | Self::Framework(_) => None,
        }
    }
}

/// Raw registration and opened path for a GNU explicit script's file.
#[derive(Clone)]
pub struct ScriptFile {
    pub path: PathBuf,
    pub registration: PathBuf,
    pub producer: bool,
    pub literal: bool,
}

/// Per-input switches captured at the position where an input appeared.
#[derive(Clone)]
pub struct Input<'arg> {
    pub kind: InputKind<'arg>,
    /// True only for a plain positional file token from the command line.
    pub direct: bool,
    /// A -T script whose directives were already applied during argument parsing.
    pub script_applied: bool,
    pub as_needed: bool,
    /// Under `--copy-dt-needed-entries` (`--add-needed`).
    pub copy_needed: bool,
    pub whole_archive: bool,
    pub weak: bool,
    pub lazy: bool,
    pub binary: bool,
    pub link_static: bool,
    /// The `--start-group` this input sits in, numbered from one; zero
    /// outside any group.
    pub group: u32,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 32] = [(); std::mem::size_of::<InputKind<'static>>()];
#[cfg(target_pointer_width = "64")]
const _: [(); 48] = [(); std::mem::size_of::<Input<'static>>()];

/// The first of `count` fresh group numbers for a linker script's
/// `GROUP`s, above any `--start-group`'s; only equality matters.
pub fn fresh_groups(count: u32) -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1 << 31);
    NEXT.fetch_add(count, std::sync::atomic::Ordering::Relaxed)
}

/// The group of a script entry in its script's `GROUP` number `local`
/// (zero for `INPUT`), given the script's `fresh_groups` base: a group
/// the script was read in holds every entry, as GNU ld rescans it whole.
pub fn script_entry_group(enclosing: u32, base: u32, local: u32) -> u32 {
    match (enclosing, local) {
        (0, 0) => 0,
        (0, local) => base + local - 1,
        (enclosing, _) => enclosing,
    }
}

/// Script position and final mode for files implicitly loaded by SECTIONS.
#[derive(Clone, Copy)]
pub struct NamedFilePosition {
    pub index: usize,
    pub as_needed: bool,
    pub whole_archive: bool,
    pub lazy: bool,
    pub binary: bool,
    pub link_static: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IcfArg {
    #[default]
    None,
    Safe,
    All,
}

impl IcfArg {
    /// LLD's partial links cannot fold inputs or emit a final-image GDB index.
    pub fn check_partial(self, gdb_index: bool) -> Result<(), &'static str> {
        if gdb_index {
            return Err("-r and --gdb-index may not be used together");
        }
        if self != Self::None {
            return Err("-r and --icf may not be used together");
        }
        Ok(())
    }
}

/// Original option tokens omitted from the relink identity. Most links have
/// only `--no-fork`; keep that token inline, including when options are cloned.
#[derive(Clone, Default)]
pub struct IgnoredArgs<'arg> {
    first: Option<&'arg str>,
    rest: Vec<&'arg str>,
}
impl<'arg> IgnoredArgs<'arg> {
    pub fn push(&mut self, token: &'arg str) {
        if self.first.is_none() {
            self.first = Some(token);
        } else {
            self.rest.push(token);
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &'arg str> {
        self.first.iter().copied().chain(self.rest.iter().copied())
    }
}

/// Arguments shared by multiple output formats or consumed by the top-level
/// link coordinator.
#[derive(Clone)]
pub struct CommonArgs<'arg> {
    pub inputs: Vec<Input<'arg>>,
    pub lib_dirs: Vec<PathBuf>,
    /// Where the output is written: `-o` as named, until the runtime follows
    /// a symbolic link or redirects a device (see `bald_special_output`).
    pub output: PathBuf,
    /// `-o` as named: what reports call the output (a dependency file's
    /// target, a plugin's output name), wherever it is written.
    pub output_name: PathBuf,
    pub output_explicit: bool,
    pub version_banner: Option<String>,
    pub entry: String,
    pub entry_native: Option<Vec<u8>>,
    /// Whether `-e` named the entry, rather than the format's default.
    pub entry_explicit: bool,
    /// `--thumb-entry`: the entry address has its Thumb bit set.
    pub thumb_entry: bool,
    /// Whether a script's `ENTRY` named it.
    pub entry_from_script: bool,
    pub strip_all: bool,
    pub strip_debug: bool,
    /// gold's `--strip-debug-gdb`: only the debug sections gdb reads.
    pub strip_debug_gdb: bool,
    /// `-x`/`--discard-all`: keep `.symtab`, but omit ordinary local symbols.
    pub discard_locals: bool,
    /// `-X`, `--discard-none` or neither: the `.L` locals `.symtab` keeps.
    pub temporaries: Temporaries,
    pub stats: bool,
    /// `--cache=0|PATH`, which `bald_env::cache` prefers to `BALD_CACHE`.
    pub cache: Option<String>,
    pub icf: IcfArg,
    pub llvm_options: Vec<String>,
    pub fork: bool,
    /// Leave through bald's arena-discarding fast exit (mold's --quick-exit).
    pub quick_exit: bool,
    pub threads: Option<usize>,
    pub fatal_warnings: bool,
    pub no_warnings: bool,
    pub dependency_file: Option<PathBuf>,
    pub time_trace: Option<PathBuf>,
    pub time_trace_granularity: u64,
    pub reproduce: Option<PathBuf>,
    pub aux_files: Vec<PathBuf>,
    pub shared: bool,
    /// Validate the PE-only DLL switch after input detection.
    pub pe_dll_option: Option<&'static str>,
    pub soname: Option<String>,
    pub rpath: Vec<String>,
    pub allow_multiple_def: bool,
    pub init: Option<String>,
    pub map_file: Option<PathBuf>,
    /// `-t`: name each input; given twice, GNU ld's extracted members too.
    pub trace: u8,
    pub image_base: Option<u64>,
    pub relocatable: bool,
    /// `--chroot`: where this link finds absolute paths (see `bald_chroot`).
    pub chroot: Option<PathBuf>,
}

/// Which assembler temporaries (`.L` locals, LoongArch's `L0^A`) an ELF
/// `.symtab` keeps, as GNU ld's discard modes decide.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Temporaries {
    /// GNU ld's default: all but those in SHF_MERGE sections.
    #[default]
    OutsideMerge,
    /// `-X`/`--discard-locals`: none.
    None,
    /// `--discard-none`: every one.
    All,
}

impl CommonArgs<'_> {
    pub fn set_script_entry(&mut self, entry: Vec<u8>) {
        match String::from_utf8(entry) {
            Ok(text) => {
                self.entry = text;
                self.entry_native = None;
            }
            Err(error) => {
                self.entry.clear();
                self.entry_native = Some(error.into_bytes());
            }
        }
        self.entry_from_script = true;
    }
    pub fn entry_name(&self) -> &[u8] {
        if self.entry_explicit {
            return self.entry.as_bytes();
        }
        self.entry_native.as_deref().unwrap_or(self.entry.as_bytes())
    }
}

/// An argument that looks like an option no parser recognizes. GNU-style
/// parsing retries it as an abbreviation of a known option.
#[derive(Debug)]
pub struct UnknownFlag(pub String);
impl std::fmt::Display for UnknownFlag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unknown flag: {}", self.0)
    }
}
impl std::error::Error for UnknownFlag {}
