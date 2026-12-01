use std::path::PathBuf;

/// A link described using file paths, ordered inputs, and format-specific settings.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct LinkRequest {
    /// Output file path, including any filename extension.
    pub(super) output: PathBuf,
    pub(super) target: LinkTarget,
    /// Inputs in symbol-resolution order.
    pub(super) inputs: Vec<LinkInput>,
    /// Additional directories to search for libraries.
    pub(super) library_paths: Vec<PathBuf>,
}

impl LinkRequest {
    /// Create a request with an output path, a target, and inputs in link order.
    pub fn new(output: impl Into<PathBuf>, target: LinkTarget, inputs: impl IntoIterator<Item = LinkInput>) -> Self {
        Self { output: output.into(), target, inputs: inputs.into_iter().collect(), library_paths: Vec::new() }
    }

    /// Append a directory to the library search paths.
    #[must_use]
    pub fn with_library_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.library_paths.push(path.into());
        self
    }
}

/// An object, archive, shared library, or library reference.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum LinkInput {
    File(PathBuf),
    /// Search for a library by name. PE appends `.lib`. The other formats
    /// use the name that would follow `-l`.
    Library(String),
    /// Include every member of this archive at this position in the link.
    WholeArchive(PathBuf),
}

/// The output format and its associated settings.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum LinkTarget {
    Elf(ElfOptions),
    Macho(MachoOptions),
    Pe(PeOptions),
    Wasm(WasmOptions),
}

#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct ElfOptions {
    pub kind: ElfOutput,
    pub entry: Option<String>,
    pub gc_sections: bool,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ElfOutput {
    #[default]
    Executable,
    Pie,
    Shared,
    Relocatable,
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct MachoOptions {
    pub architecture: MachoArchitecture,
    pub platform_version: MachoPlatformVersion,
    pub kind: MachoOutput,
    pub entry: Option<String>,
    pub dead_strip: bool,
}

impl MachoOptions {
    /// Set the architecture and deployment target required by the Mach-O driver.
    pub fn new(architecture: MachoArchitecture, platform_version: MachoPlatformVersion) -> Self {
        Self { architecture, platform_version, kind: MachoOutput::Executable, entry: None, dead_strip: false }
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachoArchitecture {
    Arm64,
    Arm64e,
    X86_64,
    X86_64h,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachoPlatformVersion {
    pub platform: MachoPlatform,
    /// Major, minor and patch version.
    pub minimum: (u16, u8, u8),
    pub sdk: (u16, u8, u8),
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachoPlatform {
    Macos,
    Ios,
    Tvos,
    Watchos,
    Bridgeos,
    MacCatalyst,
    IosSimulator,
    TvosSimulator,
    WatchosSimulator,
    DriverKit,
    Visionos,
    VisionosSimulator,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MachoOutput {
    #[default]
    Executable,
    StaticExecutable,
    Dylib,
    Bundle,
    Relocatable,
}

#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct PeOptions {
    pub kind: PeOutput,
    pub entry: PeEntry,
    pub subsystem: Option<PeSubsystem>,
    pub no_default_libraries: bool,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeOutput {
    #[default]
    Executable,
    Dll,
}

#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PeEntry {
    /// Let the COFF driver choose the entry point.
    #[default]
    Default,
    /// Produce a DLL without an entry point.
    None,
    Symbol(String),
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeSubsystem {
    Console,
    Windows,
}

#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct WasmOptions {
    pub kind: WasmOutput,
    /// The default infers the address width from the inputs.
    pub address_width: Option<WasmAddressWidth>,
    pub entry: WasmEntry,
    pub exports: Vec<String>,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WasmOutput {
    #[default]
    Executable,
    Pie,
    Shared,
    Relocatable,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmAddressWidth {
    Wasm32,
    Wasm64,
}

#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WasmEntry {
    #[default]
    Default,
    None,
    Symbol(String),
}
