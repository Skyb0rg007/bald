//! The reuse stores beside a relink cache, one file each.

/// Which reuse store a session opens: `<cache>.<name>-reuse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReuseStore {
    Elf,
    ElfArchives,
    ElfCompression,
    ElfDebugIndex,
    ElfDebugNameCompression,
    ElfLayout,
    ElfPartial,
    ElfPartialCompression,
    ElfPartialScript,
    Macho,
    MachoArchives,
    MachoPartial,
    Pe,
    Wasm,
    WasmArchiveOrder,
    /// A store a test or benchmark keeps to itself.
    Scratch(&'static str),
}

impl ReuseStore {
    /// [`crate::Session::open_proven`] for this store.
    pub fn open_proven(self, cache: bald_input_cache_state::CacheRead<'_>) -> Option<std::sync::Arc<crate::Session>> {
        crate::Session::open_proven(cache, self)
    }
    /// [`crate::Session::open_derived`] for this store.
    pub fn open_derived(self, cache: bald_input_cache_state::CacheRead<'_>) -> Option<std::sync::Arc<crate::Session>> {
        crate::Session::open_derived(cache, self)
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::ElfArchives => "elf-archives",
            Self::ElfCompression => "elf-compression",
            Self::ElfDebugIndex => "elf-debug-index",
            Self::ElfDebugNameCompression => "elf-debug-name-compression",
            Self::ElfLayout => "elf-layout",
            Self::ElfPartial => "elf-partial",
            Self::ElfPartialCompression => "elf-partial-compression",
            Self::ElfPartialScript => "elf-partial-script",
            Self::Macho => "macho",
            Self::MachoArchives => "macho-archives",
            Self::MachoPartial => "macho-partial",
            Self::Pe => "pe",
            Self::Wasm => "wasm",
            Self::WasmArchiveOrder => "wasm-archive-order",
            Self::Scratch(name) => name,
        }
    }
}
