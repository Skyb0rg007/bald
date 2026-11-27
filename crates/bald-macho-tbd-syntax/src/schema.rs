//! YAML mapping keys accepted by LLVM TextAPI's per-version MappingTraits.
use anyhow::{Result, ensure};

/// A YAML mapping context with its own keys: the document root, or a
/// top-level key whose sequence entries are mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Root,
    Exports,
    Reexports,
    Undefineds,
    AllowableClients,
    ReexportedLibraries,
    ParentUmbrella,
    Uuids,
}

impl Section {
    /// The context a top-level `key` opens, if its entries are mappings.
    pub fn of(key: &str) -> Option<Self> {
        Some(match key {
            "exports" => Self::Exports,
            "reexports" => Self::Reexports,
            "undefineds" => Self::Undefineds,
            "allowable-clients" => Self::AllowableClients,
            "reexported-libraries" => Self::ReexportedLibraries,
            "parent-umbrella" => Self::ParentUmbrella,
            "uuids" => Self::Uuids,
            _ => return None,
        })
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Root => "",
            Self::Exports => "exports",
            Self::Reexports => "reexports",
            Self::Undefineds => "undefineds",
            Self::AllowableClients => "allowable-clients",
            Self::ReexportedLibraries => "reexported-libraries",
            Self::ParentUmbrella => "parent-umbrella",
            Self::Uuids => "uuids",
        }
    }
}

pub fn key(version: u32, section: Section, key: &str) -> Result<()> {
    let valid = match section {
        Section::Root => match key {
            "install-name" | "current-version" | "compatibility-version" | "exports" => true,
            "archs" | "platform" | "objc-constraint" => version < 4,
            "targets" | "tbd-version" | "allowable-clients" | "reexported-libraries" | "reexports" => version == 4,
            "uuids" | "flags" | "parent-umbrella" | "undefineds" => version >= 2,
            "swift-version" => version <= 2,
            "swift-abi-version" => version >= 3,
            _ => false,
        },
        Section::Exports | Section::Reexports => symbol(version, key).is_some(),
        Section::Undefineds => match key {
            "archs" => version < 4,
            "targets" => version == 4,
            "symbols" | "objc-classes" | "objc-ivars" => true,
            "objc-eh-types" => version >= 3,
            "weak-symbols" | "thread-local-symbols" => version == 4,
            "weak-ref-symbols" => version < 4,
            _ => false,
        },
        Section::AllowableClients => version == 4 && matches!(key, "targets" | "clients"),
        Section::ReexportedLibraries => version == 4 && matches!(key, "targets" | "libraries"),
        Section::ParentUmbrella => version == 4 && matches!(key, "targets" | "umbrella"),
        Section::Uuids => version == 4 && matches!(key, "target" | "value"),
    };
    ensure!(valid, "unknown key `{key}` in TBD v{version} {}", section.name());
    Ok(())
}

/// Reject `key`, found in the entries of top-level key `parent`, whose
/// entries take no keys.
pub fn unexpected(version: u32, parent: &str, key: &str) -> anyhow::Error {
    anyhow::anyhow!("unknown key `{key}` in TBD v{version} {parent}")
}

/// A validated export field drives both schema checking and streaming parsing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SymbolKey {
    Targets,
    Clients,
    Reexports,
    Weak,
    Symbols,
    Tls,
    Classes,
    Ivars,
    Eh,
}

#[inline]
pub fn symbol(version: u32, key: &str) -> Option<SymbolKey> {
    Some(match key {
        "archs" if version < 4 => SymbolKey::Targets,
        "targets" if version == 4 => SymbolKey::Targets,
        "symbols" => SymbolKey::Symbols,
        "thread-local-symbols" => SymbolKey::Tls,
        "objc-classes" => SymbolKey::Classes,
        "objc-ivars" => SymbolKey::Ivars,
        "objc-eh-types" if version >= 3 => SymbolKey::Eh,
        "weak-symbols" if version == 4 => SymbolKey::Weak,
        "weak-def-symbols" if version < 4 => SymbolKey::Weak,
        "re-exports" if version < 4 => SymbolKey::Reexports,
        "allowed-clients" if version == 1 => SymbolKey::Clients,
        "allowable-clients" if (2..=3).contains(&version) => SymbolKey::Clients,
        _ => return None,
    })
}
