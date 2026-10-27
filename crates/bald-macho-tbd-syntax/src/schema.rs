//! YAML mapping keys accepted by LLVM TextAPI's per-version MappingTraits.
use anyhow::{Result, ensure};

pub fn key(version: u32, section: &str, key: &str) -> Result<()> {
    let valid = match section {
        "" => match key {
            "install-name" | "current-version" | "compatibility-version" | "exports" => true,
            "archs" | "platform" | "objc-constraint" => version < 4,
            "targets"
            | "tbd-version"
            | "allowable-clients"
            | "reexported-libraries"
            | "reexports" => version == 4,
            "uuids" | "flags" | "parent-umbrella" | "undefineds" => version >= 2,
            "swift-version" => version <= 2,
            "swift-abi-version" => version >= 3,
            _ => false,
        },
        "exports" | "reexports" => symbol(version, key).is_some(),
        "undefineds" => match key {
            "archs" => version < 4,
            "targets" => version == 4,
            "symbols" | "objc-classes" | "objc-ivars" => true,
            "objc-eh-types" => version >= 3,
            "weak-symbols" => version == 4,
            "thread-local-symbols" => section != "undefineds" || version == 4,
            "weak-def-symbols" | "re-exports" => version < 4 && section == "exports",
            "weak-ref-symbols" => version < 4 && section == "undefineds",
            "allowed-clients" => version == 1 && section == "exports",
            "allowable-clients" => (2..=3).contains(&version) && section == "exports",
            _ => false,
        },
        "allowable-clients" => version == 4 && matches!(key, "targets" | "clients"),
        "reexported-libraries" => version == 4 && matches!(key, "targets" | "libraries"),
        "parent-umbrella" => version == 4 && matches!(key, "targets" | "umbrella"),
        "uuids" => version == 4 && matches!(key, "target" | "value"),
        _ => false,
    };
    ensure!(valid, "unknown key `{key}` in TBD v{version} {section}");
    Ok(())
}

/// Mapping contexts whose sequence entries themselves contain mappings.
pub fn section(key: &str) -> &'static str {
    match key {
        "exports" => "exports",
        "reexports" => "reexports",
        "undefineds" => "undefineds",
        "allowable-clients" => "allowable-clients",
        "reexported-libraries" => "reexported-libraries",
        "parent-umbrella" => "parent-umbrella",
        "uuids" => "uuids",
        _ => "",
    }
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
