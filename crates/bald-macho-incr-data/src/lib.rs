//! A bounded data-only exception to the general incremental byte policy.
use bald_macho_input::{MachoObject, MachoSection};

/// No relocation, hint, TLS or generated-table work can modify these bytes.
pub fn direct_section(object: &MachoObject<'_>, section: &MachoSection) -> bool {
    section.size >= 1 << 20
        && section.flags == 0
        && section.relocs.is_empty()
        && section.rewritten.is_none()
        && object.optimization_hints.is_empty()
        && matches!(section.segname.as_str(), "__DATA" | "__DATA_CONST")
        && matches!(section.sectname.as_str(), "__data" | "__const")
}

/// Measured on Darwin with direct data pages and fresh dense publication.
/// This only permits an attempt; the complete general placement proof runs.
pub fn pays(data: &[u8]) -> bool {
    if !cfg!(target_os = "macos")
        || data.len() > 32 << 20
        || data.len() < 1 << 20
        || !data.starts_with(&bald_macho_types::MH_MAGIC_64.to_le_bytes())
    {
        return false;
    }
    let Ok(object) = bald_macho_input::parse_bytes(String::new(), data) else {
        return false;
    };
    if object.has_indirect_symbols
        || object.symbols.len() > 16
        || object.sections.len() > 8
        || object.data_in_code().next().is_some()
    {
        return false;
    }
    let mut live = object.sections.iter().filter(|section| section.size != 0);
    let Some(section) = live.next() else {
        return false;
    };
    live.next().is_none()
        && direct_section(&object, section)
        && section.size >= data.len() as u64 / 2
}
