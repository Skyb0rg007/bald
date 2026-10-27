//! Script values of borrowed shared-library definitions.
//!
//! A script assignment that names a DSO definition (`x = dso_data;`) reads
//! the link-time storage the import received: its PLT entry or COPY slot.
//! Keeping that storage section-relative preserves both the value and its
//! output-section ownership while script addresses converge, instead of
//! guessing it from a numeric address. Only dynamic links whose script
//! names an import reach this module.

use bald_elf_types::Arch;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_state::ObjSym;
use bald_layout_types::DynInfo;
use bald_resolve_types::{Definition, Resolution};
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;

/// Add script-readable storage for imports.
///
/// GNU ld lists every name a retained library defines
/// (`script_dso_definitions`); one without link-time storage stays defined
/// but valueless, as before. LLD resolves a script read only to a defined
/// symbol, which a COPY or canonical PLT makes of an import; other imports
/// remain unknown names.
pub fn add(
    script: Option<&Sections>,
    resolution: &Resolution<'_>,
    dynamic: &DynInfo,
    section: impl Fn(&[u8]) -> Option<OutputSectionId>,
    symbols: &mut FxHashMap<Vec<u8>, ObjSym>,
) {
    let metadata = &dynamic.metadata;
    let storage = |name: &[u8]| {
        let global = resolution.lookup_idx(name)?;
        let Definition::Dynamic { weak, .. } = resolution.globals[global.index()].def else {
            return None;
        };
        let calls_only =
            weak && !metadata.shared && matches!(metadata.arch, Arch::X86_64 | Arch::X86);
        dynamic
            .script_storage(global, calls_only, &section)
            .map(|(sec, off)| ObjSym::Output(sec, off))
    };
    if !metadata.lld {
        for (name, _) in &metadata.script_dso_definitions {
            symbols
                .entry(name.clone())
                .or_insert_with(|| storage(name).unwrap_or(ObjSym::DefinedOnly));
        }
        return;
    }
    let Some(script) = script else {
        return;
    };
    for name in script.symbol_refs() {
        if !symbols.contains_key(name)
            && let Some(symbol) = storage(name)
        {
            symbols.insert(name.to_vec(), symbol);
        }
    }
}
